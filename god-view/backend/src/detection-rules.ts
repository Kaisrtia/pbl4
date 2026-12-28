import type {
  ArpCacheEntry,
  CapturedPacketEvent,
  DefenseLayerCode,
  DetectionRuleDefinition,
  DetectionRuleHitEvent,
  OsiLayerNumber,
  PacketProtocol,
  PacketVerdict,
  SshAuditEvent,
  SshTrackedSession,
  TelemetryLog,
  ThreeLayerDefenseState,
} from '@shared/schemas';
import type { AttackEvent } from '@shared/schemas/attack-event';
import { RingBuffer } from './ring-buffer';

export interface PacketCaptureStats {
  total_packets: number;
  observed_count: number;
  flagged_count: number;
  dropped_count: number;
  pcap_agent_packets: number;
  l7_derived_packets: number;
  by_protocol: Record<string, number>;
}

export interface DetectionRuleStats {
  total_hits: number;
  suppressed_hits: number;
  mitigated_hits: number;
  unmitigated_hits: number;
  active_rules_count: number;
  total_rules_count: number;
  by_layer: Record<DefenseLayerCode, number>;
  mitigated_by_layer: Record<DefenseLayerCode, number>;
  unmitigated_by_layer: Record<DefenseLayerCode, number>;
  by_rule: Record<string, number>;
}

interface AdaptiveCooldownEntry {
  lastEmitMs: number;
  streak: number;
  suppressedCount: number;
  currentCooldownMs: number;
}

interface EwmaWindowState {
  timestamps: number[];
  ewma: number;
  lastSampleMs: number;
}

export interface DetectionEngineSnapshot {
  rules: DetectionRuleDefinition[];
  rule_hits: DetectionRuleHitEvent[];
  rule_stats: DetectionRuleStats;
  captured_packets: CapturedPacketEvent[];
  packet_stats: PacketCaptureStats;
}

export interface PacketIngestResult {
  packet: CapturedPacketEvent;
  rule_hit: DetectionRuleHitEvent | null;
}

export interface RuleSignalEvent {
  source_ip: string;
  rule_id: string;
  defense_layer: DefenseLayerCode;
  timestamp: string;
  observed_value: number | string;
  suppressed: boolean;
}

/**
 * Tập luật phát hiện cho đúng 3 kịch bản demo:
 * - S1 (L2_OS):      L1-SSH-001 — Kết nối SSH tới máy server
 * - S2 (L1_NETWORK): L1-ARP-001 — ARP Spoofing / MAC Mismatch (L2 MitM)
 * - S3 (L3_APP):     L7-DOS-001 — DDoS tầng ứng dụng (HTTP / Heavy CPU Burst)
 */
export function createDefaultDetectionRules(): DetectionRuleDefinition[] {
  return [
    {
      rule_id: 'L1-ARP-001',
      name: 'ARP Cache Spoofing / MAC Mismatch (S2)',
      description: 'Phát hiện gói ARP Reply giả mạo hoặc bảng /proc/net/arp có địa chỉ MAC lệch với expected_mac của node hợp lệ.',
      attack_category: 'ARP_SPOOF',
      defense_layer: 'L1_NETWORK',
      osi_layer: 2,
      metric: 'arp_mac_mismatch',
      threshold_label: 'MAC != expected_mac (>= 1 entry)',
      threshold_value: 1,
      severity: 'CRITICAL',
      enabled: true,
      default_action: 'AUTO_ENABLE_SHIELD',
    },
    {
      rule_id: 'L1-SSH-001',
      name: 'Leaked SSH Key / Unauthorized SSH Access (S1)',
      description: 'Phát hiện phiên SSH từ IP ngoài Whitelist, ngoài giờ làm việc, client tự động hoặc SFTP/exec bất thường theo SSH Key Fingerprint.',
      attack_category: 'SSH_CHAIN',
      defense_layer: 'L2_OS',
      osi_layer: 'OS',
      metric: 'ssh_context_anomaly',
      threshold_label: 'Non-whitelist IP / Fingerprint anomaly >= 1',
      threshold_value: 1,
      window_sec: 10,
      severity: 'HIGH',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
    {
      rule_id: 'L7-DOS-001',
      name: 'Application-Layer DDoS / Heavy CPU Burst (S3)',
      description: 'Phát hiện lưu lượng DDoS tầng ứng dụng (iterations >= 50,000 hoặc >= 5 req / 5s) đánh vào ElectroShop.',
      attack_category: 'HEAVY_DOS',
      defense_layer: 'L3_APP',
      osi_layer: 7,
      metric: 'heavy_dos_iterations_or_rps',
      threshold_label: 'iterations >= 50000 or >= 5 req / 5s',
      threshold_value: 50000,
      window_sec: 5,
      severity: 'CRITICAL',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
  ];
}

function buildDefaultWiresharkFilter(pkt: {
  protocol: string;
  src_ip: string;
  dst_ip: string;
  dst_port?: number | null;
  http_path?: string | null;
  arp_opcode?: string | null;
}): string {
  const proto = pkt.protocol.toUpperCase();
  if (proto === 'ARP') {
    return pkt.arp_opcode === 'REPLY'
      ? `arp.opcode == 2 && arp.src.proto_ipv4 == ${pkt.src_ip}`
      : `arp && (arp.src.proto_ipv4 == ${pkt.src_ip} || arp.dst.proto_ipv4 == ${pkt.dst_ip})`;
  }
  if (proto === 'SSH' || pkt.dst_port === 22) {
    return `tcp.port == 22 && ip.src == ${pkt.src_ip}`;
  }
  if (proto === 'HTTP') {
    if (pkt.http_path) {
      const cleanPath = pkt.http_path.split('?')[0].replace(/"/g, '');
      return `http.request && ip.src == ${pkt.src_ip} && http.request.uri contains "${cleanPath}"`;
    }
    return `http && ip.src == ${pkt.src_ip}`;
  }
  return `ip.src == ${pkt.src_ip} && ip.dst == ${pkt.dst_ip}`;
}

export class DetectionRulesEngine {
  private readonly rules = new Map<string, DetectionRuleDefinition>();
  private readonly hits: RingBuffer<DetectionRuleHitEvent>;
  private readonly packets: RingBuffer<CapturedPacketEvent>;
  private readonly l7BurstWindowByIp = new Map<string, EwmaWindowState>();
  private readonly lastHitCooldown = new Map<string, AdaptiveCooldownEntry>();
  private ruleSignalListener: ((signal: RuleSignalEvent) => void) | null = null;
  private static readonly MAX_TRACKED_KEYS = 256;
  private static readonly EWMA_ALPHA = 0.3;

  private packetCounters: PacketCaptureStats = {
    total_packets: 0,
    observed_count: 0,
    flagged_count: 0,
    dropped_count: 0,
    pcap_agent_packets: 0,
    l7_derived_packets: 0,
    by_protocol: {},
  };

  private ruleCounters: DetectionRuleStats = {
    total_hits: 0,
    suppressed_hits: 0,
    mitigated_hits: 0,
    unmitigated_hits: 0,
    active_rules_count: 0,
    total_rules_count: 0,
    by_layer: { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 },
    mitigated_by_layer: { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 },
    unmitigated_by_layer: { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 },
    by_rule: {},
  };

  constructor(options?: { maxPackets?: number; maxHits?: number }) {
    this.packets = new RingBuffer<CapturedPacketEvent>(options?.maxPackets ?? 300);
    this.hits = new RingBuffer<DetectionRuleHitEvent>(options?.maxHits ?? 200);
    for (const rule of createDefaultDetectionRules()) {
      this.rules.set(rule.rule_id, { ...rule });
      this.ruleCounters.by_rule[rule.rule_id] = 0;
    }
    this.recomputeRuleCounts();
  }

  private recomputeRuleCounts() {
    let active = 0;
    for (const rule of this.rules.values()) {
      if (rule.enabled) active += 1;
    }
    this.ruleCounters.total_rules_count = this.rules.size;
    this.ruleCounters.active_rules_count = active;
  }

  getRules(): DetectionRuleDefinition[] {
    return [...this.rules.values()].map((r) => ({ ...r }));
  }

  getRule(ruleId: string): DetectionRuleDefinition | undefined {
    const r = this.rules.get(ruleId);
    return r ? { ...r } : undefined;
  }

  updateRule(
    ruleId: string,
    patch: { enabled?: boolean; threshold_value?: number | string; threshold_label?: string },
  ): DetectionRuleDefinition | null {
    const rule = this.rules.get(ruleId);
    if (!rule) return null;
    if (typeof patch.enabled === 'boolean') rule.enabled = patch.enabled;
    if (typeof patch.threshold_value === 'number' || typeof patch.threshold_value === 'string') {
      rule.threshold_value = patch.threshold_value;
    }
    if (typeof patch.threshold_label === 'string' && patch.threshold_label.trim()) {
      rule.threshold_label = patch.threshold_label.trim();
    }
    this.recomputeRuleCounts();
    return { ...rule };
  }

  getRuleHits(filters?: { layer?: string; rule_id?: string; limit?: number }): DetectionRuleHitEvent[] {
    let list = this.hits.getAll();
    if (filters?.layer) list = list.filter((h) => h.defense_layer === filters.layer);
    if (filters?.rule_id) list = list.filter((h) => h.rule_id === filters.rule_id);
    if (typeof filters?.limit === 'number' && filters.limit > 0) list = list.slice(-filters.limit);
    return list;
  }

  getCapturedPackets(filters?: {
    protocol?: string;
    verdict?: string;
    osi_layer?: number;
    limit?: number;
  }): CapturedPacketEvent[] {
    let list = this.packets.getAll();
    if (filters?.protocol && filters.protocol !== 'ALL') {
      const p = filters.protocol.toUpperCase();
      list = list.filter((pkt) => pkt.protocol.toUpperCase() === p);
    }
    if (filters?.verdict && filters.verdict !== 'ALL') {
      const v = filters.verdict.toUpperCase();
      list = list.filter((pkt) => pkt.verdict === v);
    }
    if (typeof filters?.osi_layer === 'number' && !Number.isNaN(filters.osi_layer)) {
      list = list.filter((pkt) => pkt.osi_layer === filters.osi_layer);
    }
    if (typeof filters?.limit === 'number' && filters.limit > 0) list = list.slice(-filters.limit);
    return list;
  }

  getPacketStats(): PacketCaptureStats {
    return { ...this.packetCounters, by_protocol: { ...this.packetCounters.by_protocol } };
  }

  getRuleStats(): DetectionRuleStats {
    return {
      ...this.ruleCounters,
      by_layer: { ...this.ruleCounters.by_layer },
      mitigated_by_layer: { ...this.ruleCounters.mitigated_by_layer },
      unmitigated_by_layer: { ...this.ruleCounters.unmitigated_by_layer },
      by_rule: { ...this.ruleCounters.by_rule },
    };
  }

  markHitMitigated(hit: DetectionRuleHitEvent, previousMitigation: DetectionRuleHitEvent['mitigation_applied']) {
    if (previousMitigation === 'NONE' && hit.mitigation_applied !== 'NONE') {
      this.ruleCounters.unmitigated_hits = Math.max(0, this.ruleCounters.unmitigated_hits - 1);
      this.ruleCounters.mitigated_hits += 1;
      const layer = hit.defense_layer;
      this.ruleCounters.unmitigated_by_layer[layer] = Math.max(0, (this.ruleCounters.unmitigated_by_layer[layer] || 0) - 1);
      this.ruleCounters.mitigated_by_layer[layer] = (this.ruleCounters.mitigated_by_layer[layer] || 0) + 1;
    }
  }

  markPacketDropped(packet: CapturedPacketEvent, blockedByLayer: DefenseLayerCode): boolean {
    if (packet.verdict === 'DROPPED') return false;
    if (packet.verdict === 'OBSERVED') {
      this.packetCounters.observed_count = Math.max(0, this.packetCounters.observed_count - 1);
    } else if (packet.verdict === 'FLAGGED') {
      this.packetCounters.flagged_count = Math.max(0, this.packetCounters.flagged_count - 1);
    }
    packet.verdict = 'DROPPED';
    packet.blocked_by_layer = packet.blocked_by_layer || blockedByLayer;
    this.packetCounters.dropped_count += 1;
    return true;
  }

  getSnapshot(): DetectionEngineSnapshot {
    return {
      rules: this.getRules(),
      rule_hits: this.getRuleHits(),
      rule_stats: this.getRuleStats(),
      captured_packets: this.getCapturedPackets(),
      packet_stats: this.getPacketStats(),
    };
  }

  setRuleSignalListener(listener: ((signal: RuleSignalEvent) => void) | null) {
    this.ruleSignalListener = listener;
  }

  clearCooldowns() {
    this.lastHitCooldown.clear();
  }

  reset() {
    this.packets.clear();
    this.hits.clear();
    this.l7BurstWindowByIp.clear();
    this.lastHitCooldown.clear();
    this.packetCounters = {
      total_packets: 0,
      observed_count: 0,
      flagged_count: 0,
      dropped_count: 0,
      pcap_agent_packets: 0,
      l7_derived_packets: 0,
      by_protocol: {},
    };
    this.ruleCounters.total_hits = 0;
    this.ruleCounters.suppressed_hits = 0;
    this.ruleCounters.mitigated_hits = 0;
    this.ruleCounters.unmitigated_hits = 0;
    this.ruleCounters.by_layer = { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 };
    this.ruleCounters.mitigated_by_layer = { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 };
    this.ruleCounters.unmitigated_by_layer = { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 };
    for (const key of Object.keys(this.ruleCounters.by_rule)) {
      this.ruleCounters.by_rule[key] = 0;
    }
    this.recomputeRuleCounts();
  }

  private updateSlidingEwma(
    store: Map<string, EwmaWindowState>,
    key: string,
    windowMs: number,
    nowMs: number,
  ): { count: number; ewma: number; surgeDetected: boolean } {
    if (store.size >= DetectionRulesEngine.MAX_TRACKED_KEYS && !store.has(key)) {
      const oldestKey = store.keys().next().value;
      if (oldestKey !== undefined) store.delete(oldestKey);
    }
    const existing = store.get(key) || { timestamps: [], ewma: 0, lastSampleMs: nowMs };
    const filtered = existing.timestamps.filter((ts) => nowMs - ts <= windowMs);
    filtered.push(nowMs);

    const prevEwma = existing.ewma;
    const count = filtered.length;
    let nextEwma = prevEwma;
    let nextSampleMs = existing.lastSampleMs;
    if (prevEwma === 0 && count === 1) {
      nextEwma = 1;
      nextSampleMs = nowMs;
    } else if (nowMs - existing.lastSampleMs >= 1000) {
      nextEwma = DetectionRulesEngine.EWMA_ALPHA * count + (1 - DetectionRulesEngine.EWMA_ALPHA) * prevEwma;
      nextSampleMs = nowMs;
    }
    store.set(key, { timestamps: filtered, ewma: Number(nextEwma.toFixed(2)), lastSampleMs: nextSampleMs });
    const surgeDetected = prevEwma >= 1 && count >= Math.max(8, Math.ceil(prevEwma * 2.5));
    return { count, ewma: Number(nextEwma.toFixed(2)), surgeDetected };
  }

  private recordPacket(packet: CapturedPacketEvent, isL7Derived: boolean) {
    this.packets.push(packet);
    this.packetCounters.total_packets += 1;
    if (packet.verdict === 'OBSERVED') this.packetCounters.observed_count += 1;
    else if (packet.verdict === 'FLAGGED') this.packetCounters.flagged_count += 1;
    else if (packet.verdict === 'DROPPED') this.packetCounters.dropped_count += 1;
    if (isL7Derived) this.packetCounters.l7_derived_packets += 1;
    else this.packetCounters.pcap_agent_packets += 1;
    const protoKey = packet.protocol.toUpperCase();
    this.packetCounters.by_protocol[protoKey] = (this.packetCounters.by_protocol[protoKey] || 0) + 1;
  }

  private recordRuleHit(
    rule: DetectionRuleDefinition,
    params: {
      src_ip: string;
      dst_ip: string;
      observed_value: number | string;
      payload_preview?: string;
      packet_id?: string | null;
      mitigation_applied: DetectionRuleHitEvent['mitigation_applied'];
      timestamp?: string;
      cooldownKey?: string;
      cooldownMs?: number;
      metadata?: Record<string, unknown>;
    },
  ): DetectionRuleHitEvent | null {
    if (!rule.enabled) return null;

    const nowMs = Date.now();
    const isMitigated = params.mitigation_applied !== 'NONE';
    let suppressedFromPrevWindow = 0;

    if (params.cooldownKey && params.cooldownMs && params.cooldownMs > 0) {
      if (this.lastHitCooldown.size >= DetectionRulesEngine.MAX_TRACKED_KEYS && !this.lastHitCooldown.has(params.cooldownKey)) {
        const oldestKey = this.lastHitCooldown.keys().next().value;
        if (oldestKey !== undefined) this.lastHitCooldown.delete(oldestKey);
      }
      const prev = this.lastHitCooldown.get(params.cooldownKey);
      if (prev && nowMs - prev.lastEmitMs < prev.currentCooldownMs) {
        prev.suppressedCount += 1;
        this.ruleCounters.total_hits += 1;
        this.ruleCounters.suppressed_hits += 1;
        this.ruleCounters.by_layer[rule.defense_layer] = (this.ruleCounters.by_layer[rule.defense_layer] || 0) + 1;
        this.ruleCounters.by_rule[rule.rule_id] = (this.ruleCounters.by_rule[rule.rule_id] || 0) + 1;
        if (isMitigated) {
          this.ruleCounters.mitigated_hits += 1;
          this.ruleCounters.mitigated_by_layer[rule.defense_layer] = (this.ruleCounters.mitigated_by_layer[rule.defense_layer] || 0) + 1;
        } else {
          this.ruleCounters.unmitigated_hits += 1;
          this.ruleCounters.unmitigated_by_layer[rule.defense_layer] = (this.ruleCounters.unmitigated_by_layer[rule.defense_layer] || 0) + 1;
        }
        if (this.ruleSignalListener && !params.metadata?.arp_mac_mismatch) {
          this.ruleSignalListener({
            source_ip: params.src_ip,
            rule_id: rule.rule_id,
            defense_layer: rule.defense_layer,
            timestamp: params.timestamp || new Date(nowMs).toISOString(),
            observed_value: params.observed_value,
            suppressed: true,
          });
        }
        return null;
      }

      let nextStreak = 0;
      let nextCooldown = params.cooldownMs;
      if (prev) {
        suppressedFromPrevWindow = prev.suppressedCount;
        if (nowMs - prev.lastEmitMs <= prev.currentCooldownMs * 3) {
          nextStreak = Math.min(prev.streak + 1, 3);
          nextCooldown = Math.min(5000, params.cooldownMs * Math.pow(2, Math.min(nextStreak, 2)));
        }
      }
      this.lastHitCooldown.set(params.cooldownKey, {
        lastEmitMs: nowMs,
        streak: nextStreak,
        suppressedCount: 0,
        currentCooldownMs: nextCooldown,
      });
    }

    const mergedMetadata =
      suppressedFromPrevWindow > 0
        ? { ...(params.metadata || {}), suppressed_count: suppressedFromPrevWindow }
        : params.metadata;

    const hit: DetectionRuleHitEvent = {
      schema_version: '2.0',
      hit_id: `hit-${nowMs}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: params.timestamp || new Date().toISOString(),
      rule_id: rule.rule_id,
      rule_name: rule.name,
      attack_category: rule.attack_category,
      defense_layer: rule.defense_layer,
      osi_layer: rule.osi_layer,
      severity: rule.severity,
      src_ip: params.src_ip,
      dst_ip: params.dst_ip,
      observed_value: params.observed_value,
      threshold_value: rule.threshold_label || rule.threshold_value,
      payload_preview: params.payload_preview,
      packet_id: params.packet_id ?? null,
      mitigation_applied: params.mitigation_applied,
      metadata: mergedMetadata,
    };

    this.hits.push(hit);
    this.ruleCounters.total_hits += 1;
    this.ruleCounters.by_layer[rule.defense_layer] = (this.ruleCounters.by_layer[rule.defense_layer] || 0) + 1;
    this.ruleCounters.by_rule[rule.rule_id] = (this.ruleCounters.by_rule[rule.rule_id] || 0) + 1;
    if (isMitigated) {
      this.ruleCounters.mitigated_hits += 1;
      this.ruleCounters.mitigated_by_layer[rule.defense_layer] = (this.ruleCounters.mitigated_by_layer[rule.defense_layer] || 0) + 1;
    } else {
      this.ruleCounters.unmitigated_hits += 1;
      this.ruleCounters.unmitigated_by_layer[rule.defense_layer] = (this.ruleCounters.unmitigated_by_layer[rule.defense_layer] || 0) + 1;
    }

    if (this.ruleSignalListener && !params.metadata?.arp_mac_mismatch) {
      this.ruleSignalListener({
        source_ip: hit.src_ip,
        rule_id: hit.rule_id,
        defense_layer: hit.defense_layer,
        timestamp: hit.timestamp,
        observed_value: hit.observed_value,
        suppressed: false,
      });
    }

    return hit;
  }

  ingestCapturedPacket(
    raw: Partial<CapturedPacketEvent>,
    defenseState: ThreeLayerDefenseState,
    knownNodes?: { attacker?: string; target?: string; client?: string },
    options?: { expectedMacByIp?: Record<string, string> },
  ): PacketIngestResult {
    if (!raw || typeof raw !== 'object' || !raw.protocol || !raw.src_ip || !raw.dst_ip) {
      throw new Error('CapturedPacketEvent thiếu trường bắt buộc (protocol, src_ip, dst_ip).');
    }

    const nowIso = typeof raw.timestamp === 'string' && raw.timestamp ? raw.timestamp : new Date().toISOString();
    const protocol = String(raw.protocol).toUpperCase() as PacketProtocol;
    const inferredOsi: OsiLayerNumber =
      raw.osi_layer === 2 || raw.osi_layer === 3 || raw.osi_layer === 4 || raw.osi_layer === 7
        ? raw.osi_layer
        : protocol === 'ARP'
          ? 2
          : protocol === 'ICMP'
            ? 3
            : protocol === 'HTTP' || protocol === 'DNS'
              ? 7
              : 4;

    const tcpFlags = Array.isArray(raw.tcp_flags)
      ? raw.tcp_flags.map((f) => String(f).toUpperCase())
      : undefined;

    const packet: CapturedPacketEvent = {
      schema_version: '2.0',
      packet_id:
        typeof raw.packet_id === 'string' && raw.packet_id.trim()
          ? raw.packet_id.trim()
          : `pkt-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: nowIso,
      capture_node: typeof raw.capture_node === 'string' && raw.capture_node ? raw.capture_node : 'target-server',
      iface: typeof raw.iface === 'string' && raw.iface ? raw.iface : 'eth0',
      osi_layer: inferredOsi,
      protocol,
      src_ip: String(raw.src_ip),
      src_port: typeof raw.src_port === 'number' ? raw.src_port : null,
      src_mac: typeof raw.src_mac === 'string' ? raw.src_mac : null,
      dst_ip: String(raw.dst_ip),
      dst_port: typeof raw.dst_port === 'number' ? raw.dst_port : null,
      dst_mac: typeof raw.dst_mac === 'string' ? raw.dst_mac : null,
      length_bytes: typeof raw.length_bytes === 'number' && raw.length_bytes >= 0 ? raw.length_bytes : 60,
      tcp_flags: tcpFlags,
      arp_opcode: raw.arp_opcode === 'REQUEST' || raw.arp_opcode === 'REPLY' ? raw.arp_opcode : null,
      http_method: typeof raw.http_method === 'string' ? raw.http_method : null,
      http_path: typeof raw.http_path === 'string' ? raw.http_path : null,
      payload_preview: typeof raw.payload_preview === 'string' ? raw.payload_preview : undefined,
      verdict:
        raw.verdict === 'OBSERVED' || raw.verdict === 'FLAGGED' || raw.verdict === 'DROPPED'
          ? raw.verdict
          : 'OBSERVED',
      matched_rule_id: typeof raw.matched_rule_id === 'string' ? raw.matched_rule_id : null,
      blocked_by_layer: raw.blocked_by_layer ?? null,
      wireshark_filter:
        typeof raw.wireshark_filter === 'string' && raw.wireshark_filter.trim()
          ? raw.wireshark_filter.trim()
          : buildDefaultWiresharkFilter({
              protocol,
              src_ip: String(raw.src_ip),
              dst_ip: String(raw.dst_ip),
              dst_port: typeof raw.dst_port === 'number' ? raw.dst_port : null,
              http_path: typeof raw.http_path === 'string' ? raw.http_path : null,
              arp_opcode: raw.arp_opcode ?? null,
            }),
      metadata: raw.metadata,
    };

    let matchedRule: DetectionRuleDefinition | undefined;
    let observedVal: number | string = 'matched';
    let shieldBlocked = packet.verdict === 'DROPPED';
    let ruleHitMetadata: Record<string, unknown> | undefined;

    if (packet.matched_rule_id && this.rules.has(packet.matched_rule_id)) {
      matchedRule = this.rules.get(packet.matched_rule_id);
    }

    // S2: ARP Spoofing check (L2)
    if (!matchedRule && protocol === 'ARP' && packet.arp_opcode === 'REPLY') {
      const expectedMac = options?.expectedMacByIp?.[packet.src_ip]?.trim().toLowerCase();
      const observedMac = packet.src_mac?.trim().toLowerCase();
      const macMismatch = Boolean(expectedMac && observedMac && observedMac !== expectedMac);
      const isAttackerSource = Boolean(knownNodes?.attacker && packet.src_ip === knownNodes.attacker);
      const isExplicitSpoof = Boolean(packet.metadata?.spoofed) || packet.verdict !== 'OBSERVED';
      if (isExplicitSpoof || (!isAttackerSource && macMismatch)) {
        matchedRule = this.rules.get('L1-ARP-001');
        const isVictimMacMismatch = macMismatch && !isAttackerSource;
        observedVal = isVictimMacMismatch
          ? `ARP REPLY MAC mismatch (${packet.src_ip}: ${packet.src_mac} != ${expectedMac})`
          : `ARP REPLY (${packet.src_mac || 'spoofed MAC'})`;
        if (isVictimMacMismatch) {
          ruleHitMetadata = {
            arp_mac_mismatch: true,
            spoofed_ip: packet.src_ip,
            observed_mac: packet.src_mac,
            expected_mac: expectedMac,
          };
        }
        shieldBlocked = shieldBlocked || Boolean(defenseState.l1_network);
      }
    }

    // S1: SSH connection to server (port 22)
    if (!matchedRule && (protocol === 'SSH' || packet.dst_port === 22)) {
      if ((knownNodes?.attacker && packet.src_ip === knownNodes.attacker) || packet.verdict !== 'OBSERVED') {
        matchedRule = this.rules.get('L1-SSH-001');
        observedVal = `SSH -> :${packet.dst_port || 22}`;
        shieldBlocked = shieldBlocked || Boolean(defenseState.l2_os);
      }
    }

    let ruleHit: DetectionRuleHitEvent | null = null;
    if (matchedRule && matchedRule.enabled) {
      packet.matched_rule_id = matchedRule.rule_id;
      if (shieldBlocked) {
        packet.verdict = 'DROPPED';
        packet.blocked_by_layer = packet.blocked_by_layer || matchedRule.defense_layer;
      } else if (packet.verdict === 'OBSERVED') {
        packet.verdict = 'FLAGGED';
      }

      ruleHit = this.recordRuleHit(matchedRule, {
        src_ip: packet.src_ip,
        dst_ip: packet.dst_ip,
        observed_value: observedVal,
        payload_preview: packet.payload_preview || packet.http_path || `${protocol} ${packet.src_ip} -> ${packet.dst_ip}`,
        packet_id: packet.packet_id,
        mitigation_applied: packet.verdict === 'DROPPED' ? 'SHIELD_BLOCKED' : 'NONE',
        timestamp: packet.timestamp,
        cooldownKey: `pkt:${matchedRule.rule_id}:${packet.src_ip}`,
        cooldownMs: 0,
        metadata: ruleHitMetadata,
      });
    }

    this.recordPacket(packet, false);
    return { packet, rule_hit: ruleHit };
  }

  private resolveTargetHttpPort(overridePort?: number): number {
    if (typeof overridePort === 'number' && Number.isInteger(overridePort) && overridePort > 0 && overridePort <= 65535) {
      return overridePort;
    }
    const envPort = parseInt(process.env.TARGET_PORT || process.env.SERVER_PORT || '', 10);
    if (Number.isInteger(envPort) && envPort > 0 && envPort <= 65535) {
      return envPort;
    }
    return 18000;
  }

  evaluateL7Telemetry(
    log: TelemetryLog,
    defenseState: ThreeLayerDefenseState,
    nodes: { target: string; attacker: string; targetPort?: number },
  ): PacketIngestResult {
    const timestamp =
      typeof log.timestamp === 'number'
        ? new Date(log.timestamp).toISOString()
        : String(log.timestamp || new Date().toISOString());

    const payloadText =
      typeof log.payload_summary === 'string'
        ? log.payload_summary
        : JSON.stringify(log.payload_summary || {});

    const ruleMatch = log.rule_match;
    const tag = String(log.attack_tag || 'NORMAL').toUpperCase();
    const isBlocked =
      log.defense_action === 'blocked' ||
      log.defense_action === 'rate_limited' ||
      (log.status_code >= 400 && log.status_code < 500 && tag !== 'NORMAL');

    let ruleId = log.rule_id || ruleMatch?.rule_id || null;
    let l7BurstObserved: string | null = null;

    const srcIpKey = log.client_ip || nodes.attacker;
    const isHeavyEndpoint = typeof log.endpoint === 'string' && log.endpoint.includes('/api/reports/analytics');
    if (tag === 'HEAVY_DOS' || isHeavyEndpoint || log.status_code === 429) {
      const dosRule = this.rules.get('L7-DOS-001');
      const windowSec = dosRule?.window_sec || 5;
      const burst = this.updateSlidingEwma(this.l7BurstWindowByIp, `${srcIpKey}:dos`, windowSec * 1000, Date.now());
      if (!ruleId && (burst.count >= 5 || burst.surgeDetected)) {
        ruleId = 'L7-DOS-001';
        l7BurstObserved = `${burst.count} req/${windowSec}s (EWMA=${burst.ewma})`;
      } else if (ruleId === 'L7-DOS-001' || tag === 'HEAVY_DOS') {
        l7BurstObserved = `${burst.count} req/${windowSec}s`;
      }
    }

    if (!ruleId && tag === 'HEAVY_DOS') {
      ruleId = 'L7-DOS-001';
    }

    const matchedRule = ruleId ? this.rules.get(ruleId) : undefined;
    const verdict: PacketVerdict =
      matchedRule && matchedRule.enabled ? (isBlocked ? 'DROPPED' : 'FLAGGED') : 'OBSERVED';

    // Estimated HTTP telemetry summary payload length (not raw L2/TCP wire bytes)
    const summaryBytes = Math.max(Buffer.byteLength(payloadText, 'utf8'), 64);
    const dstPort = this.resolveTargetHttpPort(nodes.targetPort);

    const packet: CapturedPacketEvent = {
      schema_version: '2.0',
      packet_id: log.id || `http-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp,
      capture_node: 'l7-http-interceptor',
      iface: 'http-l7',
      osi_layer: 7,
      protocol: 'HTTP',
      src_ip: log.client_ip || nodes.attacker,
      src_port: null,
      dst_ip: log.server_ip || nodes.target,
      dst_port: dstPort,
      length_bytes: summaryBytes,
      http_method: log.method,
      http_path: log.endpoint,
      payload_preview: (ruleMatch?.offending_payload || payloadText).slice(0, 180),
      verdict,
      matched_rule_id: matchedRule && matchedRule.enabled ? matchedRule.rule_id : null,
      blocked_by_layer: verdict === 'DROPPED' ? matchedRule?.defense_layer || 'L3_APP' : null,
      wireshark_filter: buildDefaultWiresharkFilter({
        protocol: 'HTTP',
        src_ip: log.client_ip || nodes.attacker,
        dst_ip: log.server_ip || nodes.target,
        dst_port: dstPort,
        http_path: log.endpoint,
      }),
      metadata: {
        status_code: log.status_code,
        response_time_ms: log.response_time,
        defense_action: log.defense_action,
        matched_patterns: ruleMatch?.matched_patterns,
        summary_bytes: summaryBytes,
      },
    };

    let ruleHit: DetectionRuleHitEvent | null = null;
    if (matchedRule && matchedRule.enabled) {
      const observedValue =
        ruleMatch?.observed_value !== undefined
          ? ruleMatch.observed_value
          : l7BurstObserved || `HTTP ${log.status_code} (${tag})`;

      const mitigation = isBlocked
        ? log.defense_action === 'blocked' && !defenseState.l3_app
          ? 'AUTO_BLOCKED'
          : 'SHIELD_BLOCKED'
        : 'NONE';

      ruleHit = this.recordRuleHit(matchedRule, {
        src_ip: packet.src_ip,
        dst_ip: packet.dst_ip,
        observed_value: observedValue,
        payload_preview: packet.payload_preview,
        packet_id: packet.packet_id,
        mitigation_applied: mitigation,
        timestamp,
        cooldownKey: matchedRule.rule_id === 'L7-DOS-001' ? `l7:${matchedRule.rule_id}:${packet.src_ip}` : undefined,
        cooldownMs: matchedRule.rule_id === 'L7-DOS-001' ? 1000 : 0,
        metadata: {
          endpoint: log.endpoint,
          status_code: log.status_code,
          matched_patterns: ruleMatch?.matched_patterns,
        },
      });
    }

    this.recordPacket(packet, true);
    return { packet, rule_hit: ruleHit };
  }

  evaluateHostTelemetry(
    payload: {
      arp_table?: ArpCacheEntry[];
      reverse_shell?: { active?: boolean; shell_cmd?: string | null; hacker_ip?: string };
    },
    defenseState: ThreeLayerDefenseState,
    nodes: { target: string; attacker: string },
  ): DetectionRuleHitEvent[] {
    const newHits: DetectionRuleHitEvent[] = [];

    const arpRule = this.rules.get('L1-ARP-001');
    if (arpRule && Array.isArray(payload.arp_table)) {
      const spoofedEntries = payload.arp_table.filter((entry) => Boolean(entry.spoofed));
      if (spoofedEntries.length > 0) {
        const first = spoofedEntries[0];
        const hit = this.recordRuleHit(arpRule, {
          src_ip: nodes.attacker,
          dst_ip: first.ip || nodes.target,
          observed_value: `${spoofedEntries.length} spoofed MAC (${first.mac})`,
          payload_preview: `ARP ${first.ip}: mac=${first.mac} != expected=${first.expected_mac || 'unknown'}`,
          mitigation_applied: defenseState.l1_network ? 'SHIELD_BLOCKED' : 'NONE',
          cooldownKey: `host:L1-ARP-001:${first.ip}`,
          cooldownMs: 3000,
        });
        if (hit) newHits.push(hit);
      }
    }

    const sshRule = this.rules.get('L1-SSH-001');
    if (sshRule && payload.reverse_shell?.active) {
      const hit = this.recordRuleHit(sshRule, {
        src_ip: payload.reverse_shell.hacker_ip || nodes.attacker,
        dst_ip: nodes.target,
        observed_value: 'SSH session active',
        payload_preview: payload.reverse_shell.shell_cmd || 'Active SSH session on target',
        mitigation_applied: defenseState.l2_os ? 'SHIELD_BLOCKED' : 'NONE',
        cooldownKey: 'host:L1-SSH-001',
        cooldownMs: 3000,
      });
      if (hit) newHits.push(hit);
    }

    return newHits;
  }

  evaluateSshAuditEvent(
    event: SshAuditEvent,
    session: SshTrackedSession,
    defenseState: ThreeLayerDefenseState,
    targetIp: string,
  ): DetectionRuleHitEvent | null {
    const sshRule = this.rules.get('L1-SSH-001');
    if (!sshRule || !sshRule.enabled) return null;
    if (!session.suspicious && event.event_type !== 'AUTH_FAILED') return null;

    const blocked = event.event_type === 'AUTH_FAILED' || Boolean(session.contained || defenseState.l2_os);
    const anomalyLabel = session.anomalies.length > 0 ? session.anomalies.join('+') : event.event_type;
    const fpLabel = session.fingerprint ? ` [${session.fingerprint.slice(0, 19)}…]` : '';
    const detail =
      event.command ||
      (event.file_path ? `SFTP ${event.file_path}` : `${event.event_type} ${session.user}@${session.src_ip}${fpLabel}`);

    return this.recordRuleHit(sshRule, {
      src_ip: session.src_ip,
      dst_ip: targetIp,
      observed_value: `${anomalyLabel}${fpLabel}`,
      payload_preview: detail.slice(0, 180),
      mitigation_applied: blocked ? 'SHIELD_BLOCKED' : 'NONE',
      timestamp: event.timestamp,
      cooldownKey: `ssh-audit:${session.session_id}:${event.event_type}`,
      cooldownMs: event.event_type === 'AUTH_ACCEPTED' || event.event_type === 'SFTP_ACCESS' ? 0 : 1200,
      metadata: {
        session_id: session.session_id,
        fingerprint: session.fingerprint,
        anomalies: session.anomalies,
        event_type: event.event_type,
      },
    });
  }

  evaluateAttackEvent(
    event: AttackEvent,
    defenseState: ThreeLayerDefenseState,
  ): DetectionRuleHitEvent | null {
    const p = (event.payload || {}) as Record<string, unknown>;
    const isActionable =
      p.state === 'RUNNING' || p.type === 'progress' || p.type === 'result' || p.state === 'COMPLETED';
    if (!isActionable) return null;

    const scenarioRuleMap: Record<AttackEvent['scenario'], string> = {
      S1: 'L1-SSH-001',
      S2: 'L1-ARP-001',
      S3: 'L7-DOS-001',
    };
    const rule = this.rules.get(scenarioRuleMap[event.scenario]);
    if (!rule) return null;

    const resultObj =
      typeof p.result === 'object' && p.result !== null ? (p.result as Record<string, unknown>) : {};
    const outcomeBlocked = resultObj.outcome === 'BLOCKED';
    const shieldBlocked =
      outcomeBlocked ||
      (rule.defense_layer === 'L1_NETWORK' && defenseState.l1_network) ||
      (rule.defense_layer === 'L2_OS' && defenseState.l2_os) ||
      (rule.defense_layer === 'L3_APP' && Boolean(defenseState.l3_app));

    const summary =
      typeof resultObj.summary === 'string'
        ? resultObj.summary
        : `Attacker ${event.scenario} (${String(p.state || p.type || event.event_type)})`;

    return this.recordRuleHit(rule, {
      src_ip: event.source_ip,
      dst_ip: event.target_ip,
      observed_value: `${event.scenario} ${String(resultObj.outcome || p.state || p.type || 'ACTIVE')}`,
      payload_preview: summary,
      mitigation_applied: shieldBlocked ? 'SHIELD_BLOCKED' : 'NONE',
      timestamp: event.timestamp,
      cooldownKey: `atk:${event.run_id}:${rule.rule_id}`,
      cooldownMs: 1200,
      metadata: {
        run_id: event.run_id,
        scenario: event.scenario,
        execution_mode: event.execution_mode,
      },
    });
  }

  recordAttackEventPacket(
    event: AttackEvent,
    defenseState: ThreeLayerDefenseState,
    ruleHit: DetectionRuleHitEvent | null,
  ): CapturedPacketEvent | null {
    const p = (event.payload || {}) as Record<string, unknown>;
    const step = String(p.state || p.type || event.event_type || '').toUpperCase();
    if (!new Set(['STARTING', 'RUNNING', 'PROGRESS', 'RESULT', 'COMPLETED', 'FAILED', 'STOPPED']).has(step)) {
      return null;
    }

    const scenarioMeta: Record<
      AttackEvent['scenario'],
      {
        protocol: PacketProtocol;
        osi_layer: OsiLayerNumber;
        dst_port: number | null;
        arp_opcode?: 'REQUEST' | 'REPLY';
        rule_id: string;
        defense_layer: DefenseLayerCode;
      }
    > = {
      S1: { protocol: 'SSH', osi_layer: 7, dst_port: 22, rule_id: 'L1-SSH-001', defense_layer: 'L2_OS' },
      S2: { protocol: 'ARP', osi_layer: 2, dst_port: null, arp_opcode: 'REPLY', rule_id: 'L1-ARP-001', defense_layer: 'L1_NETWORK' },
      S3: { protocol: 'HTTP', osi_layer: 7, dst_port: this.resolveTargetHttpPort(), rule_id: 'L7-DOS-001', defense_layer: 'L3_APP' },
    };

    const meta = scenarioMeta[event.scenario];
    if (!meta) return null;
    const resultObj =
      typeof p.result === 'object' && p.result !== null ? (p.result as Record<string, unknown>) : {};
    const outcomeBlocked = resultObj.outcome === 'BLOCKED';
    const shieldBlocked =
      outcomeBlocked ||
      ruleHit?.mitigation_applied === 'AUTO_BLOCKED' ||
      ruleHit?.mitigation_applied === 'SHIELD_BLOCKED' ||
      (meta.defense_layer === 'L1_NETWORK' && defenseState.l1_network) ||
      (meta.defense_layer === 'L2_OS' && defenseState.l2_os) ||
      (meta.defense_layer === 'L3_APP' && Boolean(defenseState.l3_app));

    const verdict: PacketVerdict = shieldBlocked ? 'DROPPED' : 'FLAGGED';
    const summaryText =
      typeof resultObj.summary === 'string'
        ? resultObj.summary
        : typeof p.stage === 'string'
          ? `${event.scenario} · ${p.stage} (${step})`
          : `Attacker ${event.scenario} · ${step} (run ${event.run_id.slice(0, 8)})`;

    const packet: CapturedPacketEvent = {
      schema_version: '2.0',
      packet_id: `atk-${event.event_id}`,
      timestamp: event.timestamp || new Date().toISOString(),
      capture_node: 'attacker-event-stream',
      iface: 'eth0',
      osi_layer: meta.osi_layer,
      protocol: meta.protocol,
      src_ip: event.source_ip,
      src_port: null,
      dst_ip: event.target_ip,
      dst_port: meta.dst_port,
      length_bytes: Math.max(JSON.stringify(p).length, 64),
      arp_opcode: meta.arp_opcode,
      http_method: event.scenario,
      http_path: `/attacker/${event.scenario.toLowerCase()}/${step.toLowerCase()}`,
      payload_preview: summaryText.slice(0, 180),
      verdict,
      matched_rule_id: ruleHit?.rule_id || meta.rule_id,
      blocked_by_layer: verdict === 'DROPPED' ? meta.defense_layer : null,
      wireshark_filter: buildDefaultWiresharkFilter({
        protocol: meta.protocol,
        src_ip: event.source_ip,
        dst_ip: event.target_ip,
        dst_port: meta.dst_port,
        arp_opcode: meta.arp_opcode,
      }),
      metadata: {
        run_id: event.run_id,
        scenario: event.scenario,
        event_type: event.event_type,
        step,
        execution_mode: event.execution_mode,
        outcome: resultObj.outcome ?? null,
      },
    };

    this.recordPacket(packet, false);
    return packet;
  }
}
