import type {
  ArpCacheEntry,
  CapturedPacketEvent,
  DefenseLayerCode,
  DetectionRuleDefinition,
  DetectionRuleHitEvent,
  OsiLayerNumber,
  PacketProtocol,
  PacketVerdict,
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
 * Tập luật phát hiện đa lớp chuẩn hóa (F2-T1):
 * - Lớp 1 (L1_NETWORK / OSI L2, L4): ARP Spoof, TCP SYN Flood
 * - Lớp 2 (L2_OS / OS Kernel): File Descriptor Exhaustion (lsof), SSH Chain (S1), Suspicious Process / Reverse Shell
 * - Lớp 3 (L3_APP / OSI L7): Khớp 100% Rule ID với L7_RULE_CATALOG (F2-T3 của Target App ElectroShop)
 */
export function createDefaultDetectionRules(): DetectionRuleDefinition[] {
  return [
    // --- LAYER 1: NETWORK (OSI L2 & L4) ---
    {
      rule_id: 'L1-ARP-001',
      name: 'ARP Cache Spoofing / MAC Mismatch',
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
      rule_id: 'L1-SYN-001',
      name: 'TCP SYN Flood / Backlog Overflow',
      description: 'Phát hiện số kết nối bán mở SYN_RECV hoặc tốc độ gói TCP SYN (không có ACK) vượt ngưỡng cho phép trong cửa sổ 5 giây.',
      attack_category: 'SYN_FLOOD',
      defense_layer: 'L1_NETWORK',
      osi_layer: 4,
      metric: 'syn_recv_or_pps',
      threshold_label: 'SYN_RECV >= 20 or >= 25 SYN/5s',
      threshold_value: 20,
      window_sec: 5,
      severity: 'CRITICAL',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
    {
      rule_id: 'L1-SSH-001',
      name: 'Unauthorized SSH Chain / Lateral Access',
      description: 'Phát hiện lưu lượng thiết lập phiên SSH nối tiếp (S1 SSH Chain) vào cổng 22 từ node tấn công.',
      attack_category: 'SSH_CHAIN',
      defense_layer: 'L2_OS',
      osi_layer: 'OS',
      metric: 'ssh_probe_or_chain',
      threshold_label: 'SSH attempt from attacker >= 1',
      threshold_value: 1,
      window_sec: 10,
      severity: 'HIGH',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },

    // --- LAYER 2: OS & KERNEL ---
    {
      rule_id: 'L2-FD-001',
      name: 'File Descriptor Exhaustion (lsof / RLIMIT_NOFILE)',
      description: 'Phát hiện tỷ lệ File Descriptor đang mở trên giới hạn tối đa (open_fds / max_fds) vượt ngưỡng cảnh báo nhân Linux.',
      attack_category: 'FD_EXHAUSTION',
      defense_layer: 'L2_OS',
      osi_layer: 'OS',
      metric: 'fd_usage_ratio',
      threshold_label: 'open_fds / max_fds >= 55% (CRITICAL >= 85%)',
      threshold_value: 0.55,
      severity: 'CRITICAL',
      enabled: true,
      default_action: 'AUTO_ENABLE_SHIELD',
    },
    {
      rule_id: 'L2-PROC-001',
      name: 'Suspicious Child Shell / Reverse Shell Spawn',
      description: 'Phát hiện tiến trình con bất thường (/bin/sh, nc -e, bash -i) phát sinh từ tiến trình ứng dụng trên cây pstree.',
      attack_category: 'REVERSE_SHELL',
      defense_layer: 'L2_OS',
      osi_layer: 'OS',
      metric: 'suspicious_process_count',
      threshold_label: 'Suspicious process >= 1 (nc / sh)',
      threshold_value: 1,
      severity: 'CRITICAL',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },

    // --- LAYER 3: APPLICATION (OSI L7 — Đồng bộ 100% Rule ID từ F2-T3 l7-rule-matcher.ts) ---
    {
      rule_id: 'L7-SQLI-001',
      name: 'SQL Injection Signature (Auth / Query)',
      description: 'Phát hiện ký tự đóng chuỗi, comment SQL (--, /*), mệnh đề OR/UNION SELECT nhằm vượt xác thực hoặc trích xuất SQLite.',
      attack_category: 'SQL_INJECTION',
      defense_layer: 'L3_APP',
      osi_layer: 7,
      metric: 'sqli_signature_match',
      threshold_label: 'Signature match >= 1 SQLi pattern',
      threshold_value: 1,
      severity: 'CRITICAL',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
    {
      rule_id: 'L7-CMDI-001',
      name: 'OS Command Injection Metacharacters',
      description: 'Phát hiện ký tự nối/điều hướng lệnh Shell (;, |, &, $, `, >, <) trong tham số HTTP nhằm thực thi lệnh OS.',
      attack_category: 'COMMAND_INJECTION',
      defense_layer: 'L3_APP',
      osi_layer: 7,
      metric: 'cmdi_metachar_match',
      threshold_label: 'Shell metacharacter >= 1',
      threshold_value: 1,
      severity: 'CRITICAL',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
    {
      rule_id: 'L7-TRAV-001',
      name: 'Directory Path Traversal Sequence',
      description: 'Phát hiện chuỗi leo thang thư mục (../, ..\\, %2e%2e) hoặc đường dẫn nhạy cảm (/etc/passwd, /proc/) trên API tải file.',
      attack_category: 'PATH_TRAVERSAL',
      defense_layer: 'L3_APP',
      osi_layer: 7,
      metric: 'traversal_pattern_match',
      threshold_label: 'Traversal sequence >= 1',
      threshold_value: 1,
      severity: 'HIGH',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
    {
      rule_id: 'L7-EXFIL-001',
      name: 'Confidential Document Exfiltration',
      description: 'Phát hiện truy cập trái phép tài liệu mật R&D (CONFIDENTIAL) trên tầng ứng dụng L7.',
      attack_category: 'DATA_EXFILTRATION',
      defense_layer: 'L3_APP',
      osi_layer: 7,
      metric: 'confidential_access_count',
      threshold_label: 'Confidential document access >= 1',
      threshold_value: 1,
      severity: 'CRITICAL',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
    {
      rule_id: 'L7-DOS-001',
      name: 'Heavy CPU Endpoint DoS / Burst Rate',
      description: 'Phát hiện gửi tham số tính toán CPU nặng (iterations >= 50,000) hoặc spam tốc độ cao vào endpoint báo cáo.',
      attack_category: 'HEAVY_DOS',
      defense_layer: 'L3_APP',
      osi_layer: 7,
      metric: 'heavy_dos_iterations_or_rps',
      threshold_label: 'iterations >= 50000 or >= 5 req / 5s',
      threshold_value: 50000,
      window_sec: 5,
      severity: 'HIGH',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
    {
      rule_id: 'L7-BRUTE-001',
      name: 'Credential Brute-Force & Rate Limit Abuse',
      description: 'Phát hiện chuỗi đăng nhập thất bại liên tiếp hoặc vi phạm ngưỡng Dynamic Rate Limit (HTTP 429).',
      attack_category: 'BRUTE_FORCE',
      defense_layer: 'L3_APP',
      osi_layer: 7,
      metric: 'failed_auth_or_429',
      threshold_label: '>= 3 failed auth / 10s or HTTP 429',
      threshold_value: 3,
      window_sec: 10,
      severity: 'HIGH',
      enabled: true,
      default_action: 'AUTO_BLOCK_IP',
    },
  ];
}

const SQLI_REGEX = /('\s*(--|#|\/\*)|\b(?:or|and)\b\s+['"]?\w+['"]?\s*=\s*['"]?\w+['"]?|\bunion\b\s+(?:all\s+)?\bselect\b)/i;
const CMDI_REGEX = /(?:;|&&|\|\||\||`|\$\(|nc\s+-e|\/bin\/sh)/i;
const TRAV_REGEX = /(?:\.\.\/|\.\.\\|%2e%2e|\/etc\/passwd)/i;

/**
 * EC-SQLI-01: Chuẩn hóa chuỗi HTTP trước khi kiểm tra signature SQLi/CMDi/Traversal:
 * - Giải mã URL an toàn tối đa 2 vòng (bọc try/catch chống crash khi gặp chuỗi %ZZ lỗi format)
 * - Thay comment SQL inline (/*...*\/) bằng khoảng trắng và gộp whitespace thừa
 */
export function normalizeHttpInspectText(raw: string): string {
  let text = String(raw || '');
  for (let round = 0; round < 2; round += 1) {
    if (!/%[0-9a-fA-F]{2}/.test(text) && !text.includes('+')) break;
    const withSpaces = text.replace(/\+/g, ' ');
    try {
      const decoded = decodeURIComponent(withSpaces);
      if (decoded === text) break;
      text = decoded;
    } catch {
      const partial = withSpaces.replace(/%[0-9a-fA-F]{2}/g, (hex) => {
        try {
          return decodeURIComponent(hex);
        } catch {
          return hex;
        }
      });
      if (partial === text) break;
      text = partial;
    }
  }
  return text
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function buildDefaultWiresharkFilter(pkt: {
  protocol: string;
  src_ip: string;
  dst_ip: string;
  dst_port?: number | null;
  tcp_flags?: string[];
  http_path?: string | null;
  arp_opcode?: string | null;
}): string {
  const proto = pkt.protocol.toUpperCase();
  if (proto === 'ARP') {
    return pkt.arp_opcode === 'REPLY'
      ? `arp.opcode == 2 && arp.src.proto_ipv4 == ${pkt.src_ip}`
      : `arp && (arp.src.proto_ipv4 == ${pkt.src_ip} || arp.dst.proto_ipv4 == ${pkt.dst_ip})`;
  }
  if (proto === 'TCP') {
    const flags = (pkt.tcp_flags || []).map((f) => f.toUpperCase());
    if (flags.includes('RST')) {
      return `tcp.flags.reset == 1 && ip.src == ${pkt.src_ip}`;
    }
    if (flags.includes('SYN') && !flags.includes('ACK')) {
      return `tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == ${pkt.src_ip}`;
    }
    return pkt.dst_port
      ? `tcp.port == ${pkt.dst_port} && ip.addr == ${pkt.src_ip}`
      : `tcp && ip.src == ${pkt.src_ip}`;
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

function normalizeIpForMatch(ip: string): string {
  const cleaned = String(ip || '').trim().replace(/^::ffff:/, '');
  return cleaned === '::1' ? '127.0.0.1' : cleaned;
}

export class DetectionRulesEngine {
  private readonly rules = new Map<string, DetectionRuleDefinition>();
  private readonly hits: RingBuffer<DetectionRuleHitEvent>;
  private readonly packets: RingBuffer<CapturedPacketEvent>;
  private readonly synWindowByIp = new Map<string, EwmaWindowState>();
  private readonly synWindowByDst = new Map<string, EwmaWindowState>();
  private readonly synSourcesByDst = new Map<string, Map<string, number>>();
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
    by_layer: {
      L1_NETWORK: 0,
      L2_OS: 0,
      L3_APP: 0,
    },
    mitigated_by_layer: {
      L1_NETWORK: 0,
      L2_OS: 0,
      L3_APP: 0,
    },
    unmitigated_by_layer: {
      L1_NETWORK: 0,
      L2_OS: 0,
      L3_APP: 0,
    },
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
    if (typeof patch.enabled === 'boolean') {
      rule.enabled = patch.enabled;
    }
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
    if (filters?.layer) {
      list = list.filter((h) => h.defense_layer === filters.layer);
    }
    if (filters?.rule_id) {
      list = list.filter((h) => h.rule_id === filters.rule_id);
    }
    if (typeof filters?.limit === 'number' && filters.limit > 0) {
      list = list.slice(-filters.limit);
    }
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
    if (typeof filters?.limit === 'number' && filters.limit > 0) {
      list = list.slice(-filters.limit);
    }
    return list;
  }

  getPacketStats(): PacketCaptureStats {
    return {
      ...this.packetCounters,
      by_protocol: { ...this.packetCounters.by_protocol },
    };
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

  /**
   * Cập nhật thống kê khi Auto-Mitigation nâng trạng thái của 1 Rule Hit từ NONE sang AUTO_BLOCKED / SHIELD_BLOCKED
   */
  markHitMitigated(hit: DetectionRuleHitEvent, previousMitigation: DetectionRuleHitEvent['mitigation_applied']) {
    if (previousMitigation === 'NONE' && hit.mitigation_applied !== 'NONE') {
      this.ruleCounters.unmitigated_hits = Math.max(0, this.ruleCounters.unmitigated_hits - 1);
      this.ruleCounters.mitigated_hits += 1;
      const layer = hit.defense_layer;
      this.ruleCounters.unmitigated_by_layer[layer] = Math.max(
        0,
        (this.ruleCounters.unmitigated_by_layer[layer] || 0) - 1,
      );
      this.ruleCounters.mitigated_by_layer[layer] =
        (this.ruleCounters.mitigated_by_layer[layer] || 0) + 1;
    }
  }

  /**
   * BF-01: Nâng cấp verdict của một gói tin đã ghi nhận sang DROPPED khi Auto-Mitigation
   * vừa kích hoạt chặn trong cùng batch, giữ đồng bộ tuyệt đối giữa packet và packetCounters.
   */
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

  /**
   * CORR-06: Đăng ký callback nhận mọi tín hiệu vi phạm luật (kể cả khi bị Adaptive Cooldown gộp)
   * để MultiLayerCorrelationEngine không bao giờ bỏ sót lớp tấn công mới.
   */
  setRuleSignalListener(listener: ((signal: RuleSignalEvent) => void) | null) {
    this.ruleSignalListener = listener;
  }

  /**
   * EC-DOS-02: Xóa toàn bộ cửa sổ Adaptive Cooldown khi bật Auto-Mitigation từ OFF -> ON
   * để lần vi phạm kế tiếp kích hoạt chặn IP ngay lập tức thay vì bị trễ theo cooldown cũ.
   */
  clearCooldowns() {
    this.lastHitCooldown.clear();
  }

  reset() {
    this.packets.clear();
    this.hits.clear();
    this.synWindowByIp.clear();
    this.synWindowByDst.clear();
    this.synSourcesByDst.clear();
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

  /**
   * Sliding Window + EWMA rate tracker với giới hạn số lượng key (chống memory leak khi spoof IP)
   */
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
    // Cập nhật EWMA theo chu kỳ >= 1000ms để đường nền không bị kéo lên ngay tức thì trong 1 burst ngắn
    let nextEwma = prevEwma;
    let nextSampleMs = existing.lastSampleMs;
    if (prevEwma === 0 && count === 1) {
      nextEwma = 1;
      nextSampleMs = nowMs;
    } else if (nowMs - existing.lastSampleMs >= 1000) {
      nextEwma =
        DetectionRulesEngine.EWMA_ALPHA * count +
        (1 - DetectionRulesEngine.EWMA_ALPHA) * prevEwma;
      nextSampleMs = nowMs;
    }

    store.set(key, {
      timestamps: filtered,
      ewma: Number(nextEwma.toFixed(2)),
      lastSampleMs: nextSampleMs,
    });

    // Đột biến EWMA: tốc độ hiện tại vượt >= 2.5 lần đường nền và vượt sàn an toàn (chống false-positive)
    const surgeDetected = prevEwma >= 1 && count >= Math.max(8, Math.ceil(prevEwma * 2.5));
    return { count, ewma: Number(nextEwma.toFixed(2)), surgeDetected };
  }

  /**
   * EC-S2-01: Theo dõi số lượng src_ip phân biệt đang gửi TCP SYN vào cùng 1 dst_ip trong cửa sổ trượt
   * (có giới hạn kích thước chống memory leak khi bị Random Source IP Spoofing).
   */
  private recordSynSourceForDst(
    dstIp: string,
    srcIp: string,
    windowMs: number,
    nowMs: number,
  ): number {
    if (
      this.synSourcesByDst.size >= DetectionRulesEngine.MAX_TRACKED_KEYS &&
      !this.synSourcesByDst.has(dstIp)
    ) {
      const oldestDst = this.synSourcesByDst.keys().next().value;
      if (oldestDst !== undefined) this.synSourcesByDst.delete(oldestDst);
    }

    let sources = this.synSourcesByDst.get(dstIp);
    if (!sources) {
      sources = new Map<string, number>();
      this.synSourcesByDst.set(dstIp, sources);
    }

    for (const [trackedIp, lastSeenMs] of sources.entries()) {
      if (nowMs - lastSeenMs > windowMs) {
        sources.delete(trackedIp);
      }
    }

    sources.delete(srcIp);
    sources.set(srcIp, nowMs);
    if (sources.size > DetectionRulesEngine.MAX_TRACKED_KEYS) {
      const oldestSrc = sources.keys().next().value;
      if (oldestSrc !== undefined) sources.delete(oldestSrc);
    }

    return sources.size;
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
      if (
        this.lastHitCooldown.size >= DetectionRulesEngine.MAX_TRACKED_KEYS &&
        !this.lastHitCooldown.has(params.cooldownKey)
      ) {
        const oldestKey = this.lastHitCooldown.keys().next().value;
        if (oldestKey !== undefined) this.lastHitCooldown.delete(oldestKey);
      }

      const prev = this.lastHitCooldown.get(params.cooldownKey);
      if (prev && nowMs - prev.lastEmitMs < prev.currentCooldownMs) {
        // Adaptive Deduplication: gộp cảnh báo trong cửa sổ cooldown nhưng vẫn đếm chính xác hit thật
        prev.suppressedCount += 1;
        this.ruleCounters.total_hits += 1;
        this.ruleCounters.suppressed_hits += 1;
        this.ruleCounters.by_layer[rule.defense_layer] =
          (this.ruleCounters.by_layer[rule.defense_layer] || 0) + 1;
        this.ruleCounters.by_rule[rule.rule_id] = (this.ruleCounters.by_rule[rule.rule_id] || 0) + 1;
        if (isMitigated) {
          this.ruleCounters.mitigated_hits += 1;
          this.ruleCounters.mitigated_by_layer[rule.defense_layer] =
            (this.ruleCounters.mitigated_by_layer[rule.defense_layer] || 0) + 1;
        } else {
          this.ruleCounters.unmitigated_hits += 1;
          this.ruleCounters.unmitigated_by_layer[rule.defense_layer] =
            (this.ruleCounters.unmitigated_by_layer[rule.defense_layer] || 0) + 1;
        }
        if (
          this.ruleSignalListener &&
          !params.metadata?.distributed_spoofed_syn &&
          !params.metadata?.arp_mac_mismatch
        ) {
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
    this.ruleCounters.by_layer[rule.defense_layer] =
      (this.ruleCounters.by_layer[rule.defense_layer] || 0) + 1;
    this.ruleCounters.by_rule[rule.rule_id] = (this.ruleCounters.by_rule[rule.rule_id] || 0) + 1;
    if (isMitigated) {
      this.ruleCounters.mitigated_hits += 1;
      this.ruleCounters.mitigated_by_layer[rule.defense_layer] =
        (this.ruleCounters.mitigated_by_layer[rule.defense_layer] || 0) + 1;
    } else {
      this.ruleCounters.unmitigated_hits += 1;
      this.ruleCounters.unmitigated_by_layer[rule.defense_layer] =
        (this.ruleCounters.unmitigated_by_layer[rule.defense_layer] || 0) + 1;
    }

    if (
      this.ruleSignalListener &&
      !params.metadata?.distributed_spoofed_syn &&
      !params.metadata?.arp_mac_mismatch
    ) {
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

  /**
   * 1) Tiếp nhận gói tin thật từ Packet Sniffer Agent (TV2 Scapy/tcpdump/libpcap) qua POST /api/telemetry/packets
   * Thực hiện đúng quy trình: ĐỌC (Capture) -> PHÂN TÍCH (Rule Engine) -> GẮN TRẠNG THÁI ĐÁNH CHẶN (OBSERVED / FLAGGED / DROPPED)
   */
  ingestCapturedPacket(
    raw: Partial<CapturedPacketEvent>,
    defenseState: ThreeLayerDefenseState,
    knownNodes?: { attacker?: string; target?: string; client?: string },
    options?: {
      suppressSshRule?: boolean;
      whitelistIps?: string[];
      expectedMacByIp?: Record<string, string>;
      nowMs?: number;
    },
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
              tcp_flags: tcpFlags,
              http_path: typeof raw.http_path === 'string' ? raw.http_path : null,
              arp_opcode: raw.arp_opcode ?? null,
            }),
      metadata: raw.metadata,
    };

    // --- PHÂN TÍCH TẬP LUẬT TRÊN GÓI TIN THẬT ---
    let matchedRule: DetectionRuleDefinition | undefined;
    let observedVal: number | string = 'matched';
    let shieldBlocked = packet.verdict === 'DROPPED';
    let distributedSpoofedSyn = false;
    let ruleHitMetadata: Record<string, unknown> | undefined;

    // Nếu agent đã gắn sẵn matched_rule_id hợp lệ -> dùng trực tiếp
    if (packet.matched_rule_id && this.rules.has(packet.matched_rule_id)) {
      matchedRule = this.rules.get(packet.matched_rule_id);
    }

    // 1. ARP Spoofing check (L2) — EC-S5-01: so sánh src_mac với expected_mac của node hợp lệ
    if (!matchedRule && protocol === 'ARP' && packet.arp_opcode === 'REPLY') {
      const expectedMac = options?.expectedMacByIp?.[packet.src_ip]?.trim().toLowerCase();
      const observedMac = packet.src_mac?.trim().toLowerCase();
      const macMismatch = Boolean(expectedMac && observedMac && observedMac !== expectedMac);
      const isAttackerSource = Boolean(knownNodes?.attacker && packet.src_ip === knownNodes.attacker);
      const isExplicitSpoof = Boolean(packet.metadata?.spoofed) || packet.verdict !== 'OBSERVED';
      // Gói ARP REPLY hợp lệ do chính Attacker trả lời cho IP của chính nó (ví dụ trả lời ARP probe của Linux kernel
      // sau vài đợt SYN flood) không phải ARP Spoofing/MitM. Chỉ nổ L1-ARP-001 khi có cờ spoofed/verdict bất thường
      // hoặc khi gói tin giả mạo IP của node nạn nhân (Client/Target/Monitor) với MAC lệch expected_mac.
      const isSuspiciousArp = isExplicitSpoof || (!isAttackerSource && macMismatch);
      if (isSuspiciousArp) {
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

    // 2. TCP SYN Flood burst check (L4) — Sliding Window + EWMA Surge Detection
    // EC-S2-01: Bổ sung synWindowByDst song song với synWindowByIp để bắt Random Source IP Spoofing
    // EC-S2-02: Gắn cờ whitelist_spoof_suspected nếu src_ip nằm trong Monitor Whitelist
    // EC-S2-03: Giữ chặt điều kiện SYN && !ACK và hết hạn cửa sổ theo timestamp gói tin / nowMs
    if (!matchedRule && protocol === 'TCP' && tcpFlags?.includes('SYN') && !tcpFlags.includes('ACK')) {
      const parsedRawTs = typeof raw.timestamp === 'string' && raw.timestamp ? Date.parse(raw.timestamp) : NaN;
      const nowMs =
        typeof options?.nowMs === 'number' && Number.isFinite(options.nowMs)
          ? options.nowMs
          : Number.isFinite(parsedRawTs)
            ? parsedRawTs
            : Date.now();
      const synRule = this.rules.get('L1-SYN-001');
      const windowSec = synRule?.window_sec || 5;
      const windowMs = windowSec * 1000;
      const threshold = typeof synRule?.threshold_value === 'number' ? synRule.threshold_value : 20;
      const ipTracker = this.updateSlidingEwma(this.synWindowByIp, packet.src_ip, windowMs, nowMs);
      const dstTracker = this.updateSlidingEwma(this.synWindowByDst, packet.dst_ip, windowMs, nowMs);
      const uniqueSrcIps = this.recordSynSourceForDst(packet.dst_ip, packet.src_ip, windowMs, nowMs);

      const ipTriggered = ipTracker.count >= threshold || ipTracker.surgeDetected;
      const dstTriggered = dstTracker.count >= threshold;
      const preFlagged = packet.verdict !== 'OBSERVED';

      if (ipTriggered || dstTriggered || preFlagged) {
        matchedRule = synRule;
        distributedSpoofedSyn = !ipTriggered && dstTriggered && uniqueSrcIps >= 2;

        const normSrcIp = normalizeIpForMatch(packet.src_ip);
        const whitelistSet = new Set(
          (options?.whitelistIps || []).map((ip) => normalizeIpForMatch(ip)).filter(Boolean),
        );
        const whitelistSpoofSuspected =
          !distributedSpoofedSyn &&
          (whitelistSet.has(normSrcIp) || normSrcIp === 'localhost');

        if (distributedSpoofedSyn) {
          observedVal = `${dstTracker.count} SYN / ${windowSec}s (${uniqueSrcIps} spoofed src IPs -> ${packet.dst_ip})`;
          ruleHitMetadata = {
            distributed_spoofed_syn: true,
            dst_ip: packet.dst_ip,
            dst_syn_count: dstTracker.count,
            dst_syn_ewma: dstTracker.ewma,
            unique_src_ips: uniqueSrcIps,
            src_ip_syn_count: ipTracker.count,
          };
        } else {
          observedVal =
            ipTracker.surgeDetected && ipTracker.count < threshold
              ? `${ipTracker.count} SYN/${windowSec}s (EWMA surge, base=${ipTracker.ewma})`
              : `${ipTracker.count} SYN / ${windowSec}s`;
          if (whitelistSpoofSuspected) {
            ruleHitMetadata = {
              whitelist_spoof_suspected: true,
              spoofed_whitelist_ip: packet.src_ip,
              src_mac: packet.src_mac ?? null,
              dst_ip: packet.dst_ip,
            };
          }
        }
        shieldBlocked = shieldBlocked || Boolean(defenseState.l1_network || defenseState.l2_os);
      }
    }

    // 4. SSH probe check (bỏ qua khi S3 FD Exhaustion đang chạy qua phiên SSH để tránh false-positive L1-SSH-001)
    if (!matchedRule && !options?.suppressSshRule && (protocol === 'SSH' || packet.dst_port === 22)) {
      if ((knownNodes?.attacker && packet.src_ip === knownNodes.attacker) || packet.verdict !== 'OBSERVED') {
        matchedRule = this.rules.get('L1-SSH-001');
        observedVal = `SSH -> :${packet.dst_port || 22}`;
        shieldBlocked = shieldBlocked || Boolean(defenseState.l2_os);
      }
    }

    // 5. HTTP L7 signature check trên payload gói tin thật (EC-SQLI-01: chuẩn hóa URL-encoded & inline comment)
    if (!matchedRule && protocol === 'HTTP') {
      const rawInspectText = `${packet.http_path || ''} ${packet.payload_preview || ''}`;
      const normalizedInspectText = normalizeHttpInspectText(rawInspectText);
      if (SQLI_REGEX.test(rawInspectText) || SQLI_REGEX.test(normalizedInspectText)) {
        matchedRule = this.rules.get('L7-SQLI-001');
        observedVal = 'SQLi payload pattern';
        shieldBlocked = shieldBlocked || Boolean(defenseState.l3_app || defenseState.l3_subflags?.anti_sqli);
      } else if (CMDI_REGEX.test(rawInspectText) || CMDI_REGEX.test(normalizedInspectText)) {
        matchedRule = this.rules.get('L7-CMDI-001');
        observedVal = 'Shell metacharacter';
        shieldBlocked = shieldBlocked || Boolean(defenseState.l3_app || defenseState.l3_subflags?.input_sanitization);
      } else if (TRAV_REGEX.test(rawInspectText) || TRAV_REGEX.test(normalizedInspectText)) {
        matchedRule = this.rules.get('L7-TRAV-001');
        observedVal = 'Path traversal sequence';
        shieldBlocked = shieldBlocked || Boolean(defenseState.l3_app || defenseState.l3_subflags?.input_sanitization);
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
        cooldownKey: distributedSpoofedSyn
          ? `pkt:${matchedRule.rule_id}:dst:${packet.dst_ip}`
          : `pkt:${matchedRule.rule_id}:${packet.src_ip}`,
        cooldownMs: matchedRule.rule_id === 'L1-SYN-001' ? 1500 : 0,
        metadata: ruleHitMetadata,
      });
    }

    this.recordPacket(packet, false);
    return { packet, rule_hit: ruleHit };
  }

  /**
   * 2) Đánh giá bản tin HTTP/L7 Telemetry từ ElectroShop (F2-T3) -> tạo Rule Hit + bản ghi Live Packet Inspector (L7)
   */
  evaluateL7Telemetry(
    log: TelemetryLog,
    defenseState: ThreeLayerDefenseState,
    nodes: { target: string; attacker: string },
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
      log.defense_action === 'sanitized' ||
      log.defense_action === 'rate_limited' ||
      (log.status_code >= 400 && log.status_code < 500 && tag !== 'NORMAL');

    // Chọn Rule tương ứng (ưu tiên rule_id chuẩn từ F2-T3 của Target App)
    let ruleId = log.rule_id || ruleMatch?.rule_id || null;
    let l7BurstObserved: string | null = null;

    // Sliding Window + EWMA cho Heavy CPU DoS (/api/reports/analytics hoặc HTTP 429 burst)
    const srcIpKey = log.client_ip || nodes.attacker;
    const isHeavyEndpoint =
      typeof log.endpoint === 'string' && log.endpoint.includes('/api/reports/analytics');
    if (tag === 'HEAVY_DOS' || isHeavyEndpoint || log.status_code === 429) {
      const dosRule = this.rules.get('L7-DOS-001');
      const windowSec = dosRule?.window_sec || 5;
      const burst = this.updateSlidingEwma(
        this.l7BurstWindowByIp,
        `${srcIpKey}:dos`,
        windowSec * 1000,
        Date.now(),
      );
      if (!ruleId && (burst.count >= 5 || burst.surgeDetected)) {
        ruleId = 'L7-DOS-001';
        l7BurstObserved = `${burst.count} req/${windowSec}s (EWMA=${burst.ewma})`;
      } else if (ruleId === 'L7-DOS-001' || tag === 'HEAVY_DOS') {
        l7BurstObserved = `${burst.count} req/${windowSec}s`;
      }
    }

    if (!ruleId && tag !== 'NORMAL') {
      const tagToRule: Record<string, string> = {
        SQL_INJECTION: 'L7-SQLI-001',
        COMMAND_INJECTION: 'L7-CMDI-001',
        REVERSE_SHELL: 'L2-PROC-001',
        PATH_TRAVERSAL: 'L7-TRAV-001',
        DATA_EXFILTRATION: 'L7-EXFIL-001',
        HEAVY_DOS: 'L7-DOS-001',
        BRUTE_FORCE: 'L7-BRUTE-001',
        SYN_FLOOD: 'L1-SYN-001',
        ARP_SPOOF: 'L1-ARP-001',
        FD_EXHAUSTION: 'L2-FD-001',
      };
      ruleId = tagToRule[tag] || null;
    }

    // EC-SQLI-01: Nếu bản tin L7 chưa có sẵn attack_tag/rule_id, vẫn chuẩn hóa an toàn & quét SQLi/CMDi/Traversal
    if (!ruleId) {
      const rawInspectText = `${log.endpoint || ''} ${payloadText}`;
      const normalizedInspectText = normalizeHttpInspectText(rawInspectText);
      if (SQLI_REGEX.test(rawInspectText) || SQLI_REGEX.test(normalizedInspectText)) {
        ruleId = 'L7-SQLI-001';
      } else if (CMDI_REGEX.test(rawInspectText) || CMDI_REGEX.test(normalizedInspectText)) {
        ruleId = 'L7-CMDI-001';
      } else if (TRAV_REGEX.test(rawInspectText) || TRAV_REGEX.test(normalizedInspectText)) {
        ruleId = 'L7-TRAV-001';
      }
    }

    const matchedRule = ruleId ? this.rules.get(ruleId) : undefined;
    const verdict: PacketVerdict =
      matchedRule && matchedRule.enabled
        ? isBlocked
          ? 'DROPPED'
          : 'FLAGGED'
        : 'OBSERVED';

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
      dst_port: 18000,
      length_bytes: Math.max(payloadText.length, 64),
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
        http_path: log.endpoint,
      }),
      metadata: {
        status_code: log.status_code,
        response_time_ms: log.response_time,
        defense_action: log.defense_action,
        matched_patterns: ruleMatch?.matched_patterns,
      },
    };

    let ruleHit: DetectionRuleHitEvent | null = null;
    if (matchedRule && matchedRule.enabled) {
      const observedValue =
        ruleMatch?.observed_value !== undefined
          ? ruleMatch.observed_value
          : l7BurstObserved
            ? l7BurstObserved
            : ruleMatch?.rate_rps !== undefined
              ? `${ruleMatch.rate_rps} req/s`
              : ruleMatch?.attempts_count !== undefined
                ? `${ruleMatch.attempts_count} attempts`
                : ruleMatch?.matched_patterns?.length
                  ? ruleMatch.matched_patterns.join(', ')
                  : `HTTP ${log.status_code} (${tag})`;

      const mitigation = isBlocked
        ? log.defense_action === 'blocked' && !defenseState.l3_app
          ? 'AUTO_BLOCKED'
          : 'SHIELD_BLOCKED'
        : 'NONE';

      // Adaptive Cooldown cho các đòn burst L7 (Heavy DoS / Brute-Force) chống bão Auto-Mitigation
      const isBurstyL7 =
        matchedRule.rule_id === 'L7-DOS-001' || matchedRule.rule_id === 'L7-BRUTE-001';

      ruleHit = this.recordRuleHit(matchedRule, {
        src_ip: packet.src_ip,
        dst_ip: packet.dst_ip,
        observed_value: observedValue,
        payload_preview: packet.payload_preview,
        packet_id: packet.packet_id,
        mitigation_applied: mitigation,
        timestamp,
        cooldownKey: isBurstyL7 ? `l7:${matchedRule.rule_id}:${packet.src_ip}` : undefined,
        cooldownMs: isBurstyL7 ? 1000 : 0,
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

  /**
   * 3) Đánh giá Host Telemetry từ host_agent.py (/proc/net/tcp, /proc/net/arp, lsof, pstree)
   */
  evaluateHostTelemetry(
    payload: {
      metrics?: Record<string, unknown>;
      arp_table?: ArpCacheEntry[];
      reverse_shell?: { active?: boolean; shell_cmd?: string | null; hacker_ip?: string };
    },
    defenseState: ThreeLayerDefenseState,
    nodes: { target: string; attacker: string },
  ): DetectionRuleHitEvent[] {
    const newHits: DetectionRuleHitEvent[] = [];
    const metrics = payload.metrics || {};

    // Rule L1-SYN-001: SYN_RECV backlog vượt ngưỡng
    const synRule = this.rules.get('L1-SYN-001');
    const synRecv = typeof metrics.tcp_syn_recv === 'number' ? metrics.tcp_syn_recv : 0;
    const synThreshold = typeof synRule?.threshold_value === 'number' ? synRule.threshold_value : 20;
    if (synRule && synRecv >= synThreshold) {
      const hit = this.recordRuleHit(synRule, {
        src_ip: nodes.attacker,
        dst_ip: nodes.target,
        observed_value: `${synRecv} SYN_RECV`,
        payload_preview: `/proc/net/tcp state=03 (SYN_RECV=${synRecv})`,
        mitigation_applied: defenseState.l1_network || defenseState.l2_os ? 'SHIELD_BLOCKED' : 'NONE',
        cooldownKey: 'host:L1-SYN-001',
        cooldownMs: 2500,
      });
      if (hit) newHits.push(hit);
    }

    // Rule L1-ARP-001: ARP table có entry spoofed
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

    // Rule L2-FD-001: Tỷ lệ open_fds / max_fds vượt ngưỡng (EC-S3-02: chống chia 0 / NaN & hỗ trợ hit_emfile)
    const fdRule = this.rules.get('L2-FD-001');
    const rawOpenFds =
      typeof metrics.open_fds === 'number' && Number.isFinite(metrics.open_fds) ? metrics.open_fds : 0;
    const maxFds =
      typeof metrics.max_fds === 'number' && Number.isFinite(metrics.max_fds) && metrics.max_fds > 0
        ? metrics.max_fds
        : defenseState.l2_os
          ? 512
          : 1024;
    const openFds = Math.max(0, Math.min(rawOpenFds, maxFds));
    const hitEmfile = Boolean(metrics.hit_emfile);
    const ratio = maxFds > 0 ? openFds / maxFds : 0;
    const fdThreshold = typeof fdRule?.threshold_value === 'number' ? fdRule.threshold_value : 0.55;
    if (fdRule && (ratio >= fdThreshold || hitEmfile)) {
      const pct = Math.round(ratio * 100);
      const hit = this.recordRuleHit(fdRule, {
        src_ip: nodes.attacker,
        dst_ip: nodes.target,
        observed_value: hitEmfile
          ? `${openFds}/${maxFds} (${pct}%, EMFILE)`
          : `${openFds}/${maxFds} (${pct}%)`,
        payload_preview: hitEmfile
          ? `lsof FD exhaustion (EMFILE): ${openFds} / ${maxFds} descriptors`
          : `lsof FD exhaustion: ${openFds} / ${maxFds} descriptors`,
        mitigation_applied: defenseState.l2_os ? 'SHIELD_BLOCKED' : 'NONE',
        cooldownKey: 'host:L2-FD-001',
        cooldownMs: 2500,
        metadata: hitEmfile ? { hit_emfile: true, max_fds: maxFds, open_fds: openFds } : undefined,
      });
      if (hit) newHits.push(hit);
    }

    // Rule L2-PROC-001: Tiến trình độc hại / Reverse Shell
    const procRule = this.rules.get('L2-PROC-001');
    const suspProcs = Array.isArray(metrics.suspicious_processes)
      ? (metrics.suspicious_processes as string[])
      : [];
    if (procRule && (suspProcs.length > 0 || payload.reverse_shell?.active)) {
      const hit = this.recordRuleHit(procRule, {
        src_ip: payload.reverse_shell?.hacker_ip || nodes.attacker,
        dst_ip: nodes.target,
        observed_value: suspProcs.length || 1,
        payload_preview: payload.reverse_shell?.shell_cmd || suspProcs.join(' -> ') || 'Reverse shell detected',
        mitigation_applied: defenseState.l2_os ? 'SHIELD_BLOCKED' : 'NONE',
        cooldownKey: 'host:L2-PROC-001',
        cooldownMs: 3000,
      });
      if (hit) newHits.push(hit);
    }

    return newHits;
  }

  /**
   * 4) Đánh giá sự kiện chuẩn hóa từ Attacker Controller (S1, S2, S3, S5) để liên kết Rule Hit cho toàn bộ kịch bản
   */
  evaluateAttackEvent(
    event: AttackEvent,
    defenseState: ThreeLayerDefenseState,
  ): DetectionRuleHitEvent | null {
    const p = (event.payload || {}) as Record<string, unknown>;
    const isActionable =
      p.state === 'RUNNING' ||
      p.type === 'progress' ||
      p.type === 'result' ||
      p.state === 'COMPLETED';
    if (!isActionable) return null;

    const scenarioRuleMap: Record<AttackEvent['scenario'], string> = {
      S1: 'L1-SSH-001',
      S2: 'L1-SYN-001',
      S3: 'L2-FD-001',
      S5: 'L1-ARP-001',
      L7_SQLI: 'L7-SQLI-001',
      L7_DOS: 'L7-DOS-001',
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

  /**
   * 5) Ghi nhận sự kiện thực thi từ Attacker Controller (S1, S2, S3, S5) vào Live Packet Inspector
   * để hiển thị đầy đủ log gói tin tấn công ngay cả khi không chạy PCAP sniffer ngoài (Docker mode).
   */
  recordAttackEventPacket(
    event: AttackEvent,
    defenseState: ThreeLayerDefenseState,
    ruleHit: DetectionRuleHitEvent | null,
  ): CapturedPacketEvent | null {
    const p = (event.payload || {}) as Record<string, unknown>;
    const step = String(p.state || p.type || event.event_type || '').toUpperCase();
    const relevantSteps = new Set([
      'STARTING',
      'RUNNING',
      'PROGRESS',
      'RESULT',
      'COMPLETED',
      'FAILED',
      'STOPPED',
    ]);
    if (!relevantSteps.has(step)) return null;

    const scenarioMeta: Record<
      AttackEvent['scenario'],
      {
        protocol: PacketProtocol;
        osi_layer: OsiLayerNumber;
        dst_port: number | null;
        tcp_flags?: string[];
        arp_opcode?: 'REQUEST' | 'REPLY';
        rule_id: string;
        defense_layer: DefenseLayerCode;
      }
    > = {
      S1: { protocol: 'SSH', osi_layer: 7, dst_port: 22, rule_id: 'L1-SSH-001', defense_layer: 'L2_OS' },
      S2: { protocol: 'TCP', osi_layer: 4, dst_port: 8000, tcp_flags: ['SYN'], rule_id: 'L1-SYN-001', defense_layer: 'L1_NETWORK' },
      S3: { protocol: 'SSH', osi_layer: 4, dst_port: 22, rule_id: 'L2-FD-001', defense_layer: 'L2_OS' },
      S5: { protocol: 'ARP', osi_layer: 2, dst_port: null, arp_opcode: 'REPLY', rule_id: 'L1-ARP-001', defense_layer: 'L1_NETWORK' },
      L7_SQLI: { protocol: 'HTTP', osi_layer: 7, dst_port: 8000, rule_id: 'L7-SQLI-001', defense_layer: 'L3_APP' },
      L7_DOS: { protocol: 'HTTP', osi_layer: 7, dst_port: 8000, rule_id: 'L7-DOS-001', defense_layer: 'L3_APP' },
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
      tcp_flags: meta.tcp_flags,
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
        tcp_flags: meta.tcp_flags,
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
