import type { DefenseLayerCode, IpBlockEnforcementLayer } from '@shared/schemas';
import { isValidIpv4OrHost } from '../../../shared/schemas/lan-v2';

export type CoordinatedIncidentStatus = 'DETECTED' | 'ESCALATED' | 'WHITELIST_PROTECTED';

export interface CoordinatedIncident {
  incident_id: string;
  source_ip: string;
  layers: DefenseLayerCode[];
  rules: string[];
  hit_count: number;
  risk_score: number;
  status: CoordinatedIncidentStatus;
  escalated_enforcement: IpBlockEnforcementLayer | null;
  escalation_rule_id: string | null;
  l1_shield_enabled: boolean;
  window_ms: number;
  first_seen: string;
  last_seen: string;
}

export interface CorrelationRecordResult {
  incident: CoordinatedIncident | null;
  shouldEscalate: boolean;
  changed: boolean;
}

interface SignalEntry {
  layer: DefenseLayerCode;
  rule_id: string;
  tsMs: number;
  iso: string;
}

/**
 * Ánh xạ 6 rule hợp lệ về đúng 3 lớp phòng thủ (loại trừ hoàn toàn S4, S6):
 * - L1_NETWORK: L1-SYN-001 (S2), L1-ARP-001 (S5)
 * - L2_OS:      L2-FD-001 (S3), L1-SSH-001 (S1)
 * - L3_APP:     L7-SQLI-001 (SQLi), L7-DOS-001 (Heavy DoS)
 */
export const CORRELATION_RULE_LAYER_MAP: Readonly<Record<string, DefenseLayerCode>> = {
  'L1-SYN-001': 'L1_NETWORK',
  'L1-ARP-001': 'L1_NETWORK',
  'L2-FD-001': 'L2_OS',
  'L1-SSH-001': 'L2_OS',
  'L7-SQLI-001': 'L3_APP',
  'L7-DOS-001': 'L3_APP',
};

const LAYER_ORDER: DefenseLayerCode[] = ['L1_NETWORK', 'L2_OS', 'L3_APP'];

function normalizeIp(ip: string): string {
  const cleaned = String(ip || '').trim().replace(/^::ffff:/, '');
  return cleaned === '::1' ? '127.0.0.1' : cleaned;
}

function computeRiskScore(layersCount: number, rulesCount: number, hitCount: number): number {
  if (layersCount >= 3) {
    return Math.min(100, 92 + Math.min(8, rulesCount + Math.floor(hitCount / 2)));
  }
  if (layersCount === 2) {
    return Math.min(90, 72 + Math.min(12, rulesCount * 3) + Math.min(6, hitCount));
  }
  return Math.min(50, 25 + hitCount * 5);
}

/**
 * CORR-01: Multi-Layer Correlation Engine (Sliding Window 25s)
 * Khi cùng 1 source_ip có cảnh báo ở >= 2 lớp phòng thủ trong cửa sổ trượt -> gom thành CoordinatedIncident
 * để tự động leo thang chặn mạnh ở tầng L1 (CORR-MULTI-L1).
 */
export class MultiLayerCorrelationEngine {
  private readonly windowMs: number;
  private readonly maxTrackedIps: number;
  private readonly signalsByIp = new Map<string, SignalEntry[]>();
  private readonly incidentsByIp = new Map<string, CoordinatedIncident>();

  constructor(options?: { windowMs?: number; maxTrackedIps?: number }) {
    this.windowMs = options?.windowMs ?? 25_000;
    this.maxTrackedIps = options?.maxTrackedIps ?? 256;
  }

  getWindowMs(): number {
    return this.windowMs;
  }

  recordSignal(params: {
    source_ip: string;
    rule_id: string;
    timestamp?: string;
    nowMs?: number;
  }): CorrelationRecordResult {
    const layer = CORRELATION_RULE_LAYER_MAP[params.rule_id];
    if (!layer) {
      return { incident: null, shouldEscalate: false, changed: false };
    }

    const normIp = normalizeIp(params.source_ip);
    if (!isValidIpv4OrHost(normIp)) {
      return { incident: null, shouldEscalate: false, changed: false };
    }

    const nowMs =
      typeof params.nowMs === 'number' && Number.isFinite(params.nowMs)
        ? params.nowMs
        : Date.now();
    const nowIso = params.timestamp || new Date(nowMs).toISOString();

    if (this.signalsByIp.size >= this.maxTrackedIps && !this.signalsByIp.has(normIp)) {
      const oldestIp = this.signalsByIp.keys().next().value;
      if (oldestIp !== undefined) this.signalsByIp.delete(oldestIp);
    }

    const existingSignals = this.signalsByIp.get(normIp) || [];
    const pruned = existingSignals.filter((s) => nowMs - s.tsMs <= this.windowMs);
    pruned.push({ layer, rule_id: params.rule_id, tsMs: nowMs, iso: nowIso });
    // Giữ tối đa 120 tín hiệu gần nhất mỗi IP tránh phình bộ nhớ khi bão gói tin
    const bounded = pruned.length > 120 ? pruned.slice(-120) : pruned;
    this.signalsByIp.set(normIp, bounded);

    const layerSet = new Set<DefenseLayerCode>();
    const ruleSet = new Set<string>();
    for (const s of bounded) {
      layerSet.add(s.layer);
      ruleSet.add(s.rule_id);
    }

    if (layerSet.size < 2) {
      return { incident: null, shouldEscalate: false, changed: false };
    }

    const sortedLayers = LAYER_ORDER.filter((l) => layerSet.has(l));
    const sortedRules = [...ruleSet].sort();
    const prev = this.incidentsByIp.get(normIp);
    const riskScore = computeRiskScore(sortedLayers.length, sortedRules.length, bounded.length);

    if (!prev) {
      const created: CoordinatedIncident = {
        incident_id: `corr-${nowMs}-${Math.random().toString(36).slice(2, 6)}`,
        source_ip: normIp,
        layers: sortedLayers,
        rules: sortedRules,
        hit_count: bounded.length,
        risk_score: riskScore,
        status: 'DETECTED',
        escalated_enforcement: null,
        escalation_rule_id: null,
        l1_shield_enabled: false,
        window_ms: this.windowMs,
        first_seen: bounded[0]?.iso || nowIso,
        last_seen: nowIso,
      };
      this.incidentsByIp.set(normIp, created);
      return { incident: { ...created }, shouldEscalate: true, changed: true };
    }

    const addedLayer = sortedLayers.some((l) => !prev.layers.includes(l));
    const addedRule = sortedRules.some((r) => !prev.rules.includes(r));
    prev.layers = LAYER_ORDER.filter((l) => prev.layers.includes(l) || sortedLayers.includes(l));
    prev.rules = [...new Set([...prev.rules, ...sortedRules])].sort();
    prev.hit_count += 1;
    prev.risk_score = Math.max(prev.risk_score, computeRiskScore(prev.layers.length, prev.rules.length, prev.hit_count));
    prev.last_seen = nowIso;

    const shouldEscalate = prev.status === 'DETECTED' || addedLayer;
    return {
      incident: { ...prev, layers: [...prev.layers], rules: [...prev.rules] },
      shouldEscalate,
      changed: true || addedRule,
    };
  }

  markEscalated(
    sourceIp: string,
    details: { enforcement: IpBlockEnforcementLayer; l1ShieldEnabled: boolean },
  ): CoordinatedIncident | null {
    const normIp = normalizeIp(sourceIp);
    const incident = this.incidentsByIp.get(normIp);
    if (!incident) return null;
    incident.status = 'ESCALATED';
    incident.escalated_enforcement = details.enforcement;
    incident.escalation_rule_id = 'CORR-MULTI-L1';
    incident.l1_shield_enabled = incident.l1_shield_enabled || details.l1ShieldEnabled;
    incident.last_seen = new Date().toISOString();
    return { ...incident, layers: [...incident.layers], rules: [...incident.rules] };
  }

  markWhitelistProtected(
    sourceIp: string,
    details: { l1ShieldEnabled: boolean },
  ): CoordinatedIncident | null {
    const normIp = normalizeIp(sourceIp);
    const incident = this.incidentsByIp.get(normIp);
    if (!incident) return null;
    incident.status = 'WHITELIST_PROTECTED';
    incident.escalated_enforcement = null;
    incident.escalation_rule_id = 'CORR-MULTI-L1';
    incident.l1_shield_enabled = incident.l1_shield_enabled || details.l1ShieldEnabled;
    incident.last_seen = new Date().toISOString();
    return { ...incident, layers: [...incident.layers], rules: [...incident.rules] };
  }

  getIncidents(): CoordinatedIncident[] {
    return [...this.incidentsByIp.values()]
      .map((item) => ({
        ...item,
        layers: [...item.layers],
        rules: [...item.rules],
      }))
      .sort((a, b) => b.risk_score - a.risk_score || b.last_seen.localeCompare(a.last_seen));
  }

  getSummary(): {
    total_incidents: number;
    escalated_count: number;
    whitelist_protected_count: number;
    highest_risk_score: number;
  } {
    const list = this.getIncidents();
    let escalated = 0;
    let wlProtected = 0;
    let highest = 0;
    for (const item of list) {
      if (item.status === 'ESCALATED') escalated += 1;
      if (item.status === 'WHITELIST_PROTECTED') wlProtected += 1;
      if (item.risk_score > highest) highest = item.risk_score;
    }
    return {
      total_incidents: list.length,
      escalated_count: escalated,
      whitelist_protected_count: wlProtected,
      highest_risk_score: highest,
    };
  }

  reset() {
    this.signalsByIp.clear();
    this.incidentsByIp.clear();
  }
}
