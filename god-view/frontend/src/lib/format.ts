import type {
  AttackEvent,
  AutoMitigationState,
  CapturedPacketEvent,
  DefenseLayersState,
  NodesMap,
  RuleHit,
  RuleStats,
  TelemetryLog,
} from '../types/telemetry';

export const VISIBLE_RULE_IDS = new Set(['L1-ARP-001', 'L1-SSH-001', 'L7-DOS-001']);
export const ALLOWED_SCENARIO_IDS = new Set(['S1', 'S2', 'S3']);
export const ALLOWED_ATTACK_TAGS = new Set(['NORMAL', 'SSH_CHAIN', 'ARP_SPOOF', 'HEAVY_DOS']);

export function isVisibleRuleId(ruleId?: string): boolean {
  if (!ruleId) return true;
  return VISIBLE_RULE_IDS.has(ruleId);
}

export function isVisibleAttackTag(tag?: string): boolean {
  if (!tag) return true;
  return ALLOWED_ATTACK_TAGS.has(String(tag).toUpperCase());
}

export function isVisibleAttackEvent(event?: AttackEvent | null): boolean {
  if (!event || !event.scenario) return false;
  return ALLOWED_SCENARIO_IDS.has(String(event.scenario).toUpperCase());
}

export function getDemoLayerForRule(rule: { rule_id?: string; defense_layer?: string }): string {
  if (rule.rule_id === 'L1-SSH-001') return 'L2_OS';
  return rule.defense_layer || 'L3_APP';
}

export function parseTimestampMs(ts?: string | number): number {
  if (typeof ts === 'number' && Number.isFinite(ts)) return ts;
  if (typeof ts === 'string' && ts) {
    const parsed = Date.parse(ts);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

export function formatTimeOnly(ts?: string | number): string {
  if (!ts) return '--:--:--';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '--:--:--';
  return d.toTimeString().split(' ')[0];
}

export function formatPacketTagLabel(tag?: string): string {
  const map: Record<string, string> = {
    NORMAL: 'NORMAL',
    SSH_CHAIN: 'S1 · SSH',
    ARP_SPOOF: 'S2 · ARP',
    HEAVY_DOS: 'S3 · DDoS',
  };
  return map[String(tag || 'NORMAL').toUpperCase()] || String(tag || 'NORMAL');
}

export function formatDefenseActionLabel(action?: string): string {
  const map: Record<string, string> = {
    blocked: 'BLOCKED',
    rate_limited: 'LIMITED',
    detected: 'DETECTED',
    allowed: 'ALLOWED',
  };
  return map[String(action || '').toLowerCase()] || '—';
}

function normalizeAttackStage(stage?: string, step?: string): string {
  const map: Record<string, string> = {
    '1_SSH_BANNER': 'SSH_BANNER',
    '2_SSH_CONNECTED': 'SSH_CONNECTED',
    '3_FILE_EXTRACTED': 'FILE_EXTRACTED',
    '4_SESSION_HOLD': 'SESSION_HOLD',
    ARP_BASELINE: 'ARP_START',
    ARP_REPLY_SENT: 'ARP_REPLY_SENT',
    ARP_PACKET_CAPTURED: 'HTTP_CAPTURED',
  };
  return (stage && map[stage]) || stage || step || 'EVENT';
}

function isNonEmptyValue(value: unknown): boolean {
  if (value === undefined || value === null || value === '') return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'object') return Object.keys(value as Record<string, unknown>).length > 0;
  return true;
}

export function extractImportantPayload(log: TelemetryLog): Record<string, unknown> | string | null {
  const raw = log?.payload_summary;
  if (typeof raw === 'string') return raw.trim() || null;
  if (!raw || typeof raw !== 'object') return null;
  const ignore = new Set(['user_agent', 'detected_patterns', 'run_id', 'step', 'rule_id']);
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (ignore.has(k) || !isNonEmptyValue(v)) continue;
    clean[k === 'body_preview' ? 'body' : k] = v;
  }
  return Object.keys(clean).length > 0 ? clean : null;
}

export function formatPayloadPreview(log: TelemetryLog): string {
  const payload = extractImportantPayload(log);
  if (!payload) return log?.stage || '—';
  if (typeof payload === 'string') return payload;
  const keys = Object.keys(payload);
  if (keys.length === 1 && ['body', 'query', 'params'].includes(keys[0])) {
    return JSON.stringify(payload[keys[0]]);
  }
  return JSON.stringify(payload);
}

export function formatInspectorDetails(entry: TelemetryLog | CapturedPacketEvent | null): string {
  if (!entry || typeof entry !== 'object') return '{}';
  const time = entry.timestamp ? formatTimeOnly(entry.timestamp) : undefined;

  if ('verdict' in entry && entry.protocol && entry.verdict) {
    const out: Record<string, unknown> = {
      ...(time ? { time } : {}),
      protocol: entry.protocol,
      ...(entry.osi_layer ? { layer: `L${entry.osi_layer}` } : {}),
      src: entry.src_port ? `${entry.src_ip}:${entry.src_port}` : entry.src_ip,
      dst: entry.dst_port ? `${entry.dst_ip}:${entry.dst_port}` : entry.dst_ip,
      ...(entry.http_method && entry.http_path ? { request: `${entry.http_method} ${entry.http_path}` } : {}),
      verdict: entry.verdict,
      ...(entry.blocked_by_layer ? { blocked_by: entry.blocked_by_layer } : {}),
      ...(entry.matched_rule_id ? { rule_id: entry.matched_rule_id } : {}),
      ...(entry.payload_preview ? { payload: entry.payload_preview } : {}),
    };
    return JSON.stringify(out, null, 2);
  }

  const log = entry as TelemetryLog;
  const tag = log.attack_tag || (log.is_suspicious ? 'ATTACK' : 'NORMAL');
  const payload = extractImportantPayload(log);

  if (log.protocol === 'SSH' || log.protocol === 'ARP') {
    const out: Record<string, unknown> = {
      ...(time ? { time } : {}),
      protocol: log.protocol,
      src_ip: log.client_ip || '--',
      target: log.endpoint || log.server_ip || '--',
      ...(log.stage ? { stage: log.stage } : {}),
      tag,
      defense: log.defense_action || 'unknown',
      ...(payload ? { detail: payload } : {}),
    };
    return JSON.stringify(out, null, 2);
  }

  const ruleId = log.rule_id || log.rule_match?.rule_id;
  const blockReason = log.metadata?.l7_block_entry?.reason || log.metadata?.reason;
  const out: Record<string, unknown> = {
    ...(time ? { time } : {}),
    src_ip: log.client_ip || '--',
    ...(log.server_ip && log.server_ip !== '--' ? { dst_ip: log.server_ip } : {}),
    method: log.method,
    endpoint: log.endpoint,
    status: log.status_code,
    ...(Number(log.response_time) > 0 ? { latency_ms: log.response_time } : {}),
    tag,
    defense: log.defense_action || 'unknown',
    ...(ruleId ? { rule_id: ruleId } : {}),
    ...(blockReason ? { reason: blockReason } : {}),
  };

  if (payload && typeof payload === 'object') {
    const { query, body, params, ...rest } = payload;
    if (isNonEmptyValue(query)) out.query = query;
    if (isNonEmptyValue(params)) out.params = params;
    if (isNonEmptyValue(body)) out.body = body;
    if (Object.keys(rest).length > 0) out.detail = rest;
  } else if (typeof payload === 'string') {
    out.payload = payload;
  }
  return JSON.stringify(out, null, 2);
}

export function attackEventToTelemetryLog(
  event: AttackEvent,
  nodes: NodesMap,
  defense: DefenseLayersState,
  autoMit: AutoMitigationState,
): TelemetryLog | null {
  if (!isVisibleAttackEvent(event)) return null;
  const p = (event.payload || {}) as Record<string, unknown>;
  const step = String(p.state || p.type || event.event_type || '').toUpperCase();
  const visibleSteps = new Set([
    'STARTING',
    'RUNNING',
    'PROGRESS',
    'RESULT',
    'COMPLETED',
    'FAILED',
    'STOPPED',
  ]);
  if (!visibleSteps.has(step)) return null;

  const scenarioTagMap: Record<string, string> = {
    S1: 'SSH_CHAIN',
    S2: 'ARP_SPOOF',
    S3: 'HEAVY_DOS',
  };
  const tag = scenarioTagMap[event.scenario] || 'ATTACK';
  const resultObj = (p.result && typeof p.result === 'object' ? p.result : {}) as Record<string, unknown>;
  const srcIp = event.source_ip || nodes.attacker || '--';
  const isIpBlocked = autoMit.active_blocklist.some((b) => b.ip === srcIp);
  const shieldActive =
    (event.scenario === 'S1' && Boolean(defense.l2_os)) ||
    (event.scenario === 'S2' && Boolean(defense.l1_network)) ||
    (event.scenario === 'S3' && Boolean(defense.l3_app || defense.l3_subflags?.rate_limit));
  const isBlocked = Boolean(resultObj.outcome === 'BLOCKED' || isIpBlocked || shieldActive);
  const dstIp = event.target_ip || nodes.target || '--';
  const clientIp = nodes.client || '--';
  const protocol = event.scenario === 'S1' ? 'SSH' : event.scenario === 'S2' ? 'ARP' : 'HTTP';
  const stage = normalizeAttackStage(typeof p.stage === 'string' ? p.stage : undefined, step);

  const m = (p.measurements && typeof p.measurements === 'object' ? p.measurements : {}) as Record<string, unknown>;
  const resM = (resultObj.measurements && typeof resultObj.measurements === 'object'
    ? resultObj.measurements
    : {}) as Record<string, unknown>;
  const capFile = (resM.captured_file && typeof resM.captured_file === 'object'
    ? resM.captured_file
    : {}) as Record<string, unknown>;

  let endpoint = dstIp;
  if (event.scenario === 'S3') {
    const iter = p.iterations || (p.parameters as Record<string, unknown> | undefined)?.iterations || resM.iterations;
    endpoint = typeof p.endpoint === 'string' ? p.endpoint : `/api/reports/analytics${iter ? `?iterations=${iter}` : ''}`;
  } else if (event.scenario === 'S1') {
    const file = m.filename || capFile.filename;
    endpoint = file ? `sftp://${dstIp}:22/${String(file)}` : `ssh://${dstIp}:22`;
  } else if (event.scenario === 'S2') {
    const tIp = String(m.target_ip || resM.target_ip || dstIp);
    const cIp = String(m.client_ip || resM.client_ip || clientIp);
    endpoint = cIp && cIp !== '--' ? `${tIp} ↔ ${cIp}` : tIp;
  }

  let summary: Record<string, unknown> | null = null;
  if (event.scenario === 'S1') {
    if (p.stage === '1_SSH_BANNER') summary = { banner: m.ssh_banner };
    else if (p.stage === '2_SSH_CONNECTED') summary = { hostname: m.hostname, auth: m.auth_method, uid: m.uid };
    else if (p.stage === '3_FILE_EXTRACTED') summary = { file: m.filename, size_bytes: m.size_bytes, path: m.remote_path };
    else if (p.stage === '4_SESSION_HOLD') summary = { hold_sec: m.hold_sec };
    else if (['RESULT', 'COMPLETED', 'FAILED', 'STOPPED'].includes(step)) {
      summary = {
        ...(capFile.filename ? { file: capFile.filename, size_bytes: capFile.size_bytes } : {}),
        ...(resultObj.outcome ? { outcome: resultObj.outcome } : {}),
        ...(resultObj.summary ? { summary: resultObj.summary } : {}),
        ...(p.error ? { error: p.error } : {}),
      };
    }
  } else if (event.scenario === 'S2') {
    if (p.stage === 'ARP_BASELINE') summary = { iface: m.interface, target_ip: m.target_ip, client_ip: m.client_ip };
    else if (p.stage === 'ARP_REPLY_SENT') summary = { arp_sent: m.send_calls_succeeded ?? 0, http_captured: m.captured_packet_total ?? 0 };
    else if (p.stage === 'ARP_PACKET_CAPTURED') summary = { new_packets: Array.isArray(p.packets) ? p.packets.length : 0, total_http: p.total_captured ?? 0 };
    else if (['RESULT', 'COMPLETED', 'FAILED', 'STOPPED'].includes(step)) {
      summary = {
        ...(resM.send_calls_succeeded != null ? { arp_sent: resM.send_calls_succeeded } : {}),
        ...(resM.captured_packet_total != null ? { http_captured: resM.captured_packet_total } : {}),
        ...(resultObj.outcome ? { outcome: resultObj.outcome } : {}),
        ...(resultObj.summary ? { summary: resultObj.summary } : {}),
        ...(p.error ? { error: p.error } : {}),
      };
    }
  } else {
    const out: Record<string, unknown> = {};
    if (p.attempt != null) out.attempt = p.attempt;
    if (p.rule_id) out.rule_id = p.rule_id;
    if (resultObj.outcome || p.outcome) out.outcome = resultObj.outcome || p.outcome;
    if (resultObj.summary || p.detail) out.summary = resultObj.summary || p.detail;
    if (p.error) out.error = p.error;
    if (Object.keys(out).length > 0) summary = out;
  }

  const parsedStatus = Number(p.status);
  const resolvedStatus =
    Number.isFinite(parsedStatus) && parsedStatus > 0
      ? parsedStatus
      : isBlocked
        ? 403
        : step === 'FAILED'
          ? 500
          : 200;

  return {
    id: `atk-${event.event_id}`,
    timestamp: event.timestamp || new Date().toISOString(),
    protocol,
    stage,
    method: event.scenario === 'S3' ? 'GET' : protocol,
    endpoint,
    status_code: resolvedStatus,
    response_time: Number(p.latency_ms) || 0,
    client_ip: srcIp,
    server_ip: dstIp,
    attack_tag: tag,
    is_suspicious: true,
    defense_action: isBlocked ? 'blocked' : 'detected',
    payload_summary: summary,
    raw_attack_event: event,
  };
}

export interface LayerStatsBreakdown {
  total: number;
  blocked: number;
  exploited: number;
}

export interface DemoAnalytics {
  l1: LayerStatsBreakdown;
  l2: LayerStatsBreakdown;
  l3: LayerStatsBreakdown;
  totalAttacks: number;
  totalBlocked: number;
  totalExploited: number;
  blockRatePct: number;
}

export function computeDemoLayerAnalytics(ruleStats: RuleStats, ruleHits: RuleHit[]): DemoAnalytics {
  const byRule = ruleStats.by_rule || {};
  const visibleHits = ruleHits.filter((h) => isVisibleRuleId(h.rule_id));

  let l1B = 0, l1E = 0, l2B = 0, l2E = 0, l3B = 0, l3E = 0;
  for (const h of visibleHits) {
    const mit = Boolean(h.mitigation_applied && h.mitigation_applied !== 'NONE');
    const layer = getDemoLayerForRule(h);
    if (layer === 'L1_NETWORK') { if (mit) l1B++; else l1E++; }
    else if (layer === 'L2_OS') { if (mit) l2B++; else l2E++; }
    else { if (mit) l3B++; else l3E++; }
  }

  const scale = (total: number, blocked: number, exploited: number): LayerStatsBreakdown => {
    const sample = blocked + exploited;
    if (total <= sample) return { total: sample, blocked, exploited };
    if (sample === 0) return { total, blocked: 0, exploited: total };
    const sb = Math.round(total * (blocked / sample));
    return { total, blocked: sb, exploited: Math.max(0, total - sb) };
  };

  const l1 = scale(byRule['L1-ARP-001'] || 0, l1B, l1E);
  const l2 = scale(byRule['L1-SSH-001'] || 0, l2B, l2E);
  const l3 = scale(byRule['L7-DOS-001'] || 0, l3B, l3E);
  const totalAttacks = l1.total + l2.total + l3.total;
  const totalBlocked = l1.blocked + l2.blocked + l3.blocked;
  const totalExploited = l1.exploited + l2.exploited + l3.exploited;
  const blockRatePct = totalAttacks > 0 ? Math.round((totalBlocked / totalAttacks) * 1000) / 10 : 0;

  return { l1, l2, l3, totalAttacks, totalBlocked, totalExploited, blockRatePct };
}

function triggerDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function exportStamp(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

export function exportSessionJson(args: {
  analytics: DemoAnalytics;
  defense: DefenseLayersState;
  autoMit: AutoMitigationState;
  ruleStats: RuleStats;
  ruleHits: RuleHit[];
  logs: TelemetryLog[];
}) {
  const payload = {
    exported_at: new Date().toISOString(),
    system: 'PBL4 God-View SIEM Hub (3-Layer Defense-in-Depth)',
    kpi_summary: args.analytics,
    defense_shields: args.defense,
    active_blocklist: args.autoMit.active_blocklist,
    rule_stats: args.ruleStats,
    rule_hits: args.ruleHits.filter((h) => isVisibleRuleId(h.rule_id)),
    packet_flow_logs: args.logs.filter((l) => isVisibleAttackTag(l.attack_tag)),
  };
  triggerDownload(
    `godview-snapshot-${exportStamp()}.json`,
    JSON.stringify(payload, null, 2),
    'application/json;charset=utf-8',
  );
}

function csvCell(v: unknown): string {
  const s = String(v ?? '');
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function exportSessionCsv(args: {
  analytics: DemoAnalytics;
  autoMit: AutoMitigationState;
  ruleHits: RuleHit[];
  logs: TelemetryLog[];
}) {
  const { analytics, autoMit, ruleHits, logs } = args;
  const lines = [
    '=== KPI SUMMARY ===',
    'Metric,Value',
    `Total Attacks,${analytics.totalAttacks}`,
    `Blocked Attacks,${analytics.totalBlocked}`,
    `Exploited Attacks,${analytics.totalExploited}`,
    `Block Rate (%),${analytics.blockRatePct}`,
    `L1 Network (Total/Blocked/Exploited),${analytics.l1.total}/${analytics.l1.blocked}/${analytics.l1.exploited}`,
    `L2 OS Kernel (Total/Blocked/Exploited),${analytics.l2.total}/${analytics.l2.blocked}/${analytics.l2.exploited}`,
    `L3 App L7 (Total/Blocked/Exploited),${analytics.l3.total}/${analytics.l3.blocked}/${analytics.l3.exploited}`,
    '',
    '=== ACTIVE IP BLOCKLIST ===',
    'IP,Source,Enforcement,Rule ID,Blocked At,Expires At,Reason',
    ...autoMit.active_blocklist.map((b) =>
      [b.ip, b.source, b.enforcement, b.rule_id || '', b.blocked_at || '', b.expires_at || '', b.reason || '']
        .map(csvCell)
        .join(','),
    ),
    '',
    '=== RULE HITS ===',
    'Timestamp,Rule ID,Layer,Source IP,Observed,Threshold,Mitigation,Payload',
    ...ruleHits
      .filter((h) => isVisibleRuleId(h.rule_id))
      .map((h) =>
        [
          h.timestamp,
          h.rule_id,
          h.defense_layer,
          h.src_ip,
          h.observed_value ?? '',
          h.threshold_value ?? '',
          h.mitigation_applied ?? '',
          h.payload_preview ?? '',
        ]
          .map(csvCell)
          .join(','),
      ),
    '',
    '=== PACKET FLOW LOGS ===',
    'Timestamp,Method,Endpoint,Status,Latency(ms),Source IP,Classification,Defense Action,Payload',
    ...logs
      .filter((l) => isVisibleAttackTag(l.attack_tag))
      .map((l) =>
        [
          l.timestamp ?? '',
          l.method ?? '',
          l.endpoint ?? '',
          l.status_code ?? '',
          l.response_time ?? 0,
          l.client_ip ?? '',
          l.attack_tag || 'NORMAL',
          l.defense_action || '',
          formatPayloadPreview(l),
        ]
          .map(csvCell)
          .join(','),
      ),
  ];

  triggerDownload(
    `godview-report-${exportStamp()}.csv`,
    '\uFEFF' + lines.join('\r\n'),
    'text/csv;charset=utf-8',
  );
}
