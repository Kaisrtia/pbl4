export interface RunRecord {
  run_id: string;
  scenario: string;
  state: string;
  started_at?: string;
  ended_at?: string;
  parameters?: Record<string, string | number>;
  error?: string;
  cleanup_pending?: boolean;
  result?: {
    outcome?: string;
    summary?: string;
    measurements?: Record<string, unknown>;
  };
}

export interface RunEventRecord {
  id?: string | number;
  event_id?: string;
  timestamp?: string;
  payload: Record<string, unknown>;
}

export function formatTime(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19) || '—';
  return d.toTimeString().slice(0, 8);
}

export function formatDuration(run: Partial<RunRecord>): string {
  if (!run.started_at) return '—';
  const start = new Date(run.started_at).getTime();
  const end = run.ended_at ? new Date(run.ended_at).getTime() : Date.now();
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return '—';
  const sec = (end - start) / 1000;
  return sec >= 10 ? `${Math.round(sec)}s` : `${sec.toFixed(1)}s`;
}

export function summarizeResult(run: Partial<RunRecord>): string {
  if (run.error) return run.error;
  if (run.cleanup_pending) return 'Cleanup pending';
  if (run.result && typeof run.result === 'object') {
    if (run.result.summary) return String(run.result.summary);
    if (run.result.outcome) return String(run.result.outcome);
  }
  return run.state === 'RUNNING' ? 'In progress…' : '—';
}

export function classifyLogLine(payload: unknown): [string, string] {
  const data = (payload && typeof payload === 'object' ? payload : {}) as Record<string, unknown>;
  const normalize = (value: unknown) => (typeof value === 'string' ? value.toUpperCase() : '');
  const state = normalize(data.state);
  const type = normalize(data.type);
  const result = (data.result && typeof data.result === 'object' ? data.result : {}) as Record<
    string,
    unknown
  >;
  const outcome = normalize(data.outcome || result.outcome);

  if (
    state === 'FAILED' ||
    type === 'ERROR' ||
    Boolean(data.error) ||
    ['ERROR', 'FAILED', 'TIMEOUT'].includes(outcome)
  ) {
    return ['is-error', 'ERROR'];
  }
  if (state === 'COMPLETED') return ['is-ok', 'COMPLETED'];
  if (state === 'STOPPED' || state === 'STOPPING') return ['is-sent', state];
  if (['BLOCKED', 'DROPPED', 'RATE_LIMITED', 'IP_BANNED'].includes(outcome)) {
    return ['is-blocked', 'BLOCKED'];
  }
  if (outcome === 'OBSERVED' || outcome === 'INCONCLUSIVE') return ['is-sent', outcome];
  if (outcome === 'ALLOWED') return ['is-ok', 'ALLOWED'];
  const stage = normalize(data.stage).replace(/^\d+_/, '');
  if (['SSH_CONNECTED', 'FILE_EXTRACTED', 'ARP_REPLY', 'ARP_PACKET'].includes(stage)) {
    return ['is-exploited', 'ACTIVE'];
  }
  return ['is-sent', 'SENT'];
}

export function formatEventSummary(payload: unknown): string {
  const p = (payload && typeof payload === 'object' ? payload : {}) as Record<string, unknown>;
  const state = typeof p.state === 'string' ? p.state.toUpperCase() : '';
  const type = typeof p.type === 'string' ? p.type.toUpperCase() : '';
  const stage = typeof p.stage === 'string' ? p.stage : '';
  const m = (p.measurements && typeof p.measurements === 'object' ? p.measurements : {}) as Record<
    string,
    unknown
  >;
  const res = (p.result && typeof p.result === 'object' ? p.result : {}) as Record<string, unknown>;

  if (state) {
    const out: Record<string, unknown> = { state };
    if (p.error) out.error = p.error;
    if (res.outcome) out.outcome = res.outcome;
    if (res.summary) out.summary = res.summary;
    return JSON.stringify(out);
  }

  if (type === 'READY') return JSON.stringify({ ready: stage || p.scenario || true });
  if (type === 'ERROR') return JSON.stringify({ error: p.message || p.error || 'Unknown error' });
  if (type === 'RESULT') {
    const out: Record<string, unknown> = {};
    if (res.outcome) out.outcome = res.outcome;
    if (res.summary) out.summary = res.summary;
    return JSON.stringify(out);
  }

  if (stage === '1_SSH_BANNER') return JSON.stringify({ stage: 'SSH_BANNER', banner: m.ssh_banner });
  if (stage === '2_SSH_CONNECTED') {
    return JSON.stringify({
      stage: 'SSH_CONNECTED',
      ...(m.hostname ? { hostname: m.hostname } : {}),
      ...(m.auth_method ? { auth: m.auth_method } : {}),
      ...(m.uid != null ? { uid: m.uid } : {}),
    });
  }
  if (stage === '3_FILE_EXTRACTED') {
    return JSON.stringify({
      stage: 'FILE_EXTRACTED',
      file: m.filename,
      size_bytes: m.size_bytes,
      ...(m.remote_path ? { path: m.remote_path } : {}),
    });
  }
  if (stage === '3B_BACKDOOR_PLANTED') {
    return JSON.stringify({
      stage: 'BACKDOOR_PLANTED',
      key_comment: m.backdoor_comment,
      port: m.backdoor_port,
    });
  }
  if (stage === '4_SESSION_HOLD') return JSON.stringify({ stage: 'SESSION_HOLD', hold_sec: m.hold_sec });

  if (stage === 'ARP_BASELINE') {
    return JSON.stringify({
      stage: 'ARP_START',
      iface: m.interface,
      target: m.target_ip,
      client: m.client_ip,
    });
  }
  if (stage === 'ARP_REPLY_SENT') {
    return JSON.stringify({
      stage: 'ARP_SENT',
      arp_sent: m.send_calls_succeeded ?? 0,
      http_captured: m.captured_packet_total ?? 0,
    });
  }
  if (stage === 'ARP_PACKET_CAPTURED') {
    return JSON.stringify({
      stage: 'HTTP_CAPTURED',
      new: Array.isArray(p.packets) ? p.packets.length : 0,
      total: p.total_captured ?? 0,
    });
  }

  if (p.attempt != null || p.status != null) {
    const out: Record<string, unknown> = {};
    if (p.attempt != null) out.attempt = p.attempt;
    if (p.status != null) out.status = p.status;
    if (p.latency_ms != null) out.latency_ms = p.latency_ms;
    if (p.outcome) out.outcome = p.outcome;
    if (p.rule_id) out.rule_id = p.rule_id;
    if (p.detail && p.outcome !== 'ALLOWED') out.detail = p.detail;
    return JSON.stringify(out);
  }

  const { run_id: _r, type: _t, ...rest } = p;
  return JSON.stringify(rest);
}

export function formatRunSummary(run: Partial<RunRecord> | null | undefined): string {
  if (!run) return 'No run selected yet.';
  const res = (run.result && typeof run.result === 'object' ? run.result : {}) as Record<
    string,
    unknown
  >;
  const m = (res.measurements && typeof res.measurements === 'object'
    ? res.measurements
    : {}) as Record<string, unknown>;

  const out: Record<string, unknown> = {
    scenario: run.scenario,
    state: run.state,
    ...(res.outcome ? { outcome: res.outcome } : {}),
    duration: formatDuration(run),
    ...(run.parameters && Object.keys(run.parameters).length ? { parameters: run.parameters } : {}),
    ...(res.summary ? { summary: res.summary } : {}),
    ...(run.error ? { error: run.error } : {}),
  };

  if (run.scenario === 'S1') {
    const file = m.captured_file as Record<string, unknown> | undefined;
    if (file && typeof file === 'object') {
      out.captured_file = {
        filename: file.filename,
        remote_path: file.remote_path,
        size_bytes: file.size_bytes,
      };
    } else if (m.authentication) {
      out.authentication = m.authentication;
    }
  } else if (run.scenario === 'S2' && Object.keys(m).length > 0) {
    out.stats = {
      ...(m.interface ? { interface: m.interface } : {}),
      ...(m.target_ip ? { target_ip: m.target_ip } : {}),
      ...(m.client_ip ? { client_ip: m.client_ip } : {}),
      ...(m.send_calls_succeeded != null ? { arp_sent: m.send_calls_succeeded } : {}),
      ...(m.restore_send_calls_succeeded != null ? { arp_restored: m.restore_send_calls_succeeded } : {}),
      ...(m.captured_packet_total != null ? { http_captured: m.captured_packet_total } : {}),
      ...(m.forwarding_path_verified != null ? { forwarding_verified: m.forwarding_path_verified } : {}),
    };
  } else if (run.scenario === 'S3' && m.sent != null) {
    const blocked =
      (Number(m.blocked_4xx) || 0) +
      (Number(m.rate_limited_429) || 0) +
      (Number(m.ip_banned_403) || 0);
    out.stats = {
      sent: m.sent,
      rps: m.rps,
      allowed: m.allowed ?? 0,
      blocked,
      ...(Number(m.rate_limited_429) > 0 ? { rate_limited_429: m.rate_limited_429 } : {}),
      ...(Number(m.ip_banned_403) > 0 ? { ip_banned_403: m.ip_banned_403 } : {}),
      ...(Number(m.errors) > 0 ? { errors: m.errors } : {}),
      avg_latency_ms: m.avg_latency_ms,
      max_latency_ms: m.max_latency_ms,
    };
  }

  return JSON.stringify(out, null, 2);
}
