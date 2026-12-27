import type { Config } from '../config.js';
import type { L7Scenario, MixMode, Outcome } from '../types.js';

export interface L7ProgressEvent {
  attempt: number;
  status: number;
  latency_ms: number;
  outcome: 'ALLOWED' | 'BLOCKED' | 'RATE_LIMITED' | 'IP_BANNED' | 'ERROR';
  rule_id?: string | null;
  blocked_by?: string | null;
  detail?: string;
}

export interface L7ExecutionRequest {
  scenario: L7Scenario;
  targetAppUrl: string;
  durationMs: number;
  parameters: Record<string, number>;
  campaignId?: string;
  mixMode?: MixMode;
  signal: AbortSignal;
  onProgress?: (event: L7ProgressEvent) => void;
}

export interface L7ExecutionResult {
  outcome: Outcome;
  summary: string;
  measurements: Record<string, unknown>;
  error?: string;
}

export type L7Runner = (request: L7ExecutionRequest) => Promise<L7ExecutionResult>;

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0 || signal.aborted) return Promise.resolve();
  return new Promise(resolve => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    timer.unref();
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

async function sendL7Probe(
  baseUrl: string,
  scenario: L7Scenario,
  signal: AbortSignal,
): Promise<L7ProgressEvent & { errorMessage?: string }> {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const url =
    scenario === 'L7_SQLI'
      ? `${cleanBase}/api/auth/login`
      : `${cleanBase}/api/reports/analytics?iterations=80000`;

  const init: RequestInit =
    scenario === 'L7_SQLI'
      ? {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'User-Agent': 'PBL4-Attacker-L7/1.0',
          },
          body: JSON.stringify({
            username: "admin' --",
            password: 'random_password_bypass_attempt',
          }),
        }
      : {
          method: 'GET',
          headers: {
            Accept: 'application/json',
            'User-Agent': 'PBL4-Attacker-L7/1.0',
          },
        };

  const started = performance.now();
  const combined = AbortSignal.any([signal, AbortSignal.timeout(8000)]);

  try {
    const res = await fetch(url, { ...init, signal: combined });
    const latency_ms = Math.round(performance.now() - started);
    const rule_id = res.headers.get('x-l7-rule-id');
    const blocked_by = res.headers.get('x-l7-blocked-by');
    let body: Record<string, unknown> | null = null;
    try {
      const ct = res.headers.get('content-type') || '';
      if (ct.includes('application/json')) {
        body = (await res.json()) as Record<string, unknown>;
      } else {
        await res.text();
      }
    } catch {
      /* ignore body parse error */
    }

    if (res.status === 403 && (body?.shield === 'L3_IP_BLOCKLIST_ACTIVE' || blocked_by)) {
      return {
        attempt: 0,
        status: 403,
        latency_ms,
        outcome: 'IP_BANNED',
        rule_id: rule_id || String(body?.rule_id || 'L7-IP-BAN'),
        blocked_by: blocked_by || 'L3_IP_BLOCKLIST_ACTIVE',
        detail: String(body?.reason || body?.message || 'Blocked by L7 IP Blocklist'),
      };
    }

    if (res.status === 429) {
      return {
        attempt: 0,
        status: 429,
        latency_ms,
        outcome: 'RATE_LIMITED',
        rule_id: rule_id || 'L7-DOS-001',
        blocked_by: blocked_by || String(body?.shield || 'L3_RATE_LIMIT_ACTIVE'),
        detail: String(body?.message || 'Rate limited (429)'),
      };
    }

    if (res.status === 401 || res.status === 400 || res.status === 403) {
      return {
        attempt: 0,
        status: res.status,
        latency_ms,
        outcome: 'BLOCKED',
        rule_id: rule_id || (scenario === 'L7_SQLI' ? 'L7-SQLI-001' : null),
        blocked_by,
        detail: String(body?.message || `HTTP ${res.status}`),
      };
    }

    if (res.ok) {
      return {
        attempt: 0,
        status: res.status,
        latency_ms,
        outcome: 'ALLOWED',
        rule_id,
        blocked_by,
        detail:
          scenario === 'L7_SQLI'
            ? body?.access_token
              ? 'SQLi auth bypass succeeded (JWT issued)'
              : 'HTTP 200 OK'
            : `CPU analytics load=${String(body?.server_load || 'HIGH')}`,
      };
    }

    return {
      attempt: 0,
      status: res.status,
      latency_ms,
      outcome: 'ERROR',
      detail: `Unexpected HTTP ${res.status}`,
    };
  } catch (err) {
    const latency_ms = Math.round(performance.now() - started);
    const msg = err instanceof Error ? err.message : String(err);
    return {
      attempt: 0,
      status: 0,
      latency_ms,
      outcome: 'ERROR',
      detail: msg,
      errorMessage: msg,
    };
  }
}

export function createDefaultL7Runner(_config: Config, _graceMs = 3000): L7Runner {
  return async (req: L7ExecutionRequest): Promise<L7ExecutionResult> => {
    const intervalMs = Math.max(100, Math.min(5000, Number(req.parameters.interval_ms ?? 500)));
    const deadline = Date.now() + Math.max(500, req.durationMs);

    let sent = 0;
    let allowed = 0;
    let blocked401 = 0;
    let rateLimited429 = 0;
    let ipBanned403 = 0;
    let errors = 0;
    let lastError: string | undefined;
    const latencies: number[] = [];

    while (!req.signal.aborted && (sent === 0 || Date.now() < deadline)) {
      const probe = await sendL7Probe(req.targetAppUrl, req.scenario, req.signal);
      if (req.signal.aborted && probe.status === 0) break;

      sent += 1;
      probe.attempt = sent;
      latencies.push(probe.latency_ms);

      if (probe.outcome === 'ALLOWED') allowed += 1;
      else if (probe.outcome === 'BLOCKED') blocked401 += 1;
      else if (probe.outcome === 'RATE_LIMITED') rateLimited429 += 1;
      else if (probe.outcome === 'IP_BANNED') ipBanned403 += 1;
      else {
        errors += 1;
        lastError = probe.errorMessage || probe.detail;
      }

      req.onProgress?.(probe);

      if (req.signal.aborted) break;
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      await sleepAbortable(Math.min(intervalMs, remaining), req.signal);
    }

    const blocked = blocked401 + rateLimited429 + ipBanned403;
    const avgLatency = latencies.length
      ? Math.round(latencies.reduce((s, v) => s + v, 0) / latencies.length)
      : 0;
    const maxLatency = latencies.length ? Math.max(...latencies) : 0;

    const measurements: Record<string, unknown> = {
      scenario: req.scenario,
      target_url: req.targetAppUrl,
      sent,
      allowed,
      blocked_401_400: blocked401,
      rate_limited_429: rateLimited429,
      ip_banned_403: ipBanned403,
      errors,
      avg_latency_ms: avgLatency,
      max_latency_ms: maxLatency,
    };

    if (sent === 0 && errors > 0) {
      return {
        outcome: 'INCONCLUSIVE',
        summary: `${req.scenario} failed to reach target`,
        measurements,
        error: lastError || 'Target unreachable',
      };
    }

    if (sent > 0 && errors === sent && !req.signal.aborted) {
      return {
        outcome: 'INCONCLUSIVE',
        summary: `${req.scenario} failed (${errors}/${sent} errors)`,
        measurements,
        error: lastError || 'All L7 requests failed',
      };
    }

    const outcome: Outcome =
      blocked > 0 && allowed === 0
        ? 'BLOCKED'
        : sent === 0
          ? 'INCONCLUSIVE'
          : 'OBSERVED';

    return {
      outcome,
      summary: `${req.scenario} completed (${sent} req · allowed=${allowed} · blocked=${blocked} · avg=${avgLatency}ms)`,
      measurements,
    };
  };
}
