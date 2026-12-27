import type { Config } from '../config.js';
import type { L7Scenario, Outcome } from '../types.js';

export interface L7ProgressEvent {
  worker_id: number;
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

async function sendDdosProbe(
  baseUrl: string,
  iterations: number,
  workerId: number,
  signal: AbortSignal,
): Promise<L7ProgressEvent & { errorMessage?: string }> {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const url = `${cleanBase}/api/reports/analytics?iterations=${iterations}`;
  const started = performance.now();
  const combined = AbortSignal.any([signal, AbortSignal.timeout(8000)]);

  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': `PBL4-Attacker-S3-DDoS/1.0 (worker=${workerId})`,
      },
      signal: combined,
    });
    const latency_ms = Math.round(performance.now() - started);
    const rule_id = res.headers.get('x-l7-rule-id');
    const blocked_by = res.headers.get('x-l7-blocked-by');
    let body: Record<string, unknown> | null = null;
    try {
      const ct = res.headers.get('content-type') || '';
      if (ct.includes('application/json')) body = (await res.json()) as Record<string, unknown>;
      else await res.text();
    } catch { /* ignore parse errors */ }

    if (res.status === 403 && (body?.shield === 'L3_IP_BLOCKLIST_ACTIVE' || blocked_by)) {
      return {
        worker_id: workerId,
        attempt: 0,
        status: 403,
        latency_ms,
        outcome: 'IP_BANNED',
        rule_id: rule_id || String(body?.rule_id || 'L7-IP-BAN'),
        blocked_by: blocked_by || 'L3_IP_BLOCKLIST_ACTIVE',
        detail: String(body?.reason || body?.message || 'Blocked by L7 IP Blocklist'),
      };
    }

    if (res.status === 429 || res.status === 503) {
      return {
        worker_id: workerId,
        attempt: 0,
        status: res.status,
        latency_ms,
        outcome: 'RATE_LIMITED',
        rule_id: rule_id || 'L7-DOS-001',
        blocked_by: blocked_by || String(body?.shield || 'L3_RATE_LIMIT_ACTIVE'),
        detail: String(body?.message || `Rate limited (${res.status})`),
      };
    }

    if (res.status === 401 || res.status === 400 || res.status === 403) {
      return {
        worker_id: workerId,
        attempt: 0,
        status: res.status,
        latency_ms,
        outcome: 'BLOCKED',
        rule_id: rule_id || 'L7-DOS-001',
        blocked_by,
        detail: String(body?.message || `HTTP ${res.status}`),
      };
    }

    if (res.ok) {
      return {
        worker_id: workerId,
        attempt: 0,
        status: res.status,
        latency_ms,
        outcome: 'ALLOWED',
        rule_id,
        blocked_by,
        detail: `App DDoS load=${String(body?.server_load || 'HIGH')} (${latency_ms}ms)`,
      };
    }

    return {
      worker_id: workerId,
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
      worker_id: workerId,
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
    const concurrency = Math.max(1, Math.min(20, Number(req.parameters.concurrency ?? 6)));
    const intervalMs = Math.max(50, Math.min(5000, Number(req.parameters.interval_ms ?? 200)));
    const iterations = Math.max(10000, Math.min(200000, Number(req.parameters.iterations ?? 80000)));
    const startedMs = Date.now();
    const deadline = startedMs + Math.max(500, req.durationMs);

    let sent = 0;
    let allowed = 0;
    let blocked4xx = 0;
    let rateLimited429 = 0;
    let ipBanned403 = 0;
    let errors = 0;
    let lastError: string | undefined;
    let lastProgressAt = 0;
    const latencies: number[] = [];

    const runWorker = async (workerId: number) => {
      let workerSent = 0;
      while (!req.signal.aborted && (workerSent === 0 || Date.now() < deadline)) {
        const probe = await sendDdosProbe(req.targetAppUrl, iterations, workerId, req.signal);
        if (req.signal.aborted && probe.status === 0) break;

        workerSent += 1;
        sent += 1;
        probe.attempt = sent;
        latencies.push(probe.latency_ms);

        if (probe.outcome === 'ALLOWED') allowed += 1;
        else if (probe.outcome === 'BLOCKED') blocked4xx += 1;
        else if (probe.outcome === 'RATE_LIMITED') rateLimited429 += 1;
        else if (probe.outcome === 'IP_BANNED') ipBanned403 += 1;
        else {
          errors += 1;
          lastError = probe.errorMessage || probe.detail;
        }

        // Throttle progress telemetry events when running high concurrency so God-View isn't flooded by controller events
        const now = Date.now();
        if (sent <= 3 || now - lastProgressAt >= 250 || probe.outcome !== 'ALLOWED') {
          lastProgressAt = now;
          req.onProgress?.(probe);
        }

        if (req.signal.aborted) break;
        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        await sleepAbortable(Math.min(intervalMs, remaining), req.signal);
      }
    };

    await Promise.all(Array.from({ length: concurrency }, (_, i) => runWorker(i + 1)));

    const elapsedSec = Math.max(0.1, (Date.now() - startedMs) / 1000);
    const rps = Math.round((sent / elapsedSec) * 10) / 10;
    const blocked = blocked4xx + rateLimited429 + ipBanned403;
    const avgLatency = latencies.length
      ? Math.round(latencies.reduce((s, v) => s + v, 0) / latencies.length)
      : 0;
    const maxLatency = latencies.length ? Math.max(...latencies) : 0;

    const measurements: Record<string, unknown> = {
      scenario: req.scenario,
      target_url: req.targetAppUrl,
      concurrency,
      iterations,
      sent,
      rps,
      allowed,
      blocked_4xx: blocked4xx,
      rate_limited_429: rateLimited429,
      ip_banned_403: ipBanned403,
      errors,
      avg_latency_ms: avgLatency,
      max_latency_ms: maxLatency,
    };

    if (sent === 0 && errors > 0) {
      return {
        outcome: 'INCONCLUSIVE',
        summary: `S3 App DDoS failed to reach target`,
        measurements,
        error: lastError || 'Target unreachable',
      };
    }

    if (sent > 0 && errors === sent && !req.signal.aborted) {
      return {
        outcome: 'INCONCLUSIVE',
        summary: `S3 App DDoS failed (${errors}/${sent} errors)`,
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
      summary: `S3 App DDoS (${concurrency} workers · ${sent} req @ ${rps} req/s · allowed=${allowed} · blocked=${blocked} · avg=${avgLatency}ms)`,
      measurements,
    };
  };
}
