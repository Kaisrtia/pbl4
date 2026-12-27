import { parseHeavyIterations } from '../utils/heavy-params.util';

export type L7RuleCategory = 'HEAVY_DOS';
export type L7RuleSeverity = 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface L7RuleDefinition {
  rule_id: string;
  rule_name: string;
  layer: 'L7_APPLICATION';
  category: L7RuleCategory;
  default_severity: L7RuleSeverity;
  description: string;
  threshold: string;
  defense_flag: 'rate_limit';
}

export interface L7RuleMatch {
  rule_id: string;
  rule_name: string;
  layer: 'L7_APPLICATION';
  category: L7RuleCategory;
  severity: L7RuleSeverity;
  client_ip: string;
  endpoint: string;
  matched_patterns: string[];
  offending_payload: string;
  threshold?: string;
  observed_value?: number;
  rate_rps?: number;
  attempts_count?: number;
}

export interface L7EvaluationInput {
  method: string;
  endpoint: string;
  clientIp: string;
  statusCode: number;
  query?: Record<string, unknown>;
  body?: Record<string, unknown>;
  responseHeaders?: Record<string, unknown>;
  errorBody?: Record<string, unknown> | null;
  nowMs?: number;
}

export interface L7EvaluationResult {
  is_suspicious: boolean;
  attack_tag?: L7RuleCategory;
  defense_action: 'allowed' | 'blocked' | 'rate_limited' | 'monitored';
  rule_match?: L7RuleMatch;
}

export const L7_RULE_CATALOG: readonly L7RuleDefinition[] = [
  {
    rule_id: 'L7-DOS-001',
    rule_name: 'Application-Layer DDoS / Heavy CPU Burst (S3)',
    layer: 'L7_APPLICATION',
    category: 'HEAVY_DOS',
    default_severity: 'HIGH',
    description:
      'Phát hiện tấn công DDoS tầng ứng dụng: tham số tính toán CPU nặng (iterations >= 50,000) hoặc burst >= 5 req/5s vào endpoint báo cáo.',
    threshold: 'iterations >= 50000 or >= 5 req / 5s',
    defense_flag: 'rate_limit',
  },
];

const DOS_WINDOW_MS = 5_000;
const HEAVY_ITERATIONS_THRESHOLD = 50_000;
const DOS_BURST_THRESHOLD = 5;

const dosWindows = new Map<string, number[]>();

export function getL7RuleCatalog(): L7RuleDefinition[] {
  return L7_RULE_CATALOG.map((r) => ({ ...r }));
}

export function resetL7RuleTrackers(): void {
  dosWindows.clear();
}

function truncatePayload(value: string, maxLen = 180): string {
  return value.length <= maxLen ? value : `${value.slice(0, maxLen)}...`;
}

function recordWindowEvent(
  ip: string,
  nowMs: number,
  windowMs: number,
): { count: number; rateRps: number } {
  const prev = dosWindows.get(ip) || [];
  const active = prev.filter((ts) => nowMs - ts <= windowMs);
  active.push(nowMs);
  dosWindows.set(ip, active);

  const count = active.length;
  const elapsedSec =
    count > 1
      ? Math.max((nowMs - active[0]) / 1000, 0.25)
      : Math.max(windowMs / 1000, 1);
  const rateRps = Math.round((count / elapsedSec) * 100) / 100;
  return { count, rateRps };
}

export function evaluateL7Rules(input: L7EvaluationInput): L7EvaluationResult {
  const nowMs = input.nowMs ?? Date.now();
  const endpoint = input.endpoint || '';
  const query = input.query || {};
  const body = input.body || {};
  const statusCode = input.statusCode;
  const errorShield = String(input.errorBody?.shield || '');

  // L7-DOS-001: Application-Layer DDoS (S3) trên /reports/ hoặc bất kỳ HTTP 429/503 load-shed nào
  if (
    endpoint.includes('/reports/') ||
    statusCode === 429 ||
    (statusCode === 503 && errorShield === 'L3_HEAVY_LOAD_SHED')
  ) {
    const rawIterInput =
      query.iterations !== undefined
        ? query.iterations
        : body.iterations !== undefined
          ? body.iterations
          : undefined;
    const rawIter =
      rawIterInput !== undefined ? parseHeavyIterations(rawIterInput, NaN) : NaN;
    const stats = recordWindowEvent(input.clientIp, nowMs, DOS_WINDOW_MS);

    const dosPatterns: string[] = [];
    if (!Number.isNaN(rawIter) && rawIter >= HEAVY_ITERATIONS_THRESHOLD) {
      dosPatterns.push(`heavy_cpu_iterations>=${HEAVY_ITERATIONS_THRESHOLD}`);
    } else if (rawIterInput !== undefined) {
      dosPatterns.push('heavy_cpu_iterations_param');
    }
    if (stats.count >= DOS_BURST_THRESHOLD) {
      dosPatterns.push(`report_burst>=${DOS_BURST_THRESHOLD}_in_5s`);
    }
    if (statusCode === 429) {
      dosPatterns.push('http_429_rate_limited');
    }
    if (statusCode === 503 && errorShield === 'L3_HEAVY_LOAD_SHED') {
      dosPatterns.push('heavy_load_shed_503');
    }

    if (dosPatterns.length > 0) {
      const def = L7_RULE_CATALOG[0];
      const isLoadShed = statusCode === 503 && errorShield === 'L3_HEAVY_LOAD_SHED';
      return {
        is_suspicious: true,
        attack_tag: 'HEAVY_DOS',
        defense_action:
          statusCode === 429 || isLoadShed ? 'rate_limited' : 'allowed',
        rule_match: {
          rule_id: def.rule_id,
          rule_name: def.rule_name,
          layer: def.layer,
          category: def.category,
          severity:
            statusCode === 429 || isLoadShed || stats.count >= DOS_BURST_THRESHOLD
              ? 'CRITICAL'
              : 'HIGH',
          client_ip: input.clientIp,
          endpoint,
          matched_patterns: dosPatterns,
          offending_payload: truncatePayload(
            !Number.isNaN(rawIter)
              ? `iterations=${rawIter} (${stats.count} reqs @ ${stats.rateRps} req/s)`
              : `${endpoint} (${stats.count} reqs @ ${stats.rateRps} req/s)`,
          ),
          threshold: def.threshold,
          observed_value: !Number.isNaN(rawIter) ? rawIter : stats.count,
          rate_rps: stats.rateRps,
          attempts_count: stats.count,
        },
      };
    }
  }

  return {
    is_suspicious: false,
    defense_action: 'allowed',
  };
}
