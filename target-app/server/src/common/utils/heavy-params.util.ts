/**
 * Bộ phân tích tham số chuẩn hóa cho các endpoint Heavy CPU DoS (/api/reports/*).
 * Dùng chung giữa ReportsController, ReportsService, DynamicRateLimitGuard và L7RuleMatcher
 * để triệt tiêu lệch parse giữa parseInt("2000000abc") vs Number() / NaN / Infinity (EC-01).
 */
export const DEFAULT_HEAVY_ITERATIONS = 100_000;
export const MIN_HEAVY_ITERATIONS = 1_000;
export const MAX_HEAVY_ITERATIONS = 2_000_000;

export const DEFAULT_HEAVY_DELAY_MS = 0;
export const MIN_HEAVY_DELAY_MS = 0;
export const MAX_HEAVY_DELAY_MS = 5_000;

export function parseHeavyIterations(
  raw: unknown,
  fallback = DEFAULT_HEAVY_ITERATIONS,
): number {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return fallback;
    const parsed = Number(trimmed);
    if (parsed === Infinity) return MAX_HEAVY_ITERATIONS;
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(
      Math.max(Math.trunc(parsed), MIN_HEAVY_ITERATIONS),
      MAX_HEAVY_ITERATIONS,
    );
  }
  if (typeof raw === 'number') {
    if (raw === Infinity) return MAX_HEAVY_ITERATIONS;
    if (!Number.isFinite(raw)) return fallback;
    return Math.min(
      Math.max(Math.trunc(raw), MIN_HEAVY_ITERATIONS),
      MAX_HEAVY_ITERATIONS,
    );
  }
  return fallback;
}

export function parseHeavyDelayMs(
  raw: unknown,
  fallback = DEFAULT_HEAVY_DELAY_MS,
): number {
  if (raw === undefined || raw === null) return fallback;
  const parsed =
    typeof raw === 'string'
      ? raw.trim() === ''
        ? NaN
        : Number(raw.trim())
      : typeof raw === 'number'
        ? raw
        : NaN;
  if (parsed === Infinity) return MAX_HEAVY_DELAY_MS;
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(
    Math.max(Math.trunc(parsed), MIN_HEAVY_DELAY_MS),
    MAX_HEAVY_DELAY_MS,
  );
}
