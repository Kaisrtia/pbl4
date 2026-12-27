/**
 * Chuẩn hóa địa chỉ IP client nhất quán trên toàn bộ Target Server
 * (TelemetryInterceptor, L7IpBlockGuard, DynamicRateLimitGuard, IpBlocklistService, SystemController).
 */
export function normalizeClientIp(raw: unknown): string {
  if (raw === null || raw === undefined) return '';
  let candidate = String(raw).trim().replace(/^"+|"+$/g, '');
  if (!candidate || candidate.toLowerCase() === 'unknown') return '';

  // Xử lý dạng [::1]:12345 hoặc [::ffff:192.168.1.10]:8080
  const bracketed = candidate.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketed) {
    candidate = bracketed[1];
  }

  candidate = candidate.replace(/^::ffff:/i, '');

  // Bỏ cổng đính kèm ở IPv4 (vd: 172.30.44.1:54321 -> 172.30.44.1)
  const ipv4Port = candidate.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
  if (ipv4Port) {
    candidate = ipv4Port[1];
  }

  if (candidate === '::1') return '127.0.0.1';
  return candidate;
}

export function extractClientIp(req: any): string {
  const forwarded = req?.headers?.['x-forwarded-for'];
  const candidates: string[] = [];

  if (Array.isArray(forwarded)) {
    for (const item of forwarded) {
      if (typeof item === 'string') {
        candidates.push(...item.split(','));
      }
    }
  } else if (typeof forwarded === 'string') {
    candidates.push(...forwarded.split(','));
  }

  const realIp = req?.headers?.['x-real-ip'];
  if (typeof realIp === 'string') {
    candidates.push(realIp);
  }

  if (typeof req?.ip === 'string') {
    candidates.push(req.ip);
  }
  if (typeof req?.socket?.remoteAddress === 'string') {
    candidates.push(req.socket.remoteAddress);
  }

  for (const raw of candidates) {
    const normalized = normalizeClientIp(raw);
    if (normalized) {
      return normalized;
    }
  }
  return '127.0.0.1';
}
