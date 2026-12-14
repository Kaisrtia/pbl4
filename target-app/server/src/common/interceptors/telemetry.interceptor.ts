import {
  Injectable,
  NestInterceptor,
  ExecutionContext,
  CallHandler,
  Logger,
} from '@nestjs/common';
import { Observable } from 'rxjs';
import { tap } from 'rxjs/operators';
import http from 'http';
import https from 'https';
import { envConfig } from '../../config/env.config';

export interface TelemetryDeliveryStats {
  target_url: string;
  sent_count: number;
  error_count: number;
  last_sent_at: string | null;
  last_error: string | null;
  last_error_at: string | null;
}

const deliveryStats: TelemetryDeliveryStats = {
  target_url: envConfig.godviewTelemetryUrl,
  sent_count: 0,
  error_count: 0,
  last_sent_at: null,
  last_error: null,
  last_error_at: null,
};

export function getTelemetryDeliveryStats(): TelemetryDeliveryStats {
  return {
    ...deliveryStats,
    target_url:
      process.env.GODVIEW_TELEMETRY_URL || envConfig.godviewTelemetryUrl,
  };
}

export function extractClientIp(req: any): string {
  const forwarded = req?.headers?.['x-forwarded-for'];
  const rawIp = Array.isArray(forwarded)
    ? forwarded[0]
    : typeof forwarded === 'string' && forwarded.trim().length > 0
      ? forwarded.split(',')[0]
      : req?.ip || req?.socket?.remoteAddress || '127.0.0.1';
  const cleaned = String(rawIp).trim().replace(/^::ffff:/, '');
  return cleaned === '::1' ? '127.0.0.1' : cleaned;
}

@Injectable()
export class TelemetryInterceptor implements NestInterceptor {
  private readonly logger = new Logger(TelemetryInterceptor.name);

  intercept(context: ExecutionContext, next: CallHandler): Observable<any> {
    const startTime = Date.now();
    const httpContext = context.switchToHttp();
    const req = httpContext.getRequest();
    const res = httpContext.getResponse();

    return next.handle().pipe(
      tap({
        next: (body) => {
          this.processAndSendTelemetry(req, res, startTime, body, null);
        },
        error: (err) => {
          this.processAndSendTelemetry(req, res, startTime, null, err);
        },
      }),
    );
  }

  private processAndSendTelemetry(
    req: any,
    res: any,
    startTime: number,
    responseBody: any,
    error: any,
  ) {
    const responseTime = Date.now() - startTime;
    const statusCode = error
      ? error.status || error.statusCode || 500
      : res.statusCode || 200;
    const clientIp = extractClientIp(req);
    const endpoint = req.originalUrl || req.url || '';
    const method = req.method || 'GET';
    const userAgent = String(req.headers['user-agent'] || '');
    const forceVisible = req.headers['x-telemetry-visible'] === '1';
    const includeClientBot =
      forceVisible ||
      process.env.TELEMETRY_INCLUDE_CLIENT_BOT === 'true' ||
      envConfig.telemetryIncludeClientBot;

    // Bỏ qua các request hệ thống chạy nền (healthcheck, God-View defense status sync, hoặc ClientBot khi không bật cờ hiển thị)
    if (
      endpoint.startsWith('/api/system/health') ||
      (method === 'GET' && endpoint.startsWith('/api/defense/status')) ||
      (!includeClientBot && userAgent.includes('PBL4-ClientBot'))
    ) {
      return;
    }

    // Xác định dấu hiệu tấn công sơ bộ
    let attackTag: string | undefined = undefined;
    let isSuspicious = false;
    let defenseAction: string = 'allowed';

    const bodyStr = JSON.stringify(req.body || {});
    const queryStr = JSON.stringify(req.query || {});

    if (
      endpoint.includes('/auth/login') &&
      (bodyStr.includes("'") ||
        bodyStr.includes('--') ||
        bodyStr.includes('/*'))
    ) {
      attackTag = 'SQL_INJECTION';
      isSuspicious = true;
      defenseAction = statusCode === 429 ? 'rate_limited' : statusCode >= 400 ? 'sanitized' : 'allowed';
    } else if (
      endpoint.includes('/auth/login') &&
      (statusCode === 401 || statusCode === 429)
    ) {
      attackTag = 'BRUTE_FORCE';
      isSuspicious = true;
      defenseAction = statusCode === 429 ? 'rate_limited' : 'monitored';
    } else if (
      endpoint.includes('/reports/') &&
      (queryStr.includes('iterations') || bodyStr.includes('iterations'))
    ) {
      attackTag = 'HEAVY_DOS';
      isSuspicious = true;
      defenseAction = statusCode === 429 ? 'rate_limited' : 'allowed';
    } else if (
      endpoint.includes('/files/download') &&
      (queryStr.includes('..') ||
        queryStr.includes('/') ||
        queryStr.includes('\\'))
    ) {
      attackTag = 'PATH_TRAVERSAL';
      isSuspicious = true;
      defenseAction = statusCode >= 400 ? 'blocked' : 'allowed';
    } else if (
      endpoint.includes('/system/network-ping') &&
      [';', '|', '&', '`', '$', '(', ')', '>', '<'].some(
        (char) => queryStr.includes(char) || endpoint.includes(char),
      )
    ) {
      attackTag = 'COMMAND_INJECTION';
      isSuspicious = true;
      defenseAction = statusCode >= 400 ? 'blocked' : 'allowed';
    } else if (statusCode === 429) {
      attackTag = 'BRUTE_FORCE';
      isSuspicious = true;
      defenseAction = 'rate_limited';
    }

    const payload = {
      timestamp: new Date().toISOString(),
      method,
      endpoint,
      status_code: statusCode,
      response_time: responseTime,
      client_ip: clientIp,
      server_ip: process.env.TARGET_LAN_IP || envConfig.targetLanIp,
      payload_summary: {
        query: req.query,
        body_preview: req.method === 'POST' ? req.body : undefined,
        user_agent: req.headers['user-agent'],
      },
      is_suspicious: isSuspicious,
      attack_tag: attackTag,
      defense_action: defenseAction,
    };

    // Bắn telemetry về trạm trung chuyển God-View không chặn request
    this.sendToGodView(payload);
  }

  private sendToGodView(payload: any) {
    const targetUrl =
      process.env.GODVIEW_TELEMETRY_URL || envConfig.godviewTelemetryUrl;
    deliveryStats.target_url = targetUrl;

    try {
      const url = new URL(targetUrl);
      const isHttps = url.protocol === 'https:';
      const transport = isHttps ? https : http;
      const data = JSON.stringify(payload);

      const options: http.RequestOptions = {
        hostname: url.hostname,
        port: url.port || (isHttps ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data),
          'X-Target-Node-IP': payload.server_ip || envConfig.targetLanIp,
        },
        timeout: envConfig.godviewTimeoutMs,
      };

      let settled = false;
      const recordError = (msg: string) => {
        if (settled) return;
        settled = true;
        deliveryStats.error_count += 1;
        deliveryStats.last_error = msg;
        deliveryStats.last_error_at = new Date().toISOString();
      };

      const req = transport.request(options, (res) => {
        // Đọc hết response stream để giải phóng socket trong keep-alive pool
        res.resume();
        if (!settled) {
          settled = true;
          if ((res.statusCode || 500) >= 200 && (res.statusCode || 500) < 300) {
            deliveryStats.sent_count += 1;
            deliveryStats.last_sent_at = new Date().toISOString();
          } else {
            deliveryStats.error_count += 1;
            deliveryStats.last_error = `HTTP ${res.statusCode}`;
            deliveryStats.last_error_at = new Date().toISOString();
          }
        }
      });

      req.on('timeout', () => {
        recordError(`Timeout after ${envConfig.godviewTimeoutMs}ms`);
        req.destroy();
      });

      req.on('error', (err) => {
        // God-View chưa chạy hoặc mất mạng LAN -> ghi nhận thống kê lỗi, không làm chậm Target Server
        recordError(err?.message || 'Connection error');
      });

      req.write(data);
      req.end();
    } catch (err: any) {
      deliveryStats.error_count += 1;
      deliveryStats.last_error = err?.message || 'Invalid GODVIEW_TELEMETRY_URL';
      deliveryStats.last_error_at = new Date().toISOString();
    }
  }
}
