import {
  Injectable,
  NestInterceptor,
  ExecutionContext,
  CallHandler,
  Logger,
  Optional,
} from '@nestjs/common';
import { Observable } from 'rxjs';
import { tap } from 'rxjs/operators';
import http from 'http';
import https from 'https';
import { envConfig } from '../../config/env.config';
import { evaluateL7Rules } from '../rules/l7-rule-matcher';
import { IpBlocklistService } from '../../modules/defense/ip-blocklist.service';
import {
  extractClientIp,
  normalizeClientIp,
} from '../utils/client-ip.util';

export { extractClientIp, normalizeClientIp };

export interface TelemetryDeliveryStats {
  target_url: string;
  sent_count: number;
  error_count: number;
  dropped_count: number;
  in_flight: number;
  last_sent_at: string | null;
  last_error: string | null;
  last_error_at: string | null;
}

const MAX_INFLIGHT_TELEMETRY = 64;
const httpTelemetryAgent = new http.Agent({
  keepAlive: true,
  maxSockets: 16,
  maxFreeSockets: 4,
});
const httpsTelemetryAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 16,
  maxFreeSockets: 4,
});

const deliveryStats: TelemetryDeliveryStats = {
  target_url: envConfig.godviewTelemetryUrl,
  sent_count: 0,
  error_count: 0,
  dropped_count: 0,
  in_flight: 0,
  last_sent_at: null,
  last_error: null,
  last_error_at: null,
};

export interface MixHeaderMetadata {
  campaign_id?: string;
  mix_mode?: string;
  phase_index?: number;
  scenario?: string;
}

export function extractMixMetadata(
  headers?: Record<string, unknown>,
): MixHeaderMetadata | null {
  if (!headers) return null;
  const readStr = (key: string): string | undefined => {
    const val = headers[key];
    if (typeof val === 'string' && val.trim()) return val.trim().slice(0, 80);
    if (Array.isArray(val) && typeof val[0] === 'string' && val[0].trim()) {
      return val[0].trim().slice(0, 80);
    }
    return undefined;
  };
  const campaignId = readStr('x-pbl4-campaign-id');
  const mixMode = readStr('x-pbl4-mix-mode');
  const scenario = readStr('x-pbl4-scenario');
  const rawPhase = readStr('x-pbl4-phase-index');
  const phaseIndex =
    rawPhase !== undefined && /^\d+$/.test(rawPhase)
      ? Number(rawPhase)
      : undefined;
  if (!campaignId && !mixMode && !scenario && phaseIndex === undefined) {
    return null;
  }
  return {
    ...(campaignId ? { campaign_id: campaignId } : {}),
    ...(mixMode ? { mix_mode: mixMode } : {}),
    ...(phaseIndex !== undefined ? { phase_index: phaseIndex } : {}),
    ...(scenario ? { scenario } : {}),
  };
}

export function getTelemetryDeliveryStats(): TelemetryDeliveryStats {
  return {
    ...deliveryStats,
    target_url:
      process.env.GODVIEW_TELEMETRY_URL || envConfig.godviewTelemetryUrl,
  };
}

export function sendTelemetryPayload(payload: Record<string, unknown>): void {
  const targetUrl =
    process.env.GODVIEW_TELEMETRY_URL || envConfig.godviewTelemetryUrl;
  deliveryStats.target_url = targetUrl;

  // Chặn bão mở socket telemetry dưới tải Concurrent Mix gây cạn ulimit -n của Target (EC-07)
  if (deliveryStats.in_flight >= MAX_INFLIGHT_TELEMETRY) {
    deliveryStats.dropped_count += 1;
    return;
  }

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
      agent: isHttps ? httpsTelemetryAgent : httpTelemetryAgent,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(data),
        'X-Target-Node-IP': String(payload.server_ip || envConfig.targetLanIp),
      },
      timeout: envConfig.godviewTimeoutMs,
    };

    deliveryStats.in_flight += 1;
    let settled = false;
    const finishInFlight = () => {
      deliveryStats.in_flight = Math.max(0, deliveryStats.in_flight - 1);
    };
    const recordError = (msg: string) => {
      if (settled) return;
      settled = true;
      finishInFlight();
      deliveryStats.error_count += 1;
      deliveryStats.last_error = msg;
      deliveryStats.last_error_at = new Date().toISOString();
    };

    const req = transport.request(options, (res) => {
      res.resume();
      if (!settled) {
        settled = true;
        finishInFlight();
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

@Injectable()
export class TelemetryInterceptor implements NestInterceptor {
  private readonly logger = new Logger(TelemetryInterceptor.name);

  constructor(
    @Optional()
    private readonly ipBlocklistService?: IpBlocklistService,
  ) {}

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

    // Bỏ qua các request điều khiển nội bộ (healthcheck, reset, cấu hình khiên/blocklist từ Monitor, hoặc ClientBot khi không bật cờ hiển thị)
    if (
      endpoint.startsWith('/api/system/health') ||
      endpoint.startsWith('/api/system/reset') ||
      endpoint.startsWith('/api/defense') ||
      (!includeClientBot && userAgent.includes('PBL4-ClientBot'))
    ) {
      return;
    }

    const responseHeaders =
      typeof res?.getHeaders === 'function' ? res.getHeaders() : {};
    const errorResponse =
      typeof error?.getResponse === 'function' ? error.getResponse() : null;
    const errorBody =
      errorResponse && typeof errorResponse === 'object'
        ? (errorResponse as Record<string, unknown>)
        : null;

    // Đánh giá chuẩn hóa theo tập Luật Phát Hiện Tầng Ứng Dụng (L7RuleMatcher - Task F2-T3)
    const evaluation = evaluateL7Rules({
      method,
      endpoint,
      clientIp,
      statusCode,
      query: req.query || {},
      body: req.body && typeof req.body === 'object' ? req.body : {},
      responseHeaders,
      errorBody,
    });

    const ruleMatch = evaluation.rule_match;

    // Ghi nhận vi phạm L7 vào IpBlocklistService (tự động ban IP nếu auto_block đang BẬT và đạt ngưỡng)
    const violationResult =
      ruleMatch && this.ipBlocklistService
        ? this.ipBlocklistService.recordViolation(
            clientIp,
            ruleMatch.rule_id,
            ruleMatch.rule_name,
          )
        : null;

    // Gắn header nhận diện Rule ID & Auto-Block (nếu response chưa gửi headers)
    if (
      ruleMatch &&
      typeof res?.setHeader === 'function' &&
      !res.headersSent
    ) {
      res.setHeader('X-L7-Rule-Id', ruleMatch.rule_id);
      if (violationResult?.auto_blocked) {
        res.setHeader('X-L7-Blocked-By', 'L7_IP_BAN_AUTO');
      }
    }

    const mixMeta = extractMixMetadata(req.headers);

    const cleanEndpoint = endpoint.split('?')[0];
    const isAdminVaultFilePath =
      cleanEndpoint === '/api/admin/vault/env-file' ||
      cleanEndpoint.endsWith('/admin/vault/env-file');
    const isAdminVaultPath =
      cleanEndpoint === '/api/admin/vault' ||
      cleanEndpoint.endsWith('/admin/vault');
    const isAuthProfilePath =
      cleanEndpoint === '/api/auth/profile' ||
      cleanEndpoint === '/api/auth/me' ||
      cleanEndpoint.endsWith('/auth/profile') ||
      cleanEndpoint.endsWith('/auth/me');

    let responsePreview: Record<string, unknown> | undefined;
    if (isAdminVaultFilePath && typeof responseBody === 'string') {
      responsePreview = {
        filename: 'lab-db-mock.env',
        bytes: Buffer.byteLength(responseBody, 'utf8'),
        content: responseBody,
      };
    } else if (
      isAdminVaultPath &&
      responseBody &&
      typeof responseBody === 'object'
    ) {
      responsePreview = {
        verified_session: responseBody.verified_session,
        database: responseBody.database,
        mock_db_env: responseBody.mock_db_env,
      };
    } else if (
      isAuthProfilePath &&
      responseBody &&
      typeof responseBody === 'object'
    ) {
      responsePreview = {
        user: responseBody.user,
      };
    }

    const postExploitMeta =
      statusCode === 200 &&
      req.user?.auth_method === 'SQLI_BYPASS' &&
      (isAdminVaultFilePath || isAdminVaultPath || isAuthProfilePath)
        ? {
            post_exploit: true,
            proof_stage: isAdminVaultFilePath
              ? 'ADMIN_VAULT_FILE_DOWNLOADED'
              : isAdminVaultPath
                ? 'ADMIN_VAULT_EXFILTRATED'
                : 'ADMIN_PROFILE_VERIFIED',
            compromised_user: String(req.user.username || 'unknown'),
            compromised_role: String(req.user.role || 'unknown'),
            ...(responsePreview ? { response_preview: responsePreview } : {}),
          }
        : null;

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
        ...(mixMeta || {}),
        ...(postExploitMeta || {}),
        ...(ruleMatch
          ? {
              rule_id: ruleMatch.rule_id,
              detected_patterns: ruleMatch.matched_patterns,
              offending_payload: ruleMatch.offending_payload,
              attempts_count: ruleMatch.attempts_count,
              rate_rps: ruleMatch.rate_rps,
            }
          : {}),
      },
      is_suspicious: postExploitMeta ? true : evaluation.is_suspicious,
      attack_tag: postExploitMeta ? 'SQL_INJECTION' : evaluation.attack_tag,
      defense_action: postExploitMeta
        ? 'allowed'
        : violationResult?.auto_blocked
          ? 'blocked'
          : evaluation.defense_action,
      ...(ruleMatch || mixMeta || postExploitMeta
        ? {
            ...(ruleMatch
              ? {
                  rule_id: ruleMatch.rule_id,
                  rule_match: ruleMatch,
                }
              : {}),
            metadata: {
              ...(ruleMatch
                ? {
                    layer: ruleMatch.layer,
                    rule_id: ruleMatch.rule_id,
                    rule_name: ruleMatch.rule_name,
                    severity: ruleMatch.severity,
                    threshold: ruleMatch.threshold,
                    observed_value: ruleMatch.observed_value,
                  }
                : {}),
              ...(mixMeta || {}),
              ...(postExploitMeta || {}),
              ...(violationResult
                ? {
                    l7_violation_count: violationResult.violation_count,
                    l7_auto_blocked: violationResult.auto_blocked,
                    l7_block_entry: violationResult.entry,
                  }
                : {}),
            },
          }
        : {}),
    };

    // Bắn telemetry về trạm trung chuyển God-View không chặn request
    sendTelemetryPayload(payload);
  }
}
