import {
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Injectable,
} from '@nestjs/common';
import {
  extractClientIp,
  extractMixMetadata,
  sendTelemetryPayload,
} from '../../../common/interceptors/telemetry.interceptor';
import { envConfig } from '../../../config/env.config';
import { IpBlocklistService } from '../ip-blocklist.service';

const RULE_ID_TO_ATTACK_TAG: Readonly<Record<string, string>> = {
  'L7-SQLI-001': 'SQL_INJECTION',
  'L7-DOS-001': 'HEAVY_DOS',
  'L7-CMDI-001': 'COMMAND_INJECTION',
  'L7-TRAV-001': 'PATH_TRAVERSAL',
  'L7-EXFIL-001': 'DATA_EXFILTRATION',
  'L7-BRUTE-001': 'BRUTE_FORCE',
};

export function resolveAttackTagFromRuleId(ruleId: string): string {
  return RULE_ID_TO_ATTACK_TAG[ruleId] || 'BRUTE_FORCE';
}

const CONTROL_PLANE_PREFIXES = [
  '/health',
  '/api/defense',
  '/api/system/health',
  '/api/system/reset',
  '/api/system/ping',
];

function isControlPlanePath(endpoint: string): boolean {
  const pathname = endpoint.split('?')[0].replace(/\/+$/, '') || '/';
  return CONTROL_PLANE_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
}

@Injectable()
export class L7IpBlockGuard implements CanActivate {
  constructor(private readonly ipBlocklistService: IpBlocklistService) {}

  canActivate(context: ExecutionContext): boolean {
    const httpCtx = context.switchToHttp();
    const req = httpCtx.getRequest();
    const res = httpCtx.getResponse();

    const endpoint = String(req?.originalUrl || req?.url || '');

    // Không bao giờ khóa các endpoint điều khiển/giám sát của Máy 3 (God-View) & Admin
    if (isControlPlanePath(endpoint)) {
      return true;
    }

    const clientIp = extractClientIp(req);
    const blocked = this.ipBlocklistService.isBlocked(clientIp);
    if (!blocked) {
      return true;
    }

    const updated = this.ipBlocklistService.recordBlockedHit(clientIp) || blocked;

    if (typeof res?.setHeader === 'function' && !res.headersSent) {
      res.setHeader('X-L7-Blocked-By', `L7_IP_BAN_${updated.mode}`);
      if (updated.rule_id) {
        res.setHeader('X-L7-Rule-Id', updated.rule_id);
      }
    }

    const resolvedRuleId =
      updated.rule_id && /^L[127]-[A-Z]+-\d+$/.test(updated.rule_id)
        ? updated.rule_id
        : 'L7-BRUTE-001';
    const resolvedAttackTag = resolveAttackTagFromRuleId(resolvedRuleId);
    const mixMeta = extractMixMetadata(req?.headers);

    // Đẩy ngay telemetry về God-View vì NestJS Guard chạy trước Interceptor
    sendTelemetryPayload({
      timestamp: new Date().toISOString(),
      method: req?.method || 'GET',
      endpoint,
      status_code: HttpStatus.FORBIDDEN,
      response_time: 1,
      client_ip: clientIp,
      server_ip: process.env.TARGET_LAN_IP || envConfig.targetLanIp,
      payload_summary: {
        query: req?.query || {},
        user_agent: req?.headers?.['user-agent'],
        ...(mixMeta || {}),
        rule_id: resolvedRuleId,
        detected_patterns: [`l7_ip_ban_${updated.mode.toLowerCase()}`],
        offending_payload: `IP ${clientIp} blocked (${updated.reason})`,
      },
      is_suspicious: true,
      attack_tag: resolvedAttackTag,
      defense_action: 'blocked',
      rule_id: resolvedRuleId,
      metadata: {
        layer: 'L7_APPLICATION',
        ...(mixMeta || {}),
        l7_ip_ban: true,
        l7_auto_blocked: updated.mode === 'AUTO',
        block_mode: updated.mode,
        hits_blocked: updated.hits_blocked,
        reason: updated.reason,
        expires_at: updated.expires_at,
        l7_block_entry: updated,
      },
    });

    throw new HttpException(
      {
        statusCode: HttpStatus.FORBIDDEN,
        error: 'Forbidden',
        message: `L3 Application IP Ban (${updated.mode}): Địa chỉ IP ${clientIp} đang bị chặn tại tầng ứng dụng!`,
        shield: 'L3_IP_BLOCKLIST_ACTIVE',
        block_mode: updated.mode,
        client_ip: clientIp,
        reason: updated.reason,
        rule_id: updated.rule_id,
        expires_at: updated.expires_at,
        hits_blocked: updated.hits_blocked,
      },
      HttpStatus.FORBIDDEN,
    );
  }
}
