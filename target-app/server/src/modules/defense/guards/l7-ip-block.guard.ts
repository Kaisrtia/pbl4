import {
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Injectable,
} from '@nestjs/common';
import { extractClientIp } from '../../../common/interceptors/telemetry.interceptor';
import { IpBlocklistService } from '../ip-blocklist.service';

const CONTROL_PLANE_PREFIXES = [
  '/api/defense',
  '/api/system/health',
  '/api/system/reset',
];

@Injectable()
export class L7IpBlockGuard implements CanActivate {
  constructor(private readonly ipBlocklistService: IpBlocklistService) {}

  canActivate(context: ExecutionContext): boolean {
    const httpCtx = context.switchToHttp();
    const req = httpCtx.getRequest();
    const res = httpCtx.getResponse();

    const endpoint = String(req?.originalUrl || req?.url || '');

    // Không bao giờ khóa các endpoint điều khiển/giám sát của Máy 3 (God-View) & Admin
    if (
      CONTROL_PLANE_PREFIXES.some((prefix) => endpoint.startsWith(prefix))
    ) {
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
