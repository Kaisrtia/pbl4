import {
  CallHandler,
  ExecutionContext,
  Injectable,
  NestInterceptor,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Observable, from } from 'rxjs';
import { mergeMap } from 'rxjs/operators';
import { ReportsService } from '../../modules/reports/reports.service';

const EXEMPT_PREFIXES = [
  '/health',
  '/api/defense',
  '/api/system',
  '/api/reports',
];

const DEFAULT_BROWSER_QUEUE_WAIT_MS = 1650;
const CLIENT_BOT_QUEUE_WAIT_MS = 250;

function isExemptFromDataPlaneContention(endpoint: string): boolean {
  const pathname = endpoint.split('?')[0].replace(/\/+$/, '') || '/';
  if (!pathname.startsWith('/api/')) {
    return true;
  }
  return EXEMPT_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
}

@Injectable()
export class DataPlaneOverloadInterceptor implements NestInterceptor {
  constructor(private readonly reportsService: ReportsService) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<any> {

    const httpCtx = context.switchToHttp();
    const req = httpCtx.getRequest();
    const res = httpCtx.getResponse();
    const endpoint = String(req?.originalUrl || req?.url || '');

    // Giữ sống 100% Control-Plane (/api/defense, /api/system) để God-View luôn điều khiển & Reset < 3s
    if (isExemptFromDataPlaneContention(endpoint)) {
      return next.handle();
    }

    const initialSnapshot = this.reportsService.getOverloadSnapshot();
    if (!initialSnapshot.overloaded) {
      return next.handle();
    }

    const waitMs = this.resolveQueueWaitMs(req);
    const waitStartedAt = Date.now();

    return from(this.reportsService.waitForRecovery(waitMs)).pipe(
      mergeMap((recovered) => {
        if (recovered) {
          return next.handle();
        }

        const waitedMs = Date.now() - waitStartedAt;
        const latest = this.reportsService.getOverloadSnapshot();

        if (typeof res?.setHeader === 'function' && !res.headersSent) {
          res.setHeader('Retry-After', '2');
          res.setHeader('X-Data-Plane-Status', 'OVERLOADED_503');
        }

        throw new ServiceUnavailableException({
          statusCode: 503,
          error: 'Service Unavailable',
          code: 'DATA_PLANE_OVERLOADED',
          message:
            'Máy chủ ElectroShop tạm thời ngưng phản hồi (HTTP 503) do quá tải tài nguyên CPU!',
          active_heavy_jobs: latest.active_jobs,
          recent_heavy_burst: latest.recent_burst_count,
          queue_wait_ms: waitedMs,
          retry_after_ms: 2000,
        });
      }),
    );
  }

  private resolveQueueWaitMs(req: any): number {
    const headerOverride = Number(req?.headers?.['x-overload-wait-ms']);
    if (Number.isFinite(headerOverride) && headerOverride >= 20) {
      return Math.min(3000, Math.floor(headerOverride));
    }

    const userAgent = String(req?.headers?.['user-agent'] || '');
    if (userAgent.includes('PBL4-ClientBot')) {
      return CLIENT_BOT_QUEUE_WAIT_MS;
    }

    return DEFAULT_BROWSER_QUEUE_WAIT_MS;
  }
}
