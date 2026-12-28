import {
  Injectable,
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Inject,
  Optional,
} from '@nestjs/common';
import { DEFENSE_SERVICE_TOKEN, IDefenseService } from '../defense.constants';
import { envConfig } from '../../../config/env.config';
import {
  extractClientIp,
  sendTelemetryPayload,
} from '../../../common/interceptors/telemetry.interceptor';
import { evaluateL7Rules } from '../../../common/rules/l7-rule-matcher';
import { IpBlocklistService } from '../ip-blocklist.service';
import {
  DEFAULT_HEAVY_ITERATIONS,
  parseHeavyIterations,
} from '../../../common/utils/heavy-params.util';

export type RateLimitScope = 'reports' | 'auth' | 'default';

interface TokenBucketState {
  tokens: number;
  lastRefillMs: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  algorithm: 'TOKEN_BUCKET';
  scope: RateLimitScope;
  cost: number;
  capacity: number;
  tokensRemaining: number;
  retryAfterMs: number;
  ruleId: string;
}

const MAX_TRACKED_BUCKETS = 2000;

@Injectable()
export class DynamicRateLimitGuard implements CanActivate {
  private readonly buckets = new Map<string, TokenBucketState>();
  private readonly windowMs = envConfig.rateLimit.windowMs;
  private readonly maxRequests = envConfig.rateLimit.maxRequests;

  constructor(
    @Inject(DEFENSE_SERVICE_TOKEN)
    private readonly defenseService: IDefenseService,
    @Optional()
    private readonly ipBlocklistService?: IpBlocklistService,
  ) {}

  private resolveScopeAndCost(request: any): {
    scope: RateLimitScope;
    cost: number;
    ruleId: string;
  } {
    const endpoint = String(request?.originalUrl || request?.url || '');
    if (endpoint.includes('/reports/')) {
      const rawIter =
        request?.query?.iterations ?? request?.body?.iterations ?? DEFAULT_HEAVY_ITERATIONS;
      const iterations = parseHeavyIterations(rawIter, DEFAULT_HEAVY_ITERATIONS);
      let cost = 1;
      if (iterations >= 100_000) {
        cost = 3;
      } else if (iterations >= 50_000) {
        cost = 2;
      }
      return { scope: 'reports', cost, ruleId: 'L7-DOS-001' };
    }
    if (endpoint.includes('/auth/login')) {
      return { scope: 'auth', cost: 1, ruleId: 'L7-BRUTE-001' };
    }
    return { scope: 'default', cost: 1, ruleId: 'L7-BRUTE-001' };
  }

  private pruneIdleBuckets(
    nowMs: number,
    capacity: number,
    refillRatePerMs: number,
  ): void {
    if (this.buckets.size < MAX_TRACKED_BUCKETS) return;
    const idleCutoffMs = Math.max(this.windowMs * 4, 30_000);
    for (const [key, state] of this.buckets.entries()) {
      if (nowMs - state.lastRefillMs >= idleCutoffMs) {
        this.buckets.delete(key);
      }
    }
    // Ưu tiên đuổi bucket gần đầy token (IP giả 1-hit / client nhẹ) để không thả nhầm attacker đang cạn token
    if (this.buckets.size >= MAX_TRACKED_BUCKETS) {
      const nearlyFullThreshold = Math.max(0, capacity - 1);
      for (const [key, state] of this.buckets.entries()) {
        if (this.buckets.size < MAX_TRACKED_BUCKETS) break;
        const elapsedMs = Math.max(0, nowMs - state.lastRefillMs);
        const effectiveTokens = Math.min(
          capacity,
          state.tokens + elapsedMs * refillRatePerMs,
        );
        if (effectiveTokens >= nearlyFullThreshold) {
          this.buckets.delete(key);
        }
      }
    }
    // Fallback LRU: nếu toàn bộ bucket đều đang cạn token thì đuổi key lâu nhất chưa được chạm
    while (this.buckets.size >= MAX_TRACKED_BUCKETS) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey === undefined) break;
      this.buckets.delete(oldestKey);
    }
  }

  /**
   * Đánh giá bằng thuật toán Token Bucket theo từng (IP, scope) và trọng số chi phí CPU (cost).
   * - O(1) thời gian & O(1) bộ nhớ cho mỗi bucket (không cần mảng timestamp).
   * - Nạp token liên tục theo thời gian thực -> triệt tiêu hiện tượng 2x boundary burst của Fixed Window.
   * - Tách scope giữa `/reports/*` và `/auth/login` để tránh DoS làm nghẽn người dùng bình thường.
   */
  consume(
    clientIp: string,
    scope: RateLimitScope,
    cost = 1,
    nowMs = Date.now(),
    ruleId = 'L7-BRUTE-001',
  ): RateLimitDecision {
    const capacity = Math.max(1, this.maxRequests);
    const refillRatePerMs = capacity / Math.max(1, this.windowMs);
    const safeCost = Math.min(Math.max(1, cost), capacity);
    const key = `${clientIp}:${scope}`;

    this.pruneIdleBuckets(nowMs, capacity, refillRatePerMs);

    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = { tokens: capacity, lastRefillMs: nowMs };
      this.buckets.set(key, bucket);
    } else {
      const elapsedMs = Math.max(0, nowMs - bucket.lastRefillMs);
      if (elapsedMs > 0) {
        bucket.tokens = Math.min(
          capacity,
          bucket.tokens + elapsedMs * refillRatePerMs,
        );
        bucket.lastRefillMs = nowMs;
      }
      // Đẩy key vừa dùng xuống cuối Map -> đầu Map luôn là key lâu nhất chưa dùng (LRU)
      this.buckets.delete(key);
      this.buckets.set(key, bucket);
    }

    if (bucket.tokens < safeCost) {
      const deficit = safeCost - bucket.tokens;
      const retryAfterMs = Math.ceil(deficit / refillRatePerMs);
      return {
        allowed: false,
        algorithm: 'TOKEN_BUCKET',
        scope,
        cost: safeCost,
        capacity,
        tokensRemaining: Math.floor(bucket.tokens),
        retryAfterMs,
        ruleId,
      };
    }

    bucket.tokens = Math.max(0, bucket.tokens - safeCost);
    return {
      allowed: true,
      algorithm: 'TOKEN_BUCKET',
      scope,
      cost: safeCost,
      capacity,
      tokensRemaining: Math.floor(bucket.tokens),
      retryAfterMs: 0,
      ruleId,
    };
  }

  canActivate(context: ExecutionContext): boolean {
    // 1. Kiểm tra trạng thái Khiên L3 (Rate Limiting)
    if (!this.defenseService.isRateLimitEnabled()) {
      // Khiên TẮT: Cho phép mọi request chạy tự do (mô phỏng DoS / Brute-force)
      return true;
    }

    // 2. Khiên BẬT: Áp dụng Token Bucket theo (IP, scope) + trọng số CPU
    const httpCtx = context.switchToHttp();
    const request = httpCtx.getRequest();
    const response = httpCtx.getResponse();

    const clientIp = extractClientIp(request);
    const { scope, cost, ruleId } = this.resolveScopeAndCost(request);
    const decision = this.consume(clientIp, scope, cost, Date.now(), ruleId);

    if (typeof response?.setHeader === 'function' && !response.headersSent) {
      response.setHeader('X-RateLimit-Limit', String(decision.capacity));
      response.setHeader(
        'X-RateLimit-Remaining',
        String(decision.tokensRemaining),
      );
      if (!decision.allowed) {
        response.setHeader(
          'Retry-After',
          String(Math.max(1, Math.ceil(decision.retryAfterMs / 1000))),
        );
        response.setHeader('X-L7-Rule-Id', decision.ruleId);
        response.setHeader('X-L7-Blocked-By', 'L3_RATE_LIMIT_ACTIVE');
      }
    }

    if (!decision.allowed) {
      const endpoint = String(request?.originalUrl || request?.url || '');
      const method = String(request?.method || 'GET');
      const evaluation = evaluateL7Rules({
        method,
        endpoint,
        clientIp,
        statusCode: HttpStatus.TOO_MANY_REQUESTS,
        query: request?.query || {},
        body: request?.body && typeof request.body === 'object' ? request.body : {},
        errorBody: { shield: 'L3_RATE_LIMIT_ACTIVE' },
      });
      const ruleMatch = evaluation.rule_match;
      const violationResult =
        ruleMatch && this.ipBlocklistService
          ? this.ipBlocklistService.recordViolation(
              clientIp,
              ruleMatch.rule_id,
              ruleMatch.rule_name,
            )
          : null;

      if (
        violationResult?.auto_blocked &&
        typeof response?.setHeader === 'function' &&
        !response.headersSent
      ) {
        response.setHeader('X-L7-Blocked-By', 'L7_IP_BAN_AUTO');
      }

      // Đẩy ngay telemetry về God-View vì NestJS Guard chạy trước TelemetryInterceptor
      sendTelemetryPayload({
        timestamp: new Date().toISOString(),
        method,
        endpoint,
        status_code: HttpStatus.TOO_MANY_REQUESTS,
        response_time: 1,
        client_ip: clientIp,
        server_ip: process.env.TARGET_LAN_IP || envConfig.targetLanIp,
        payload_summary: {
          query: request?.query || {},
          user_agent: request?.headers?.['user-agent'],
          ...(ruleMatch
            ? {
                detected_patterns: ruleMatch.matched_patterns,
                offending_payload: ruleMatch.offending_payload,
                attempts_count: ruleMatch.attempts_count,
                rate_rps: ruleMatch.rate_rps,
              }
            : {}),
        },
        is_suspicious: true,
        attack_tag: evaluation.attack_tag || 'HEAVY_DOS',
        defense_action: violationResult?.auto_blocked ? 'blocked' : 'rate_limited',
        rule_id: ruleMatch?.rule_id || decision.ruleId,
        ...(ruleMatch ? { rule_match: ruleMatch } : {}),
        ...(violationResult
          ? {
              metadata: {
                l7_violation_count: violationResult.violation_count,
                l7_risk_score: violationResult.risk_score,
                l7_score_threshold: violationResult.score_threshold,
                l7_auto_blocked: violationResult.auto_blocked,
                ...(violationResult.entry
                  ? { l7_block_entry: violationResult.entry }
                  : {}),
              },
            }
          : {}),
      });

      throw new HttpException(
        {
          statusCode: HttpStatus.TOO_MANY_REQUESTS,
          error: 'Too Many Requests',
          message:
            'L3 Shield Rate Limiter: Yêu cầu bị chặn do vượt ngưỡng Token Bucket!',
          shield: 'L3_RATE_LIMIT_ACTIVE',
          algorithm: decision.algorithm,
          bucket_scope: decision.scope,
          cost: decision.cost,
          rule_id: decision.ruleId,
          retry_after_ms: decision.retryAfterMs,
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    return true;
  }

  resetRecords(): void {
    this.buckets.clear();
  }

  getRecordCount(): number {
    return this.buckets.size;
  }
}
