import { HttpException, HttpStatus } from '@nestjs/common';
import { DynamicRateLimitGuard } from './dynamic-rate-limit.guard';
import { IDefenseService } from '../defense.constants';
import * as telemetryModule from '../../../common/interceptors/telemetry.interceptor';
import { IpBlocklistService } from '../ip-blocklist.service';

describe('DynamicRateLimitGuard (Token Bucket)', () => {
  let rateLimitEnabled = true;
  let guard: DynamicRateLimitGuard;

  beforeEach(() => {
    rateLimitEnabled = true;
    const mockDefense: Partial<IDefenseService> = {
      isRateLimitEnabled: () => rateLimitEnabled,
    };
    guard = new DynamicRateLimitGuard(mockDefense as IDefenseService);
  });

  const makeCtx = (url: string, ip = '192.168.1.66', query: Record<string, string> = {}) => {
    const setHeader = vi.fn();
    return {
      setHeader,
      ctx: {
        switchToHttp: () => ({
          getRequest: () => ({
            originalUrl: url,
            url,
            query,
            body: {},
            headers: { 'x-forwarded-for': ip },
            socket: { remoteAddress: ip },
          }),
          getResponse: () => ({
            headersSent: false,
            setHeader,
          }),
        }),
      } as any,
    };
  };

  it('allows all requests when rate_limit shield is disabled', () => {
    rateLimitEnabled = false;
    for (let i = 0; i < 20; i++) {
      expect(
        guard.canActivate(
          makeCtx('/api/reports/analytics?iterations=100000', '192.168.1.66', {
            iterations: '100000',
          }).ctx,
        ),
      ).toBe(true);
    }
    expect(guard.getRecordCount()).toBe(0);
  });

  it('applies cost-weighted token bucket on Heavy CPU DoS burst and sets L7 headers on 429', () => {
    const baseMs = 1_700_000_000_000;
    // capacity = 10, iterations=50000 => cost = 2 => allows 5 requests, blocks 6th
    for (let i = 0; i < 5; i++) {
      const dec = guard.consume('192.168.1.66', 'reports', 2, baseMs, 'L7-DOS-001');
      expect(dec.allowed).toBe(true);
    }
    const blocked = guard.consume('192.168.1.66', 'reports', 2, baseMs, 'L7-DOS-001');
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterMs).toBeGreaterThan(0);

    // Verify guard throws 429 with Retry-After and X-L7-* headers
    let blockedCount = 0;
    let lastHeaders: ReturnType<typeof vi.fn> | null = null;
    for (let i = 0; i < 10; i++) {
      const req = makeCtx('/api/reports/analytics?iterations=50000', '10.0.0.66', {
        iterations: '50000',
      });
      try {
        guard.canActivate(req.ctx);
      } catch (err) {
        blockedCount += 1;
        lastHeaders = req.setHeader;
        expect(err).toBeInstanceOf(HttpException);
        const httpErr = err as HttpException;
        expect(httpErr.getStatus()).toBe(HttpStatus.TOO_MANY_REQUESTS);
        expect((httpErr.getResponse() as any).shield).toBe('L3_RATE_LIMIT_ACTIVE');
        expect((httpErr.getResponse() as any).algorithm).toBe('TOKEN_BUCKET');
      }
    }
    expect(blockedCount).toBe(5);
    expect(lastHeaders).toHaveBeenCalledWith('X-L7-Rule-Id', 'L7-DOS-001');
    expect(lastHeaders).toHaveBeenCalledWith('X-L7-Blocked-By', 'L3_RATE_LIMIT_ACTIVE');
  });

  it('refills tokens smoothly over time and prevents fixed-window boundary burst', () => {
    const baseMs = 1_700_000_100_000;
    // Exhaust all 10 tokens at t=0
    for (let i = 0; i < 10; i++) {
      expect(guard.consume('192.168.1.77', 'auth', 1, baseMs).allowed).toBe(true);
    }
    expect(guard.consume('192.168.1.77', 'auth', 1, baseMs + 100).allowed).toBe(false);

    // After 1000ms (1/5 of 5000ms window), exactly 2 tokens refill (smooth, not full 10)
    expect(guard.consume('192.168.1.77', 'auth', 1, baseMs + 1000).allowed).toBe(true);
    expect(guard.consume('192.168.1.77', 'auth', 1, baseMs + 1000).allowed).toBe(true);
    expect(guard.consume('192.168.1.77', 'auth', 1, baseMs + 1000).allowed).toBe(false);
  });

  it('isolates bucket scopes so Heavy CPU DoS on reports does not starve auth or other clients', () => {
    const baseMs = 1_700_000_200_000;
    // Exhaust reports bucket for attacker IP
    for (let i = 0; i < 5; i++) {
      guard.consume('192.168.1.66', 'reports', 2, baseMs);
    }
    expect(guard.consume('192.168.1.66', 'reports', 2, baseMs).allowed).toBe(false);

    // Separate scope & separate legitimate client IP remain completely unaffected
    expect(guard.consume('192.168.1.66', 'auth', 1, baseMs).allowed).toBe(true);
    expect(guard.consume('192.168.1.10', 'reports', 1, baseMs).allowed).toBe(true);
  });

  it('EC-01: charges consistent heavy cost (3) for iterations=Infinity and non-numeric strings', () => {
    // capacity = 10, iterations=Infinity => parsed to 2_000_000 => cost=3 => allows 3 requests, blocks 4th
    let blocked = 0;
    for (let i = 0; i < 4; i++) {
      const req = makeCtx('/api/reports/analytics?iterations=Infinity', '10.0.0.88', {
        iterations: 'Infinity',
      });
      try {
        guard.canActivate(req.ctx);
      } catch (err) {
        blocked += 1;
        expect((err as HttpException).getStatus()).toBe(HttpStatus.TOO_MANY_REQUESTS);
      }
    }
    expect(blocked).toBe(1);
  });

  it('EC-06: bounds total tracked buckets under spoofed/rotating IP bursts within a short window', () => {
    const baseMs = 1_700_000_500_000;
    for (let i = 0; i < 2200; i++) {
      const ip = `10.${(i >> 8) & 255}.${i & 255}.1`;
      guard.consume(ip, 'auth', 1, baseMs + i);
    }
    expect(guard.getRecordCount()).toBeLessThanOrEqual(2000);
  });

  it('prefers evicting nearly-full buckets over exhausted attacker buckets under spoofed IP flood', () => {
    const baseMs = 1_700_000_600_000;
    const attackerIp = '192.168.1.99';

    // Attacker exhausts all 10 tokens at t=0
    for (let i = 0; i < 5; i++) {
      expect(guard.consume(attackerIp, 'reports', 2, baseMs, 'L7-DOS-001').allowed).toBe(true);
    }
    expect(guard.consume(attackerIp, 'reports', 2, baseMs, 'L7-DOS-001').allowed).toBe(false);

    // 2050 rotating one-hit spoofed IPs flood immediately after (within 50ms)
    for (let i = 0; i < 2050; i++) {
      const spoofedIp = `10.1.${(i >> 8) & 255}.${i & 255}`;
      guard.consume(spoofedIp, 'reports', 1, baseMs + 50, 'L7-DOS-001');
    }

    expect(guard.getRecordCount()).toBeLessThanOrEqual(2000);
    // Exhausted attacker bucket must NOT have been evicted by one-hit spoofed IPs
    const attackerAfterFlood = guard.consume(attackerIp, 'reports', 2, baseMs + 60, 'L7-DOS-001');
    expect(attackerAfterFlood.allowed).toBe(false);
  });

  it('emits rate_limited telemetry on 429 and escalates to blocked when IpBlocklistService auto-blocks', () => {
    const sendSpy = vi
      .spyOn(telemetryModule, 'sendTelemetryPayload')
      .mockImplementation(() => undefined);
    const mockDefense: Partial<IDefenseService> = {
      isRateLimitEnabled: () => true,
      isAutoBlockEnabled: () => true,
    };
    const recordViolation = vi
      .fn()
      .mockReturnValueOnce({
        violation_count: 1,
        risk_score: 11,
        score_threshold: 30,
        auto_blocked: false,
        entry: null,
      })
      .mockReturnValueOnce({
        violation_count: 3,
        risk_score: 32.5,
        score_threshold: 30,
        auto_blocked: true,
        entry: { ip: '10.0.0.99', mode: 'AUTO', reason: 'Auto-blocked' },
      });
    const guardWithBlocklist = new DynamicRateLimitGuard(
      mockDefense as IDefenseService,
      { recordViolation } as unknown as IpBlocklistService,
    );

    // Exhaust capacity (10 tokens / cost 2 = 5 requests)
    for (let i = 0; i < 5; i++) {
      expect(
        guardWithBlocklist.canActivate(
          makeCtx('/api/reports/analytics?iterations=80000', '10.0.0.99', {
            iterations: '80000',
          }).ctx,
        ),
      ).toBe(true);
    }
    expect(sendSpy).not.toHaveBeenCalled();

    // 6th request -> 429 rate_limited telemetry
    expect(() =>
      guardWithBlocklist.canActivate(
        makeCtx('/api/reports/analytics?iterations=80000', '10.0.0.99', {
          iterations: '80000',
        }).ctx,
      ),
    ).toThrow(HttpException);
    expect(sendSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        status_code: HttpStatus.TOO_MANY_REQUESTS,
        attack_tag: 'HEAVY_DOS',
        defense_action: 'rate_limited',
        rule_id: 'L7-DOS-001',
        metadata: expect.objectContaining({
          l7_risk_score: 11,
          l7_score_threshold: 30,
        }),
      }),
    );

    // 7th request -> auto_blocked -> blocked telemetry
    expect(() =>
      guardWithBlocklist.canActivate(
        makeCtx('/api/reports/analytics?iterations=80000', '10.0.0.99', {
          iterations: '80000',
        }).ctx,
      ),
    ).toThrow(HttpException);
    expect(sendSpy).toHaveBeenLastCalledWith(
      expect.objectContaining({
        status_code: HttpStatus.TOO_MANY_REQUESTS,
        defense_action: 'blocked',
        metadata: expect.objectContaining({
          l7_auto_blocked: true,
          l7_risk_score: 32.5,
          l7_score_threshold: 30,
        }),
      }),
    );

    sendSpy.mockRestore();
  });
});
