import { HttpException, HttpStatus } from '@nestjs/common';
import {
  IpBlocklistService,
  MAX_AUTO_BAN_MS,
  OFFENSE_RESET_TTL_MS,
} from './ip-blocklist.service';
import {
  L7IpBlockGuard,
  resolveAttackTagFromRuleId,
} from './guards/l7-ip-block.guard';
import { IDefenseService } from './defense.constants';
import { envConfig } from '../../config/env.config';

describe('IpBlocklistService & L7IpBlockGuard (Task F3-T3)', () => {
  let autoBlockEnabled = false;
  let mockDefense: Partial<IDefenseService>;
  let service: IpBlocklistService;
  let guard: L7IpBlockGuard;

  beforeEach(() => {
    autoBlockEnabled = false;
    mockDefense = {
      isAutoBlockEnabled: () => autoBlockEnabled,
    };
    service = new IpBlocklistService(mockDefense as IDefenseService);
    guard = new L7IpBlockGuard(service);
  });

  it('should manually block, track hits, and unblock an IP', () => {
    const entry = service.blockIp('::ffff:192.168.1.66', {
      mode: 'MANUAL',
      reason: 'Manual test ban',
      durationMs: null,
    });
    expect(entry.ip).toBe('192.168.1.66');
    expect(entry.mode).toBe('MANUAL');
    expect(service.isBlocked('192.168.1.66')).not.toBeNull();

    const hit = service.recordBlockedHit('192.168.1.66');
    expect(hit?.hits_blocked).toBe(1);

    expect(service.unblockIp('192.168.1.66')).toBe(true);
    expect(service.isBlocked('192.168.1.66')).toBeNull();
  });

  it('should auto-block an IP after reaching violation threshold when auto_block is enabled', () => {
    autoBlockEnabled = true;
    const baseMs = 1_700_000_100_000;

    const r1 = service.recordViolation('192.168.1.66', 'L7-DOS-001', 'Heavy DoS', baseMs);
    const r2 = service.recordViolation('192.168.1.66', 'L7-DOS-001', 'Heavy DoS', baseMs + 500);
    const r3 = service.recordViolation('192.168.1.66', 'L7-DOS-001', 'Heavy DoS', baseMs + 1000);

    expect(r1.auto_blocked).toBe(false);
    expect(r2.auto_blocked).toBe(false);
    expect(r3.auto_blocked).toBe(true);
    expect(r3.entry?.mode).toBe('AUTO');
    expect(r3.entry?.rule_id).toBe('L7-DOS-001');
    expect(service.isBlocked('192.168.1.66', baseMs + 2000)).not.toBeNull();
  });

  it('should NOT auto-block when auto_block flag is disabled', () => {
    autoBlockEnabled = false;
    const baseMs = 1_700_000_200_000;
    service.recordViolation('192.168.1.66', 'L7-DOS-001', 'Heavy DoS', baseMs);
    service.recordViolation('192.168.1.66', 'L7-DOS-001', 'Heavy DoS', baseMs + 100);
    const r3 = service.recordViolation('192.168.1.66', 'L7-DOS-001', 'Heavy DoS', baseMs + 200);

    expect(r3.auto_blocked).toBe(false);
    expect(service.isBlocked('192.168.1.66', baseMs + 300)).toBeNull();
  });

  it('should automatically prune expired bans', () => {
    const baseMs = 1_700_000_300_000;
    service.blockIp('192.168.1.88', {
      mode: 'AUTO',
      reason: 'Short ban',
      durationMs: 1000,
      nowMs: baseMs,
    });
    expect(service.isBlocked('192.168.1.88', baseMs + 500)).not.toBeNull();
    expect(service.isBlocked('192.168.1.88', baseMs + 1500)).toBeNull();
    expect(service.recordBlockedHit('192.168.1.88', baseMs + 1600)).toBeNull();
  });

  it('clears stale violation history when a short ban expires so IP is not re-banned on 1st post-expiry event', () => {
    autoBlockEnabled = true;
    const baseMs = 1_700_000_350_000;

    // Accumulate 2 L7-DOS-001 violations (score ~22) then apply a short 2s ban
    service.recordViolation('192.168.1.55', 'L7-DOS-001', 'Heavy DoS', baseMs);
    service.recordViolation('192.168.1.55', 'L7-DOS-001', 'Heavy DoS', baseMs + 200);
    service.blockIp('192.168.1.55', {
      mode: 'AUTO',
      reason: 'Short ban',
      ruleId: 'L7-DOS-001',
      durationMs: 2000,
      nowMs: baseMs + 300,
    });

    // After ban expires (+2500ms, still inside 30s window), listBlocked prunes ban & old violations
    expect(service.listBlocked(baseMs + 2500)).toHaveLength(0);

    // Next single violation starts fresh (risk_score = 11 < 30, NOT immediately re-banned)
    const afterExpiry = service.recordViolation(
      '192.168.1.55',
      'L7-DOS-001',
      'Heavy DoS',
      baseMs + 2600,
    );
    expect(afterExpiry.violation_count).toBe(1);
    expect(afterExpiry.risk_score).toBe(11);
    expect(afterExpiry.auto_blocked).toBe(false);
  });

  it('EC-05: prunes expired ban BEFORE recording direct post-expiry violation without losing the new violation', () => {
    autoBlockEnabled = true;
    const baseMs = 1_700_000_380_000;

    // 2 prior L7-DOS-001 violations + short 2s ban; do NOT call listBlocked() before recordViolation()
    service.recordViolation('192.168.1.56', 'L7-DOS-001', 'Heavy DoS', baseMs);
    service.recordViolation('192.168.1.56', 'L7-DOS-001', 'Heavy DoS', baseMs + 100);
    service.blockIp('192.168.1.56', {
      mode: 'AUTO',
      reason: 'Short ban',
      ruleId: 'L7-DOS-001',
      durationMs: 2000,
      nowMs: baseMs + 200,
    });

    // Directly call recordViolation right after expiry (baseMs + 2500):
    // 1) Old violations must be cleared first -> count=1, score=11, NOT re-banned
    const firstPost = service.recordViolation(
      '192.168.1.56',
      'L7-DOS-001',
      'Heavy DoS',
      baseMs + 2500,
    );
    expect(firstPost.violation_count).toBe(1);
    expect(firstPost.risk_score).toBe(11);
    expect(firstPost.auto_blocked).toBe(false);

    // 2) The first post-expiry violation must NOT have been deleted by pruneExpired(),
    //    so a 2nd post-expiry violation must register count=2 (not 1!)
    const secondPost = service.recordViolation(
      '192.168.1.56',
      'L7-DOS-001',
      'Heavy DoS',
      baseMs + 2600,
    );
    expect(secondPost.violation_count).toBe(2);
    expect(secondPost.auto_blocked).toBe(false);
  });

  it('maps L7-DOS-001 to HEAVY_DOS in L7IpBlockGuard telemetry', () => {
    expect(resolveAttackTagFromRuleId('L7-DOS-001')).toBe('HEAVY_DOS');
  });

  it('weights L7-DOS-001 at 11, falls back to default weight for unknown rules, and decays risk score over time', () => {
    autoBlockEnabled = true;
    const baseMs = 1_700_000_400_000;

    // Unknown rule falls back to default weight 10
    const u1 = service.recordViolation('192.168.1.10', 'L7-CUSTOM-001', 'Custom rule', baseMs);
    expect(u1.weight_applied).toBe(10);
    expect(u1.auto_blocked).toBe(false);

    // Exponential decay: 2 L7-DOS-001 hits at t=0 (score ~22), after 15s half-life drops to ~11,
    // so a single hit at +15s reaches ~22 (< 30) instead of instantly auto-blocking
    const s1 = service.recordViolation('192.168.1.77', 'L7-DOS-001', 'Heavy DoS', baseMs);
    const s2 = service.recordViolation('192.168.1.77', 'L7-DOS-001', 'Heavy DoS', baseMs + 100);
    expect(s1.weight_applied).toBe(11);
    expect(s2.auto_blocked).toBe(false);
    const s3AfterHalfLife = service.recordViolation(
      '192.168.1.77',
      'L7-DOS-001',
      'Heavy DoS',
      baseMs + 15_000,
    );
    expect(s3AfterHalfLife.auto_blocked).toBe(false);
    expect(s3AfterHalfLife.risk_score).toBeLessThan(s3AfterHalfLife.score_threshold);

    // Burst Heavy CPU DoS (3 hits of L7-DOS-001, weight 11) auto-blocks on 3rd hit
    service.recordViolation('192.168.1.99', 'L7-DOS-001', 'Heavy DoS', baseMs);
    service.recordViolation('192.168.1.99', 'L7-DOS-001', 'Heavy DoS', baseMs + 200);
    const d3 = service.recordViolation('192.168.1.99', 'L7-DOS-001', 'Heavy DoS', baseMs + 400);
    expect(d3.auto_blocked).toBe(true);
    expect(d3.entry?.risk_score).toBeGreaterThanOrEqual(30);
  });

  it('L7IpBlockGuard should block business routes for banned IP but allow control-plane routes', () => {
    service.blockIp('192.168.1.66', {
      mode: 'MANUAL',
      reason: 'Attacker IP',
      ruleId: 'L7-DOS-001',
    });

    const makeCtx = (url: string) => {
      const setHeader = vi.fn();
      return {
        setHeader,
        ctx: {
          switchToHttp: () => ({
            getRequest: () => ({
              method: 'GET',
              originalUrl: url,
              headers: {},
              socket: { remoteAddress: '::ffff:192.168.1.66' },
            }),
            getResponse: () => ({
              headersSent: false,
              setHeader,
            }),
          }),
        } as any,
      };
    };

    // Control plane routes must NEVER be locked out (including /api/system/ping for Lab Drawer status)
    expect(guard.canActivate(makeCtx('/api/defense/blocklist').ctx)).toBe(true);
    expect(guard.canActivate(makeCtx('/api/system/health').ctx)).toBe(true);
    expect(guard.canActivate(makeCtx('/api/system/reset').ctx)).toBe(true);
    expect(guard.canActivate(makeCtx('/api/system/ping?t=12345').ctx)).toBe(true);

    // Business routes must return 403 L3_IP_BLOCKLIST_ACTIVE
    const blockedReq = makeCtx('/api/products');
    try {
      guard.canActivate(blockedReq.ctx);
      expect.unreachable('Should have thrown 403');
    } catch (err) {
      expect(err).toBeInstanceOf(HttpException);
      const httpErr = err as HttpException;
      expect(httpErr.getStatus()).toBe(HttpStatus.FORBIDDEN);
      expect((httpErr.getResponse() as any).shield).toBe(
        'L3_IP_BLOCKLIST_ACTIVE',
      );
      expect(blockedReq.setHeader).toHaveBeenCalledWith(
        'X-L7-Blocked-By',
        'L7_IP_BAN_MANUAL',
      );
    }
  });

  it('applies progressive ban backoff (1x -> 2x -> 4x -> capped at MAX_AUTO_BAN_MS) on repeat offenses', () => {
    autoBlockEnabled = true;
    const baseBanMs = envConfig.autoBlock.banDurationMs;
    const ip = '192.168.1.120';

    const triggerAutoBan = (startMs: number) => {
      service.recordViolation(ip, 'L7-DOS-001', 'Heavy DoS', startMs);
      service.recordViolation(ip, 'L7-DOS-001', 'Heavy DoS', startMs + 100);
      return service.recordViolation(ip, 'L7-DOS-001', 'Heavy DoS', startMs + 200);
    };

    const getBanDurationMs = (entry?: { blocked_at: string; expires_at: string | null }) => {
      expect(entry?.expires_at).toBeTruthy();
      return (
        new Date(entry!.expires_at!).getTime() -
        new Date(entry!.blocked_at).getTime()
      );
    };

    // Lần 1: 1x banDurationMs (60s)
    let t = 1_700_000_500_000;
    const ban1 = triggerAutoBan(t);
    expect(ban1.auto_blocked).toBe(true);
    const dur1 = getBanDurationMs(ban1.entry);
    expect(dur1).toBe(Math.min(baseBanMs, MAX_AUTO_BAN_MS));

    // Hết hạn lần 1 -> tái phạm lần 2: 2x banDurationMs (120s)
    t = new Date(ban1.entry!.expires_at!).getTime() + 1000;
    const ban2 = triggerAutoBan(t);
    expect(ban2.auto_blocked).toBe(true);
    const dur2 = getBanDurationMs(ban2.entry);
    expect(dur2).toBe(Math.min(baseBanMs * 2, MAX_AUTO_BAN_MS));

    // Hết hạn lần 2 -> tái phạm lần 3: 4x banDurationMs (240s)
    t = new Date(ban2.entry!.expires_at!).getTime() + 1000;
    const ban3 = triggerAutoBan(t);
    expect(ban3.auto_blocked).toBe(true);
    const dur3 = getBanDurationMs(ban3.entry);
    expect(dur3).toBe(Math.min(baseBanMs * 4, MAX_AUTO_BAN_MS));

    // Tiếp tục tái phạm đến khi chạm trần MAX_AUTO_BAN_MS (1 giờ)
    let latestBan = ban3;
    for (let offense = 4; offense <= 8; offense += 1) {
      t = new Date(latestBan.entry!.expires_at!).getTime() + 1000;
      latestBan = triggerAutoBan(t);
      expect(latestBan.auto_blocked).toBe(true);
      const expected = Math.min(
        baseBanMs * Math.pow(2, offense - 1),
        MAX_AUTO_BAN_MS,
      );
      expect(getBanDurationMs(latestBan.entry)).toBe(expected);
    }
    expect(getBanDurationMs(latestBan.entry)).toBe(MAX_AUTO_BAN_MS);

    // Sau khi vượt quá OFFENSE_RESET_TTL_MS kể từ lần ban gần nhất, phạt lũy tiến reset về 1x
    t = new Date(latestBan.entry!.blocked_at).getTime() + OFFENSE_RESET_TTL_MS + 1000;
    const afterTtlBan = triggerAutoBan(t);
    expect(afterTtlBan.auto_blocked).toBe(true);
    expect(getBanDurationMs(afterTtlBan.entry)).toBe(
      Math.min(baseBanMs, MAX_AUTO_BAN_MS),
    );
  });

  it('clears offense history on unblockIp() and reset(), and preserves explicit manual durationMs', () => {
    autoBlockEnabled = true;
    const baseBanMs = envConfig.autoBlock.banDurationMs;
    const ip = '192.168.1.121';

    const triggerAutoBan = (startMs: number) => {
      service.recordViolation(ip, 'L7-DOS-001', 'Heavy DoS', startMs);
      service.recordViolation(ip, 'L7-DOS-001', 'Heavy DoS', startMs + 100);
      return service.recordViolation(ip, 'L7-DOS-001', 'Heavy DoS', startMs + 200);
    };

    const getBanDurationMs = (entry?: { blocked_at: string; expires_at: string | null }) =>
      new Date(entry!.expires_at!).getTime() -
      new Date(entry!.blocked_at).getTime();

    // Auto-ban lần 1 rồi unblockIp -> lịch sử tái phạm bị xóa -> auto-ban kế tiếp quay về 1x
    const t1 = 1_700_000_600_000;
    const ban1 = triggerAutoBan(t1);
    expect(ban1.auto_blocked).toBe(true);
    expect(service.unblockIp(ip)).toBe(true);

    const banAfterUnblock = triggerAutoBan(t1 + 5000);
    expect(banAfterUnblock.auto_blocked).toBe(true);
    expect(getBanDurationMs(banAfterUnblock.entry)).toBe(
      Math.min(baseBanMs, MAX_AUTO_BAN_MS),
    );

    // Hết hạn -> tái phạm lần 2 -> 2x
    const t2 = new Date(banAfterUnblock.entry!.expires_at!).getTime() + 1000;
    const ban2 = triggerAutoBan(t2);
    expect(getBanDurationMs(ban2.entry)).toBe(
      Math.min(baseBanMs * 2, MAX_AUTO_BAN_MS),
    );

    // Gọi reset() -> xóa sạch cả offenseHistory -> auto-ban kế tiếp quay về 1x
    service.reset();
    const banAfterReset = triggerAutoBan(t2 + 5000);
    expect(banAfterReset.auto_blocked).toBe(true);
    expect(getBanDurationMs(banAfterReset.entry)).toBe(
      Math.min(baseBanMs, MAX_AUTO_BAN_MS),
    );

    // Manual blockIp với durationMs tường minh phải giữ nguyên đúng durationMs đó
    const manual = service.blockIp(ip, {
      mode: 'MANUAL',
      reason: 'Explicit manual duration',
      durationMs: 15_000,
      nowMs: t2 + 10_000,
    });
    expect(getBanDurationMs(manual)).toBe(15_000);
  });
});
