import { HttpException, HttpStatus } from '@nestjs/common';
import { IpBlocklistService } from './ip-blocklist.service';
import {
  L7IpBlockGuard,
  resolveAttackTagFromRuleId,
} from './guards/l7-ip-block.guard';
import { IDefenseService } from './defense.constants';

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

    const r1 = service.recordViolation('192.168.1.66', 'L7-SQLI-001', 'SQLi', baseMs);
    const r2 = service.recordViolation('192.168.1.66', 'L7-CMDI-001', 'CMDi', baseMs + 500);
    const r3 = service.recordViolation('192.168.1.66', 'L7-TRAV-001', 'Traversal', baseMs + 1000);

    expect(r1.auto_blocked).toBe(false);
    expect(r2.auto_blocked).toBe(false);
    expect(r3.auto_blocked).toBe(true);
    expect(r3.entry?.mode).toBe('AUTO');
    expect(r3.entry?.rule_id).toBe('L7-TRAV-001');
    expect(service.isBlocked('192.168.1.66', baseMs + 2000)).not.toBeNull();
  });

  it('should NOT auto-block when auto_block flag is disabled', () => {
    autoBlockEnabled = false;
    const baseMs = 1_700_000_200_000;
    service.recordViolation('192.168.1.66', 'L7-SQLI-001', 'SQLi', baseMs);
    service.recordViolation('192.168.1.66', 'L7-SQLI-001', 'SQLi', baseMs + 100);
    const r3 = service.recordViolation('192.168.1.66', 'L7-SQLI-001', 'SQLi', baseMs + 200);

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

    // Accumulate 2 SQLi violations (score ~24) then apply a short 2s ban
    service.recordViolation('192.168.1.55', 'L7-SQLI-001', 'SQLi', baseMs);
    service.recordViolation('192.168.1.55', 'L7-SQLI-001', 'SQLi', baseMs + 200);
    service.blockIp('192.168.1.55', {
      mode: 'AUTO',
      reason: 'Short ban',
      ruleId: 'L7-SQLI-001',
      durationMs: 2000,
      nowMs: baseMs + 300,
    });

    // After ban expires (+2500ms, still inside 30s window), listBlocked prunes ban & old violations
    expect(service.listBlocked(baseMs + 2500)).toHaveLength(0);

    // Next single violation starts fresh (risk_score = 12 < 30, NOT immediately re-banned)
    const afterExpiry = service.recordViolation(
      '192.168.1.55',
      'L7-SQLI-001',
      'SQLi',
      baseMs + 2600,
    );
    expect(afterExpiry.violation_count).toBe(1);
    expect(afterExpiry.risk_score).toBe(12);
    expect(afterExpiry.auto_blocked).toBe(false);
  });

  it('EC-05: prunes expired ban BEFORE recording direct post-expiry violation without losing the new violation', () => {
    autoBlockEnabled = true;
    const baseMs = 1_700_000_380_000;

    // 2 prior SQLi violations + short 2s ban; do NOT call listBlocked() before recordViolation()
    service.recordViolation('192.168.1.56', 'L7-SQLI-001', 'SQLi', baseMs);
    service.recordViolation('192.168.1.56', 'L7-SQLI-001', 'SQLi', baseMs + 100);
    service.blockIp('192.168.1.56', {
      mode: 'AUTO',
      reason: 'Short ban',
      ruleId: 'L7-SQLI-001',
      durationMs: 2000,
      nowMs: baseMs + 200,
    });

    // Directly call recordViolation right after expiry (baseMs + 2500):
    // 1) Old violations must be cleared first -> count=1, score=12, NOT re-banned
    const firstPost = service.recordViolation(
      '192.168.1.56',
      'L7-SQLI-001',
      'SQLi',
      baseMs + 2500,
    );
    expect(firstPost.violation_count).toBe(1);
    expect(firstPost.risk_score).toBe(12);
    expect(firstPost.auto_blocked).toBe(false);

    // 2) The first post-expiry violation must NOT have been deleted by pruneExpired(),
    //    so a 2nd post-expiry violation must register count=2 (not 1!)
    const secondPost = service.recordViolation(
      '192.168.1.56',
      'L7-SQLI-001',
      'SQLi',
      baseMs + 2600,
    );
    expect(secondPost.violation_count).toBe(2);
    expect(secondPost.auto_blocked).toBe(false);
  });

  it('maps rule IDs accurately to attack tags in L7IpBlockGuard telemetry', () => {
    expect(resolveAttackTagFromRuleId('L7-SQLI-001')).toBe('SQL_INJECTION');
    expect(resolveAttackTagFromRuleId('L7-DOS-001')).toBe('HEAVY_DOS');
    expect(resolveAttackTagFromRuleId('L7-CMDI-001')).toBe('COMMAND_INJECTION');
    expect(resolveAttackTagFromRuleId('L7-TRAV-001')).toBe('PATH_TRAVERSAL');
    expect(resolveAttackTagFromRuleId('L7-EXFIL-001')).toBe('DATA_EXFILTRATION');
    expect(resolveAttackTagFromRuleId('L7-BRUTE-001')).toBe('BRUTE_FORCE');
  });

  it('weights CRITICAL SQLi/DoS higher than low-weight brute-force typos and decays risk score over time', () => {
    autoBlockEnabled = true;
    const baseMs = 1_700_000_400_000;

    // 3 accidental wrong logins (weight 6 each) should NOT false-ban a normal user (< 30)
    const b1 = service.recordViolation('192.168.1.10', 'L7-BRUTE-001', 'Failed login', baseMs);
    const b2 = service.recordViolation('192.168.1.10', 'L7-BRUTE-001', 'Failed login', baseMs + 1000);
    const b3 = service.recordViolation('192.168.1.10', 'L7-BRUTE-001', 'Failed login', baseMs + 2000);
    expect(b3.auto_blocked).toBe(false);
    expect(b3.risk_score).toBeLessThan(b3.score_threshold);
    expect(b1.weight_applied).toBe(6);

    // Continued rapid brute-force (6 attempts) crosses threshold and auto-blocks
    service.recordViolation('192.168.1.10', 'L7-BRUTE-001', 'Failed login', baseMs + 2300);
    service.recordViolation('192.168.1.10', 'L7-BRUTE-001', 'Failed login', baseMs + 2600);
    const b6 = service.recordViolation('192.168.1.10', 'L7-BRUTE-001', 'Failed login', baseMs + 2900);
    expect(b6.auto_blocked).toBe(true);
    expect(b6.risk_score).toBeGreaterThanOrEqual(b6.score_threshold);

    // Exponential decay: 2 SQLi hits at t=0 (score ~24), after 15s half-life drops to ~12,
    // so a single hit at +15s reaches ~24 (< 30) instead of instantly auto-blocking
    const s1 = service.recordViolation('192.168.1.77', 'L7-SQLI-001', 'SQLi', baseMs);
    const s2 = service.recordViolation('192.168.1.77', 'L7-SQLI-001', 'SQLi', baseMs + 100);
    expect(s1.weight_applied).toBe(12);
    expect(s2.auto_blocked).toBe(false);
    const s3AfterHalfLife = service.recordViolation(
      '192.168.1.77',
      'L7-SQLI-001',
      'SQLi',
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
      ruleId: 'L7-SQLI-001',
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
});
