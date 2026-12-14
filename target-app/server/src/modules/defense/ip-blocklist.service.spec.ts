import { HttpException, HttpStatus } from '@nestjs/common';
import { IpBlocklistService } from './ip-blocklist.service';
import { L7IpBlockGuard } from './guards/l7-ip-block.guard';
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

    // Control plane routes must NEVER be locked out
    expect(guard.canActivate(makeCtx('/api/defense/blocklist').ctx)).toBe(true);
    expect(guard.canActivate(makeCtx('/api/system/health').ctx)).toBe(true);
    expect(guard.canActivate(makeCtx('/api/system/reset').ctx)).toBe(true);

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
