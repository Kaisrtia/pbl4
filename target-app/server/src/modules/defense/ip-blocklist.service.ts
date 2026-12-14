import { Inject, Injectable, Logger } from '@nestjs/common';
import { envConfig } from '../../config/env.config';
import { DEFENSE_SERVICE_TOKEN, IDefenseService } from './defense.constants';

export type IpBlockMode = 'AUTO' | 'MANUAL';

export interface BlockedIpEntry {
  ip: string;
  mode: IpBlockMode;
  reason: string;
  rule_id?: string;
  blocked_at: string;
  expires_at: string | null;
  violation_count: number;
  hits_blocked: number;
}

export interface RecordViolationResult {
  ip: string;
  violation_count: number;
  threshold: number;
  auto_block_enabled: boolean;
  auto_blocked: boolean;
  entry?: BlockedIpEntry;
}

@Injectable()
export class IpBlocklistService {
  private readonly logger = new Logger(IpBlocklistService.name);
  private readonly blockedIps = new Map<string, BlockedIpEntry>();
  private readonly violationWindows = new Map<string, number[]>();

  constructor(
    @Inject(DEFENSE_SERVICE_TOKEN)
    private readonly defenseService: IDefenseService,
  ) {}

  getConfig() {
    return {
      violation_threshold: envConfig.autoBlock.violationThreshold,
      window_ms: envConfig.autoBlock.windowMs,
      ban_duration_ms: envConfig.autoBlock.banDurationMs,
    };
  }

  private normalizeIp(ip: string): string {
    const cleaned = String(ip || '').trim().replace(/^::ffff:/, '');
    return cleaned === '::1' ? '127.0.0.1' : cleaned;
  }

  private pruneExpired(nowMs = Date.now()): void {
    for (const [ip, entry] of this.blockedIps.entries()) {
      if (entry.expires_at && new Date(entry.expires_at).getTime() <= nowMs) {
        this.blockedIps.delete(ip);
        this.logger.log(`[L7 BLOCKLIST] Expired IP ban removed: ${ip}`);
      }
    }
  }

  isBlocked(ip: string, nowMs = Date.now()): BlockedIpEntry | null {
    const normIp = this.normalizeIp(ip);
    this.pruneExpired(nowMs);
    const entry = this.blockedIps.get(normIp);
    return entry ? { ...entry } : null;
  }

  recordBlockedHit(ip: string): BlockedIpEntry | null {
    const normIp = this.normalizeIp(ip);
    const entry = this.blockedIps.get(normIp);
    if (!entry) return null;
    entry.hits_blocked += 1;
    return { ...entry };
  }

  blockIp(
    ip: string,
    options: {
      mode: IpBlockMode;
      reason: string;
      ruleId?: string;
      durationMs?: number | null;
      violationCount?: number;
      nowMs?: number;
    },
  ): BlockedIpEntry {
    const normIp = this.normalizeIp(ip);
    const nowMs = options.nowMs ?? Date.now();
    const duration =
      options.durationMs === undefined
        ? options.mode === 'AUTO'
          ? envConfig.autoBlock.banDurationMs
          : null
        : options.durationMs;

    const entry: BlockedIpEntry = {
      ip: normIp,
      mode: options.mode,
      reason: options.reason || 'Blocked by L3 Application Defense',
      rule_id: options.ruleId,
      blocked_at: new Date(nowMs).toISOString(),
      expires_at:
        duration !== null && duration > 0
          ? new Date(nowMs + duration).toISOString()
          : null,
      violation_count: options.violationCount ?? 1,
      hits_blocked: 0,
    };

    this.blockedIps.set(normIp, entry);
    this.logger.warn(
      `[L7 IP BAN - ${entry.mode}] Blocked IP ${normIp} (rule=${entry.rule_id || 'MANUAL'}, expires=${entry.expires_at || 'never'}): ${entry.reason}`,
    );
    return { ...entry };
  }

  unblockIp(ip: string): boolean {
    const normIp = this.normalizeIp(ip);
    const existed = this.blockedIps.delete(normIp);
    this.violationWindows.delete(normIp);
    if (existed) {
      this.logger.log(`[L7 IP UNBAN] Unblocked IP ${normIp}`);
    }
    return existed;
  }

  listBlocked(nowMs = Date.now()): BlockedIpEntry[] {
    this.pruneExpired(nowMs);
    return Array.from(this.blockedIps.values()).map((entry) => ({ ...entry }));
  }

  recordViolation(
    ip: string,
    ruleId: string,
    reason: string,
    nowMs = Date.now(),
  ): RecordViolationResult {
    const normIp = this.normalizeIp(ip);
    const threshold = envConfig.autoBlock.violationThreshold;
    const windowMs = envConfig.autoBlock.windowMs;
    const autoBlockEnabled = this.defenseService.isAutoBlockEnabled();

    const prev = this.violationWindows.get(normIp) || [];
    const active = prev.filter((ts) => nowMs - ts <= windowMs);
    active.push(nowMs);
    this.violationWindows.set(normIp, active);

    const violationCount = active.length;
    const existing = this.isBlocked(normIp, nowMs);

    if (autoBlockEnabled && !existing && violationCount >= threshold) {
      const entry = this.blockIp(normIp, {
        mode: 'AUTO',
        reason: `Auto-blocked after ${violationCount} L7 violations (${reason})`,
        ruleId,
        durationMs: envConfig.autoBlock.banDurationMs,
        violationCount,
        nowMs,
      });
      return {
        ip: normIp,
        violation_count: violationCount,
        threshold,
        auto_block_enabled: true,
        auto_blocked: true,
        entry,
      };
    }

    return {
      ip: normIp,
      violation_count: violationCount,
      threshold,
      auto_block_enabled: autoBlockEnabled,
      auto_blocked: false,
      entry: existing || undefined,
    };
  }

  reset(): { cleared_ips: number; cleared_trackers: number } {
    const clearedIps = this.blockedIps.size;
    const clearedTrackers = this.violationWindows.size;
    this.blockedIps.clear();
    this.violationWindows.clear();
    this.logger.log(
      `[L7 BLOCKLIST RESET] Cleared ${clearedIps} banned IPs and ${clearedTrackers} violation trackers.`,
    );
    return {
      cleared_ips: clearedIps,
      cleared_trackers: clearedTrackers,
    };
  }
}
