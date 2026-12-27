import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { envConfig } from '../../config/env.config';
import { DEFENSE_SERVICE_TOKEN, IDefenseService } from './defense.constants';
import { normalizeClientIp } from '../../common/utils/client-ip.util';
import { ReportsService } from '../reports/reports.service';

export type IpBlockMode = 'AUTO' | 'MANUAL';

export const L7_RULE_RISK_WEIGHTS: Readonly<Record<string, number>> = {
  'L7-SQLI-001': 12,
  'L7-CMDI-001': 12,
  'L7-EXFIL-001': 12,
  'L7-DOS-001': 11,
  'L7-TRAV-001': 9,
  'L7-BRUTE-001': 6,
};

const DEFAULT_RULE_RISK_WEIGHT = 10;
const SCORE_POINTS_PER_THRESHOLD_UNIT = 10;

interface ViolationEvent {
  timestamp: number;
  ruleId: string;
  weight: number;
}

export interface BlockedIpEntry {
  ip: string;
  mode: IpBlockMode;
  reason: string;
  rule_id?: string;
  blocked_at: string;
  expires_at: string | null;
  violation_count: number;
  risk_score?: number;
  hits_blocked: number;
}

export interface RecordViolationResult {
  ip: string;
  violation_count: number;
  threshold: number;
  weight_applied: number;
  risk_score: number;
  score_threshold: number;
  auto_block_enabled: boolean;
  auto_blocked: boolean;
  entry?: BlockedIpEntry;
}

@Injectable()
export class IpBlocklistService {
  private readonly logger = new Logger(IpBlocklistService.name);
  private readonly blockedIps = new Map<string, BlockedIpEntry>();
  private readonly violationWindows = new Map<string, ViolationEvent[]>();

  constructor(
    @Inject(DEFENSE_SERVICE_TOKEN)
    private readonly defenseService: IDefenseService,
    @Optional()
    private readonly reportsService?: ReportsService,
  ) {}

  getRuleWeight(ruleId: string): number {
    return L7_RULE_RISK_WEIGHTS[ruleId] ?? DEFAULT_RULE_RISK_WEIGHT;
  }

  getScoreThreshold(): number {
    return (
      Math.max(1, envConfig.autoBlock.violationThreshold) *
      SCORE_POINTS_PER_THRESHOLD_UNIT
    );
  }

  getDecayHalfLifeMs(): number {
    return Math.max(1000, Math.floor(envConfig.autoBlock.windowMs / 2));
  }

  getConfig() {
    return {
      scoring_mode: 'WEIGHTED_EXPONENTIAL_DECAY',
      violation_threshold: envConfig.autoBlock.violationThreshold,
      score_threshold: this.getScoreThreshold(),
      window_ms: envConfig.autoBlock.windowMs,
      decay_half_life_ms: this.getDecayHalfLifeMs(),
      ban_duration_ms: envConfig.autoBlock.banDurationMs,
      rule_weights: { ...L7_RULE_RISK_WEIGHTS },
    };
  }

  private normalizeIp(ip: string): string {
    return normalizeClientIp(ip) || String(ip || '').trim();
  }

  private pruneExpired(nowMs = Date.now()): number {
    let pruned = 0;
    for (const [ip, entry] of this.blockedIps.entries()) {
      if (entry.expires_at && new Date(entry.expires_at).getTime() <= nowMs) {
        this.blockedIps.delete(ip);
        // Xóa sạch lịch sử vi phạm cũ của IP vừa mãn hạn ban để tránh tái ban ngay lập tức ở request kế tiếp
        this.violationWindows.delete(ip);
        pruned += 1;
        this.logger.log(`[L7 BLOCKLIST] Expired IP ban removed: ${ip}`);
      }
    }

    // Dọn các tracker vi phạm đã quá cửa sổ windowMs để tránh phình RAM
    const windowMs = envConfig.autoBlock.windowMs;
    for (const [ip, events] of this.violationWindows.entries()) {
      const active = events.filter((ev) => nowMs - ev.timestamp <= windowMs);
      if (active.length === 0) {
        this.violationWindows.delete(ip);
      } else if (active.length !== events.length) {
        this.violationWindows.set(ip, active);
      }
    }

    return pruned;
  }

  private computeDecayedRiskScore(
    events: ViolationEvent[],
    nowMs: number,
  ): number {
    const halfLifeMs = this.getDecayHalfLifeMs();
    let total = 0;
    for (const ev of events) {
      const elapsedMs = Math.max(0, nowMs - ev.timestamp);
      const decayFactor = Math.pow(0.5, elapsedMs / halfLifeMs);
      total += ev.weight * decayFactor;
    }
    return Math.round(total * 100) / 100;
  }

  isBlocked(ip: string, nowMs = Date.now()): BlockedIpEntry | null {
    const normIp = this.normalizeIp(ip);
    this.pruneExpired(nowMs);
    const entry = this.blockedIps.get(normIp);
    return entry ? { ...entry } : null;
  }

  recordBlockedHit(ip: string, nowMs = Date.now()): BlockedIpEntry | null {
    const normIp = this.normalizeIp(ip);
    this.pruneExpired(nowMs);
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
      riskScore?: number;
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
      ...(options.riskScore !== undefined
        ? { risk_score: options.riskScore }
        : {}),
      hits_blocked: 0,
    };

    this.blockedIps.set(normIp, entry);
    this.reportsService?.relieveOverloadOnMitigation();
    this.logger.warn(
      `[L7 IP BAN - ${entry.mode}] Blocked IP ${normIp} (rule=${entry.rule_id || 'MANUAL'}, score=${entry.risk_score ?? 'N/A'}, expires=${entry.expires_at || 'never'}): ${entry.reason}`,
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
    // Dọn các lệnh ban đã hết hạn & lịch sử vi phạm cũ TRƯỚC khi ghi nhận vi phạm mới (EC-05)
    this.pruneExpired(nowMs);

    const threshold = envConfig.autoBlock.violationThreshold;
    const scoreThreshold = this.getScoreThreshold();
    const windowMs = envConfig.autoBlock.windowMs;
    const weight = this.getRuleWeight(ruleId);
    const autoBlockEnabled = this.defenseService.isAutoBlockEnabled();

    const prev = this.violationWindows.get(normIp) || [];
    const active = prev.filter((ev) => nowMs - ev.timestamp <= windowMs);
    active.push({ timestamp: nowMs, ruleId, weight });
    this.violationWindows.set(normIp, active);

    const violationCount = active.length;
    const riskScore = this.computeDecayedRiskScore(active, nowMs);
    const existing = this.blockedIps.get(normIp) || null;

    if (autoBlockEnabled && !existing && riskScore >= scoreThreshold) {
      const entry = this.blockIp(normIp, {
        mode: 'AUTO',
        reason: `Auto-blocked after ${violationCount} L7 violations (risk=${riskScore}/${scoreThreshold}, ${reason})`,
        ruleId,
        durationMs: envConfig.autoBlock.banDurationMs,
        violationCount,
        riskScore,
        nowMs,
      });
      return {
        ip: normIp,
        violation_count: violationCount,
        threshold,
        weight_applied: weight,
        risk_score: riskScore,
        score_threshold: scoreThreshold,
        auto_block_enabled: true,
        auto_blocked: true,
        entry,
      };
    }

    return {
      ip: normIp,
      violation_count: violationCount,
      threshold,
      weight_applied: weight,
      risk_score: riskScore,
      score_threshold: scoreThreshold,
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
