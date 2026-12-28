import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { envConfig } from '../../config/env.config';
import { DEFENSE_SERVICE_TOKEN, IDefenseService } from './defense.constants';
import { normalizeClientIp } from '../../common/utils/client-ip.util';
import { ReportsService } from '../reports/reports.service';

export type IpBlockMode = 'AUTO' | 'MANUAL';

export const L7_RULE_RISK_WEIGHTS: Readonly<Record<string, number>> = {
  'L7-DOS-001': 11,
};

const DEFAULT_RULE_RISK_WEIGHT = 10;
const SCORE_POINTS_PER_THRESHOLD_UNIT = 10;
export const MAX_AUTO_BAN_MS = 3_600_000;
// 90 phút (> MAX_AUTO_BAN_MS 60 phút) để IP tái phạm liên tiếp có thể leo thang chạm trần 1 giờ
export const OFFENSE_RESET_TTL_MS = 90 * 60_000;

interface ViolationState {
  score: number;
  count: number;
  lastTs: number;
}

interface OffenseRecord {
  count: number;
  lastBanTs: number;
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
  private readonly violationStates = new Map<string, ViolationState>();
  private readonly offenseHistory = new Map<string, OffenseRecord>();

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

  private checkAndPruneIp(
    normIp: string,
    nowMs: number,
  ): BlockedIpEntry | null {
    const entry = this.blockedIps.get(normIp);
    if (!entry) return null;
    if (entry.expires_at && new Date(entry.expires_at).getTime() <= nowMs) {
      this.blockedIps.delete(normIp);
      // Xóa sạch lịch sử vi phạm cũ của IP vừa mãn hạn ban để tránh tái ban ngay lập tức (EC-05).
      // Giữ nguyên offenseHistory cho tới khi hết OFFENSE_RESET_TTL_MS để áp dụng phạt lũy tiến nếu tái phạm.
      this.violationStates.delete(normIp);
      this.logger.log(`[L7 BLOCKLIST] Expired IP ban removed: ${normIp}`);
      return null;
    }
    return entry;
  }

  private pruneExpired(nowMs = Date.now()): number {
    let pruned = 0;
    for (const [ip, entry] of this.blockedIps.entries()) {
      if (entry.expires_at && new Date(entry.expires_at).getTime() <= nowMs) {
        this.blockedIps.delete(ip);
        // Xóa sạch lịch sử vi phạm cũ của IP vừa mãn hạn ban để tránh tái ban ngay lập tức ở request kế tiếp
        this.violationStates.delete(ip);
        pruned += 1;
        this.logger.log(`[L7 BLOCKLIST] Expired IP ban removed: ${ip}`);
      }
    }

    // Dọn các tracker vi phạm đã quá cửa sổ windowMs để tránh phình RAM
    const windowMs = envConfig.autoBlock.windowMs;
    for (const [ip, state] of this.violationStates.entries()) {
      if (nowMs - state.lastTs > windowMs) {
        this.violationStates.delete(ip);
      }
    }

    // Dọn lịch sử tái phạm đã quá TTL
    for (const [ip, offense] of this.offenseHistory.entries()) {
      if (nowMs - offense.lastBanTs > OFFENSE_RESET_TTL_MS) {
        this.offenseHistory.delete(ip);
      }
    }

    return pruned;
  }

  isBlocked(ip: string, nowMs = Date.now()): BlockedIpEntry | null {
    const normIp = this.normalizeIp(ip);
    const entry = this.checkAndPruneIp(normIp, nowMs);
    return entry ? { ...entry } : null;
  }

  recordBlockedHit(ip: string, nowMs = Date.now()): BlockedIpEntry | null {
    const normIp = this.normalizeIp(ip);
    const entry = this.checkAndPruneIp(normIp, nowMs);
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
    this.violationStates.delete(normIp);
    this.offenseHistory.delete(normIp);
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
    // Dọn lệnh ban đã hết hạn & lịch sử vi phạm cũ của riêng IP này theo O(1) TRƯỚC khi ghi nhận vi phạm mới (EC-05)
    const existing = this.checkAndPruneIp(normIp, nowMs);

    const threshold = envConfig.autoBlock.violationThreshold;
    const scoreThreshold = this.getScoreThreshold();
    const windowMs = envConfig.autoBlock.windowMs;
    const halfLifeMs = this.getDecayHalfLifeMs();
    const weight = this.getRuleWeight(ruleId);
    const autoBlockEnabled = this.defenseService.isAutoBlockEnabled();

    const prev = this.violationStates.get(normIp);
    let score: number;
    let violationCount: number;
    if (prev && nowMs - prev.lastTs <= windowMs) {
      const elapsedMs = Math.max(0, nowMs - prev.lastTs);
      score = prev.score * Math.pow(0.5, elapsedMs / halfLifeMs) + weight;
      violationCount = prev.count + 1;
    } else {
      score = weight;
      violationCount = 1;
    }

    this.violationStates.set(normIp, {
      score,
      count: violationCount,
      lastTs: nowMs,
    });

    const riskScore = Math.round(score * 100) / 100;

    if (autoBlockEnabled && !existing && riskScore >= scoreThreshold) {
      const prevOffense = this.offenseHistory.get(normIp);
      const offenseCount =
        prevOffense && nowMs - prevOffense.lastBanTs <= OFFENSE_RESET_TTL_MS
          ? prevOffense.count + 1
          : 1;
      this.offenseHistory.set(normIp, {
        count: offenseCount,
        lastBanTs: nowMs,
      });

      const durationMs = Math.min(
        envConfig.autoBlock.banDurationMs * Math.pow(2, offenseCount - 1),
        MAX_AUTO_BAN_MS,
      );

      const entry = this.blockIp(normIp, {
        mode: 'AUTO',
        reason: `Auto-blocked after ${violationCount} L7 violations (risk=${riskScore}/${scoreThreshold}, offense=#${offenseCount}, ${reason})`,
        ruleId,
        durationMs,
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
      entry: existing ? { ...existing } : undefined,
    };
  }

  reset(): { cleared_ips: number; cleared_trackers: number } {
    const clearedIps = this.blockedIps.size;
    const clearedTrackers = this.violationStates.size;
    this.blockedIps.clear();
    this.violationStates.clear();
    this.offenseHistory.clear();
    this.logger.log(
      `[L7 BLOCKLIST RESET] Cleared ${clearedIps} banned IPs and ${clearedTrackers} violation trackers.`,
    );
    return {
      cleared_ips: clearedIps,
      cleared_trackers: clearedTrackers,
    };
  }
}
