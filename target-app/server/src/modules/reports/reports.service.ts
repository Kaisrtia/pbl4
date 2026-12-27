import {
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import crypto from 'crypto';
import {
  DEFAULT_HEAVY_DELAY_MS,
  DEFAULT_HEAVY_ITERATIONS,
  parseHeavyDelayMs,
  parseHeavyIterations,
} from '../../common/utils/heavy-params.util';

const SHA256_YIELD_CHUNK_SIZE = 2500;
const DEFAULT_MAX_CONCURRENT_HEAVY_JOBS = 16;
const OVERLOAD_WINDOW_MS = 1800;
const OVERLOAD_MIN_HEAVY_ITERATIONS = 20_000;
const OVERLOAD_CONCURRENT_THRESHOLD = 2;
const OVERLOAD_BURST_THRESHOLD = 4;

export interface DataPlaneOverloadSnapshot {
  overloaded: boolean;
  active_jobs: number;
  recent_burst_count: number;
  mitigation_epoch: number;
}

@Injectable()
export class ReportsService {
  private readonly logger = new Logger(ReportsService.name);
  private resetGeneration = 0;
  private activeJobs = 0;
  private recentHeavyTimestamps: number[] = [];
  private mitigationEpoch = 0;
  private readonly recoveryWaiters = new Set<() => void>();

  getMaxConcurrentJobs(): number {
    const envCap = Number(process.env.MAX_CONCURRENT_HEAVY_JOBS);
    if (Number.isInteger(envCap) && envCap >= 1 && envCap <= 64) {
      return envCap;
    }
    return DEFAULT_MAX_CONCURRENT_HEAVY_JOBS;
  }

  /**
   * Hủy các tác vụ băm CPU đang chạy dở khi God-View hoặc Admin gọi Reset Lab 1-chạm
   * để đảm bảo SLA Reset < 3s không bị nghẽn bởi đợt Heavy CPU DoS.
   */
  cancelActiveJobs(): number {
    const cancelled = this.activeJobs;
    this.activeJobs = 0;
    this.resetGeneration += 1;
    this.recentHeavyTimestamps = [];
    this.mitigationEpoch += 1;
    this.notifyRecoveryWaiters();
    if (cancelled > 0) {
      this.logger.warn(
        `[REPORTS] Cancelled ${cancelled} in-flight heavy CPU job(s) due to lab reset.`,
      );
    }
    return cancelled;
  }

  /**
   * Giải phóng ngay trạng thái nghẽn Data-Plane khi Khiên L3 (Rate Limit / IP Ban) vừa kích hoạt,
   * giúp tab khách hàng ElectroShop phục hồi tức thì mà vẫn giữ nguyên kết quả đo lường cho Control-Plane.
   */
  relieveOverloadOnMitigation(): number {
    const aborted = this.activeJobs;
    this.activeJobs = 0;
    this.resetGeneration += 1;
    this.recentHeavyTimestamps = [];
    this.mitigationEpoch += 1;
    this.notifyRecoveryWaiters();
    return aborted;
  }

  private pruneHeavyWindow(nowMs = Date.now()): void {
    if (this.recentHeavyTimestamps.length === 0) return;
    this.recentHeavyTimestamps = this.recentHeavyTimestamps.filter(
      (ts) => nowMs - ts <= OVERLOAD_WINDOW_MS,
    );
  }

  private notifyRecoveryWaiters(): void {
    if (this.recoveryWaiters.size === 0) return;
    const waiters = Array.from(this.recoveryWaiters);
    this.recoveryWaiters.clear();
    for (const wake of waiters) {
      wake();
    }
  }

  getOverloadSnapshot(nowMs = Date.now()): DataPlaneOverloadSnapshot {
    this.pruneHeavyWindow(nowMs);
    const recentBurstCount = this.recentHeavyTimestamps.length;
    const overloaded =
      this.activeJobs >= OVERLOAD_CONCURRENT_THRESHOLD ||
      recentBurstCount >= OVERLOAD_BURST_THRESHOLD;
    return {
      overloaded,
      active_jobs: this.activeJobs,
      recent_burst_count: recentBurstCount,
      mitigation_epoch: this.mitigationEpoch,
    };
  }

  /**
   * Chờ tối đa `timeoutMs` trong hàng đợi Data-Plane đang bị nghẽn.
   * Trả về `true` nếu máy chủ kịp phục hồi (do bật Khiên L3, Ban IP, Reset Lab hoặc hết đợt tấn công),
   * hoặc `false` nếu hết thời gian chờ mà máy chủ vẫn quá tải.
   */
  waitForRecovery(timeoutMs: number): Promise<boolean> {
    if (!this.getOverloadSnapshot().overloaded) {
      return Promise.resolve(true);
    }
    const clampedMs = Math.max(20, Math.min(5000, Math.floor(timeoutMs)));
    const startEpoch = this.mitigationEpoch;

    return new Promise<boolean>((resolve) => {
      let settled = false;
      const finish = (recovered: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.recoveryWaiters.delete(onWake);
        resolve(recovered);
      };

      const onWake = () => {
        if (
          this.mitigationEpoch !== startEpoch ||
          !this.getOverloadSnapshot().overloaded
        ) {
          finish(true);
        }
      };

      const timer = setTimeout(() => {
        const recovered =
          this.mitigationEpoch !== startEpoch ||
          !this.getOverloadSnapshot().overloaded;
        finish(recovered);
      }, clampedMs);

      this.recoveryWaiters.add(onWake);
    });
  }

  getActiveJobCount(): number {
    return this.activeJobs;
  }

  async generateHeavyAnalytics(
    iterations: number = DEFAULT_HEAVY_ITERATIONS,
    delayMs: number = DEFAULT_HEAVY_DELAY_MS,
  ) {
    const startTime = Date.now();
    const safeIterations = parseHeavyIterations(
      iterations,
      DEFAULT_HEAVY_ITERATIONS,
    );
    const safeDelay = parseHeavyDelayMs(delayMs, DEFAULT_HEAVY_DELAY_MS);
    const maxConcurrent = this.getMaxConcurrentJobs();

    // Bảo vệ event-loop control-plane (/health, /defense/*, /system/reset) khi Concurrent Mix đánh bão DoS
    if (this.activeJobs >= maxConcurrent) {
      this.logger.warn(
        `[REPORTS] Load shedding triggered: activeJobs=${this.activeJobs}/${maxConcurrent}`,
      );
      throw new ServiceUnavailableException({
        statusCode: 503,
        error: 'Service Unavailable',
        message:
          'Target Server Heavy Load Protection: Quá nhiều tác vụ CPU đồng thời, tạm từ chối để bảo vệ control-plane!',
        shield: 'L3_HEAVY_LOAD_SHED',
        active_jobs: this.activeJobs,
        max_concurrent_jobs: maxConcurrent,
        retry_after_ms: 500,
      });
    }

    const jobGeneration = this.resetGeneration;

    this.activeJobs += 1;
    if (safeIterations >= OVERLOAD_MIN_HEAVY_ITERATIONS) {
      const nowMs = Date.now();
      this.pruneHeavyWindow(nowMs);
      this.recentHeavyTimestamps.push(nowMs);
    }
    this.logger.log(
      `[REPORTS] Executing heavy CPU calculation (${safeIterations} iterations)...`,
    );

    let hash = 'seed_data_pbl4_report_analytics';
    let completedIterations = 0;
    let abortedByReset = false;

    try {
      // 1. Tiêu tốn CPU chu kỳ bằng băm SHA-256 nhưng nhường event-loop định kỳ mỗi 2500 vòng
      //    để không khóa chết các lệnh control-plane (Reset Lab, Toggle L3, Healthcheck).
      while (completedIterations < safeIterations) {
        if (this.resetGeneration !== jobGeneration) {
          abortedByReset = true;
          break;
        }
        const chunkEnd = Math.min(
          completedIterations + SHA256_YIELD_CHUNK_SIZE,
          safeIterations,
        );
        for (let i = completedIterations; i < chunkEnd; i++) {
          hash = crypto
            .createHash('sha256')
            .update(hash + i)
            .digest('hex');
        }
        completedIterations = chunkEnd;

        if (completedIterations < safeIterations) {
          await new Promise<void>((resolve) => setImmediate(resolve));
        }
      }

      // 2. Độ trễ nhân tạo nếu có yêu cầu và chưa bị hủy bởi Reset Lab / Mitigation
      if (!abortedByReset && safeDelay > 0) {
        await new Promise<void>((resolve) => {
          const onCancel = () => {
            clearTimeout(timer);
            resolve();
          };
          const timer = setTimeout(() => {
            this.recoveryWaiters.delete(onCancel);
            resolve();
          }, safeDelay);
          this.recoveryWaiters.add(onCancel);
        });
        if (this.resetGeneration !== jobGeneration) {
          abortedByReset = true;
        }
      }
    } finally {
      if (this.resetGeneration === jobGeneration) {
        this.activeJobs = Math.max(0, this.activeJobs - 1);
        if (!this.getOverloadSnapshot().overloaded) {
          this.notifyRecoveryWaiters();
        }
      }
    }

    const durationMs = Date.now() - startTime;
    this.logger.log(
      `[REPORTS] Heavy calculation ${abortedByReset ? 'aborted by reset' : 'completed'} (${completedIterations}/${safeIterations}) in ${durationMs}ms`,
    );

    return {
      status: abortedByReset ? 'aborted_by_reset' : 'completed',
      service: 'Heavy Report & Analytics Processing',
      iterations: completedIterations,
      requested_iterations: safeIterations,
      computation_time_ms: durationMs,
      summary_hash: hash.substring(0, 16) + '...',
      server_load: durationMs > 250 ? 'HIGH_CPU_LOAD' : 'NORMAL',
      timestamp: new Date().toISOString(),
    };
  }
}
