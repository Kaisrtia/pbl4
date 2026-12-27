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

@Injectable()
export class ReportsService {
  private readonly logger = new Logger(ReportsService.name);
  private resetGeneration = 0;
  private activeJobs = 0;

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
    this.resetGeneration += 1;
    if (cancelled > 0) {
      this.logger.warn(
        `[REPORTS] Cancelled ${cancelled} in-flight heavy CPU job(s) due to lab reset.`,
      );
    }
    return cancelled;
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

      // 2. Độ trễ nhân tạo nếu có yêu cầu và chưa bị hủy bởi Reset Lab
      if (!abortedByReset && safeDelay > 0) {
        await new Promise((resolve) => setTimeout(resolve, safeDelay));
        if (this.resetGeneration !== jobGeneration) {
          abortedByReset = true;
        }
      }
    } finally {
      this.activeJobs = Math.max(0, this.activeJobs - 1);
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
