import { ServiceUnavailableException } from '@nestjs/common';
import { ReportsService } from './reports.service';
import {
  DEFAULT_HEAVY_ITERATIONS,
  MAX_HEAVY_ITERATIONS,
  MIN_HEAVY_ITERATIONS,
  parseHeavyDelayMs,
  parseHeavyIterations,
} from '../../common/utils/heavy-params.util';

describe('ReportsService & heavy-params (EC-01 & EC-02)', () => {
  const prevCap = process.env.MAX_CONCURRENT_HEAVY_JOBS;

  afterEach(() => {
    if (prevCap === undefined) delete process.env.MAX_CONCURRENT_HEAVY_JOBS;
    else process.env.MAX_CONCURRENT_HEAVY_JOBS = prevCap;
  });

  it('EC-01: parses numeric strings cleanly and neutralizes NaN, negative, Infinity, and trailing-junk payloads', () => {
    expect(parseHeavyIterations(undefined)).toBe(DEFAULT_HEAVY_ITERATIONS);
    expect(parseHeavyIterations('')).toBe(DEFAULT_HEAVY_ITERATIONS);
    expect(parseHeavyIterations('not-a-number')).toBe(DEFAULT_HEAVY_ITERATIONS);
    expect(parseHeavyIterations('2000000abc')).toBe(DEFAULT_HEAVY_ITERATIONS);
    expect(parseHeavyIterations(NaN)).toBe(DEFAULT_HEAVY_ITERATIONS);
    expect(parseHeavyIterations('Infinity')).toBe(MAX_HEAVY_ITERATIONS);
    expect(parseHeavyIterations(Infinity)).toBe(MAX_HEAVY_ITERATIONS);
    expect(parseHeavyIterations('-5000')).toBe(MIN_HEAVY_ITERATIONS);
    expect(parseHeavyIterations('1e5')).toBe(100_000);
    expect(parseHeavyIterations('99999999')).toBe(MAX_HEAVY_ITERATIONS);

    expect(parseHeavyDelayMs('abc')).toBe(0);
    expect(parseHeavyDelayMs('-100')).toBe(0);
    expect(parseHeavyDelayMs('99999')).toBe(5_000);
    expect(parseHeavyDelayMs('Infinity')).toBe(5_000);
  });

  it('EC-01: generateHeavyAnalytics never produces NaN iterations when given malformed values', async () => {
    const service = new ReportsService();
    const res = await service.generateHeavyAnalytics(Number.NaN, Number.NaN);
    expect(res.status).toBe('completed');
    expect(Number.isFinite(res.iterations)).toBe(true);
    expect(res.requested_iterations).toBe(DEFAULT_HEAVY_ITERATIONS);
  });

  it('EC-02: sheds excess concurrent heavy CPU jobs with HTTP 503 L3_HEAVY_LOAD_SHED to protect control-plane', async () => {
    process.env.MAX_CONCURRENT_HEAVY_JOBS = '2';
    const service = new ReportsService();

    const job1 = service.generateHeavyAnalytics(40_000, 150);
    const job2 = service.generateHeavyAnalytics(40_000, 150);

    await expect(service.generateHeavyAnalytics(40_000, 0)).rejects.toThrow(
      ServiceUnavailableException,
    );
    try {
      await service.generateHeavyAnalytics(40_000, 0);
    } catch (err: any) {
      expect(err.getStatus()).toBe(503);
      expect(err.getResponse()).toMatchObject({
        shield: 'L3_HEAVY_LOAD_SHED',
        max_concurrent_jobs: 2,
      });
    }

    // Cancel active jobs (simulating Reset Lab) and ensure slots are released cleanly
    const cancelled = service.cancelActiveJobs();
    expect(cancelled).toBe(2);
    const [r1, r2] = await Promise.all([job1, job2]);
    expect(r1.status).toBe('aborted_by_reset');
    expect(r2.status).toBe('aborted_by_reset');
    expect(service.getActiveJobCount()).toBe(0);
  });

  it('tracks Data-Plane overload under concurrent heavy jobs and wakes waiters immediately on mitigation', async () => {
    const service = new ReportsService();
    expect(service.getOverloadSnapshot().overloaded).toBe(false);

    const job1 = service.generateHeavyAnalytics(30_000, 300);
    const job2 = service.generateHeavyAnalytics(30_000, 300);

    expect(service.getOverloadSnapshot().overloaded).toBe(true);

    // Timeout while still overloaded -> false
    const timedOut = await service.waitForRecovery(40);
    expect(timedOut).toBe(false);

    // Immediate recovery when L3 mitigation activates
    const waitPromise = service.waitForRecovery(2000);
    setTimeout(() => {
      service.relieveOverloadOnMitigation();
    }, 30);

    const recovered = await waitPromise;
    expect(recovered).toBe(true);
    expect(service.getOverloadSnapshot().overloaded).toBe(false);
    await Promise.all([job1, job2]);
  });
});
