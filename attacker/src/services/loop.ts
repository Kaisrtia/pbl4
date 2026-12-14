import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { InputError, type Config } from '../config.js';
import { scenarios } from '../attacks/catalog.js';
import type { Scenario } from '../types.js';
import type { Runs } from './runs.js';

export type LoopState = 'IDLE' | 'RUNNING' | 'PAUSED' | 'STOPPING';

export interface LoopStartOptions {
  scenarios?: Scenario[];
  delay_ms?: number;
  include_l7?: boolean;
  max_cycles?: number | null;
  parameters?: Partial<Record<Scenario, Record<string, number>>>;
}

export interface LoopStatus {
  state: LoopState;
  scenarios: Scenario[];
  delay_ms: number;
  include_l7: boolean;
  cycle_count: number;
  completed_runs: number;
  failed_runs: number;
  current_index: number;
  current_scenario: Scenario | 'L7' | null;
  current_run_id: string | null;
  last_error: string | null;
  started_at: string | null;
  updated_at: string;
}

const VALID_SCENARIO_IDS = new Set<string>(scenarios.map(s => s.id));
const TERMINAL_STATES = new Set(['COMPLETED', 'FAILED', 'STOPPED']);

/**
 * F3-T2: Continuous Attack Loop — Bắn luân phiên liên tiếp các kịch bản S1–S6
 * (và tùy chọn gọi kèm Continuous L7 Attack Runner) để chạy nền khi demo hội đồng.
 */
export class ContinuousAttackLoop {
  private state: LoopState = 'IDLE';
  private selectedScenarios: Scenario[] = ['S1', 'S2', 'S3', 'S4', 'S5', 'S6'];
  private delayMs = 3000;
  private includeL7 = false;
  private maxCycles: number | null = null;
  private customParameters: Partial<Record<Scenario, Record<string, number>>> = {};
  private cycleCount = 0;
  private completedRuns = 0;
  private failedRuns = 0;
  private currentIndex = 0;
  private currentScenario: Scenario | 'L7' | null = null;
  private currentRunId: string | null = null;
  private lastError: string | null = null;
  private startedAt: string | null = null;
  private updatedAt = new Date().toISOString();
  private timer: NodeJS.Timeout | null = null;
  private l7Child: ChildProcess | null = null;
  private loopToken = 0;

  constructor(private readonly config: Config, private readonly runs: Runs) {}

  status(): LoopStatus {
    return {
      state: this.state,
      scenarios: [...this.selectedScenarios],
      delay_ms: this.delayMs,
      include_l7: this.includeL7,
      cycle_count: this.cycleCount,
      completed_runs: this.completedRuns,
      failed_runs: this.failedRuns,
      current_index: this.currentIndex,
      current_scenario: this.currentScenario,
      current_run_id: this.currentRunId,
      last_error: this.lastError,
      started_at: this.startedAt,
      updated_at: this.updatedAt,
    };
  }

  start(rawBody: unknown = {}): LoopStatus {
    const body = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as LoopStartOptions;
    if (this.state === 'RUNNING') {
      return this.status();
    }
    if (this.state === 'PAUSED' && !body.scenarios && body.delay_ms === undefined) {
      return this.resume();
    }

    if (Array.isArray(body.scenarios)) {
      const cleaned = body.scenarios.filter((s): s is Scenario => typeof s === 'string' && VALID_SCENARIO_IDS.has(s));
      if (cleaned.length === 0) {
        throw new InputError('Continuous loop requires at least one valid scenario (S1–S6)');
      }
      this.selectedScenarios = [...new Set(cleaned)];
    }

    if (body.delay_ms !== undefined) {
      const delay = Number(body.delay_ms);
      if (!Number.isFinite(delay) || delay < 300 || delay > 60000) {
        throw new InputError('delay_ms must be between 300 and 60000');
      }
      this.delayMs = Math.round(delay);
    }

    if (typeof body.include_l7 === 'boolean') {
      this.includeL7 = body.include_l7;
    }

    if (body.max_cycles !== undefined && body.max_cycles !== null) {
      const maxC = Number(body.max_cycles);
      if (!Number.isInteger(maxC) || maxC < 1 || maxC > 1000) {
        throw new InputError('max_cycles must be an integer between 1 and 1000');
      }
      this.maxCycles = maxC;
    } else {
      this.maxCycles = null;
    }

    if (body.parameters && typeof body.parameters === 'object') {
      this.customParameters = body.parameters;
    }

    this.state = 'RUNNING';
    this.cycleCount = 0;
    this.completedRuns = 0;
    this.failedRuns = 0;
    this.currentIndex = 0;
    this.currentScenario = null;
    this.currentRunId = null;
    this.lastError = null;
    this.startedAt = new Date().toISOString();
    this.updatedAt = this.startedAt;
    this.loopToken += 1;

    const token = this.loopToken;
    this.scheduleNext(token, 50);
    return this.status();
  }

  pause(): LoopStatus {
    if (this.state === 'RUNNING') {
      this.state = 'PAUSED';
      this.clearTimer();
      this.updatedAt = new Date().toISOString();
    }
    return this.status();
  }

  resume(): LoopStatus {
    if (this.state === 'PAUSED') {
      this.state = 'RUNNING';
      this.updatedAt = new Date().toISOString();
      const token = ++this.loopToken;
      this.scheduleNext(token, 100);
    }
    return this.status();
  }

  stop(): LoopStatus {
    this.loopToken += 1;
    this.clearTimer();
    if (this.l7Child) {
      try { this.l7Child.kill('SIGTERM'); } catch { /* ignore */ }
      this.l7Child = null;
    }
    if (this.currentRunId) {
      this.runs.stop(this.currentRunId, 'Continuous loop stopped');
    }
    this.state = 'IDLE';
    this.currentScenario = null;
    this.currentRunId = null;
    this.updatedAt = new Date().toISOString();
    return this.status();
  }

  private clearTimer() {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private scheduleNext(token: number, delay: number) {
    this.clearTimer();
    this.timer = setTimeout(() => {
      void this.tick(token);
    }, delay);
    this.timer.unref();
  }

  private async tick(token: number) {
    if (token !== this.loopToken || this.state !== 'RUNNING') return;

    // Nếu đang có kịch bản đang chạy, đợi kết thúc rồi chuyển bước tiếp theo
    if (this.currentRunId) {
      const current = this.runs.get(this.currentRunId);
      if (current && !TERMINAL_STATES.has(current.state)) {
        this.scheduleNext(token, 250);
        return;
      }
      if (current) {
        if (current.state === 'COMPLETED') this.completedRuns += 1;
        else this.failedRuns += 1;
      }
      this.currentRunId = null;
      this.currentScenario = null;
      this.updatedAt = new Date().toISOString();

      // Hoàn tất 1 vòng đầy đủ?
      if (this.currentIndex >= this.selectedScenarios.length) {
        this.cycleCount += 1;
        this.currentIndex = 0;
        if (this.includeL7) {
          await this.runL7Wave(token);
          if (token !== this.loopToken || this.state !== 'RUNNING') return;
        }
        if (this.maxCycles !== null && this.cycleCount >= this.maxCycles) {
          this.state = 'IDLE';
          this.updatedAt = new Date().toISOString();
          return;
        }
      }

      this.scheduleNext(token, this.delayMs);
      return;
    }

    const scenarioId = this.selectedScenarios[this.currentIndex];
    if (!scenarioId) {
      this.currentIndex = 0;
      this.scheduleNext(token, this.delayMs);
      return;
    }

    const definition = scenarios.find(s => s.id === scenarioId);
    const params = this.customParameters[scenarioId] || definition?.defaults || {};

    try {
      const run = this.runs.start({ scenario: scenarioId, parameters: params });
      this.currentScenario = scenarioId;
      this.currentRunId = run.run_id;
      this.currentIndex += 1;
      this.lastError = null;
      this.updatedAt = new Date().toISOString();
      this.scheduleNext(token, 250);
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : 'Failed to start loop scenario';
      this.updatedAt = new Date().toISOString();
      this.scheduleNext(token, Math.max(800, this.delayMs));
    }
  }

  private runL7Wave(token: number): Promise<void> {
    if (!existsSync(this.config.l7ScriptPath)) return Promise.resolve();
    this.currentScenario = 'L7';
    this.updatedAt = new Date().toISOString();
    return new Promise<void>(resolve => {
      const child = spawn(
        process.execPath,
        [this.config.l7ScriptPath, '--target', `http://${this.config.targetIp}:${this.config.httpPort}`, '--once'],
        { stdio: 'ignore' },
      );
      this.l7Child = child;
      const done = () => {
        if (this.l7Child === child) this.l7Child = null;
        if (token === this.loopToken) {
          this.currentScenario = null;
          this.updatedAt = new Date().toISOString();
        }
        resolve();
      };
      child.once('close', done);
      child.once('error', done);
    });
  }
}
