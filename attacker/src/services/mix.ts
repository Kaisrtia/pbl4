import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import type { Config } from '../config.js';
import {
  ALLOWED_MIX_SCENARIOS,
  executionMode,
  isL7Scenario,
  l7MixScenarios,
  scenarioLayer,
  validateMixStart,
  type ValidatedMixStart,
} from '../attacks/catalog.js';
import type {
  L7Scenario,
  MixCampaignStatus,
  MixChildRun,
  MixMode,
  MixScenario,
  MixTelemetryContext,
  Outcome,
  Run,
  Scenario,
  State,
} from '../types.js';
import { ConflictError, Runs } from './runs.js';
import { Telemetry } from './telemetry.js';

export interface L7ExecutionRequest {
  scenario: L7Scenario;
  targetAppUrl: string;
  durationMs: number;
  parameters: Record<string, number>;
  campaignId: string;
  mixMode: MixMode;
  signal: AbortSignal;
}

export interface L7ExecutionResult {
  outcome: Outcome;
  summary: string;
  measurements: Record<string, unknown>;
  error?: string;
}

export type L7Runner = (request: L7ExecutionRequest) => Promise<L7ExecutionResult>;

function killProcessGroup(child: ChildProcess, signal: NodeJS.Signals) {
  if (!child.pid) return;
  try {
    if (process.platform === 'win32') child.kill(signal);
    else process.kill(-child.pid, signal);
  } catch {
    /* Already exited. */
  }
}

function stripAnsi(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/\x1b\[[0-9;]*m/g, '');
}

function parseL7CliOutput(stdout: string, scenario: L7Scenario): Record<string, unknown> {
  const clean = stripAnsi(stdout);
  // Forward-compatible: if TV3's CLI emits a trailing JSON summary line, prefer it.
  for (const line of clean.split(/\r?\n/).reverse()) {
    const trimmed = line.trim();
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const parsed = JSON.parse(trimmed) as Record<string, unknown>;
        if (typeof parsed === 'object' && parsed !== null) return parsed;
      } catch {
        // Ignore non-JSON lines.
      }
    }
  }
  const matchNumber = (pattern: RegExp) => {
    const m = clean.match(pattern);
    return m ? Number(m[1]) : 0;
  };
  const sent = matchNumber(/Tổng đòn tấn công L7:\s*(\d+)/);
  const allowed = matchNumber(/Khai thác lọt qua:\s*(\d+)/);
  const blockedShield = matchNumber(/Bị chặn bởi Khiên L3:\s*(\d+)/);
  const ipBanned = matchNumber(/Bị chặn bởi L7 IP Ban:\s*(\d+)/);
  return {
    scenario,
    sent,
    allowed,
    blocked_401_400: scenario === 'L7_SQLI' ? blockedShield : 0,
    rate_limited_429: scenario === 'L7_DOS' ? blockedShield : 0,
    ip_banned_403: ipBanned,
  };
}

export function createDefaultL7Runner(config: Config, graceMs = 3000): L7Runner {
  return async (req: L7ExecutionRequest): Promise<L7ExecutionResult> => {
    const def = l7MixScenarios.find(item => item.id === req.scenario)!;
    if (!existsSync(config.l7RunnerScript)) {
      return {
        outcome: 'INCONCLUSIVE',
        summary: 'L7 runner script not found',
        measurements: { script: config.l7RunnerScript },
        error: `Missing L7 runner script at ${config.l7RunnerScript}`,
      };
    }
    const intervalMs = req.parameters.interval_ms ?? 500;
    const args = [
      config.l7RunnerScript,
      '--target', req.targetAppUrl,
      '--continuous',
      '--no-client-bot',
      '--scenarios', def.cliScenario,
      '--interval', String(intervalMs),
      '--rounds', '0',
    ];
    return await new Promise<L7ExecutionResult>(resolve => {
      let stdout = '';
      let stderr = '';
      let settled = false;
      let killer: NodeJS.Timeout | undefined;
      let stopSent = false;

      const child = spawn(process.execPath, args, {
        detached: process.platform !== 'win32',
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          PBL4_CAMPAIGN_ID: req.campaignId,
          PBL4_MIX_MODE: req.mixMode,
          PBL4_SCENARIO: req.scenario,
        },
      });

      const stopChild = () => {
        if (stopSent) return;
        stopSent = true;
        killProcessGroup(child, 'SIGTERM');
        killer = setTimeout(() => killProcessGroup(child, 'SIGKILL'), graceMs);
        killer.unref();
      };

      const durationTimer = setTimeout(stopChild, req.durationMs);
      durationTimer.unref();
      const onAbort = () => stopChild();
      if (req.signal.aborted) stopChild();
      else req.signal.addEventListener('abort', onAbort, { once: true });

      child.stdout?.setEncoding('utf8');
      child.stdout?.on('data', (chunk: string) => {
        if (stdout.length < 65536) stdout += chunk;
      });
      child.stderr?.setEncoding('utf8');
      child.stderr?.on('data', (chunk: string) => {
        if (stderr.length < 16384) stderr += chunk;
      });

      const finish = (code: number | null, signalName: NodeJS.Signals | null, spawnErr?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(durationTimer);
        if (killer) clearTimeout(killer);
        req.signal.removeEventListener('abort', onAbort);
        const measurements = parseL7CliOutput(stdout, req.scenario);
        if (spawnErr) {
          resolve({
            outcome: 'INCONCLUSIVE',
            summary: 'L7 runner failed to start',
            measurements,
            error: spawnErr.message,
          });
          return;
        }
        const blocked = Number(measurements.blocked_401_400 || 0)
          + Number(measurements.rate_limited_429 || 0)
          + Number(measurements.ip_banned_403 || 0);
        const allowed = Number(measurements.allowed || 0);
        if (!stopSent && code !== 0 && code !== null) {
          resolve({
            outcome: 'INCONCLUSIVE',
            summary: `L7 runner exited with code ${code}`,
            measurements,
            error: stderr.trim().slice(0, 200) || `L7 runner exited (${code ?? signalName})`,
          });
          return;
        }
        const outcome: Outcome = blocked > 0 && allowed === 0
          ? 'BLOCKED'
          : req.signal.aborted && Number(measurements.sent || 0) === 0
            ? 'INCONCLUSIVE'
            : 'OBSERVED';
        resolve({
          outcome,
          summary: `${req.scenario} runner completed (${Number(measurements.sent || 0)} requests, blocked=${blocked})`,
          measurements,
        });
      };

      child.on('error', err => finish(null, null, err));
      child.on('close', (code, signalName) => finish(code, signalName));
    });
  };
}

function clampParametersForWindow(scenario: MixScenario, params: Record<string, number>, maxSec: number): Record<string, number> {
  const copy = { ...params };
  if (scenario === 'S1') {
    const current = copy.hold_sec ?? 5;
    copy.hold_sec = Math.max(0, Math.min(current, Math.min(15, maxSec)));
  } else if (scenario === 'S2' || scenario === 'S5') {
    const current = copy.duration_sec ?? (scenario === 'S2' ? 5 : 8);
    copy.duration_sec = Math.max(1, Math.min(current, Math.min(15, maxSec)));
  } else if (scenario === 'S3') {
    const current = copy.hold_sec ?? 3;
    copy.hold_sec = Math.max(1, Math.min(current, Math.min(8, maxSec)));
  }
  return copy;
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0 || signal.aborted) return Promise.resolve();
  return new Promise(resolve => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

interface InternalCampaign {
  campaign_id: string;
  input: ValidatedMixStart;
  state: State;
  active_scenarios: Set<MixScenario>;
  phase_index: number;
  round: number;
  started_at: string;
  ended_at: string | null;
  error?: string;
  child_runs: MixChildRun[];
  activeRunIds: Set<string>;
  activeL7Aborts: Set<AbortController>;
  campaignAbort: AbortController;
  stopRequested: boolean;
  done: Promise<void>;
  resolveDone: () => void;
}

export class MixOrchestrator {
  private current: InternalCampaign | null = null;
  private history: MixCampaignStatus[] = [];
  private l7Runner: L7Runner;

  constructor(
    private config: Config,
    private runs: Runs,
    private telemetry: Telemetry,
    options: { l7Runner?: L7Runner; graceMs?: number } = {},
  ) {
    this.l7Runner = options.l7Runner ?? createDefaultL7Runner(config, options.graceMs);
    this.runs.attachMixGuard(() => this.isActive());
  }

  isActive(): boolean {
    return Boolean(this.current && ['STARTING', 'RUNNING', 'STOPPING'].includes(this.current.state));
  }

  activeCampaignId(): string | null {
    return this.isActive() ? this.current!.campaign_id : null;
  }

  private summarize(children: MixChildRun[]) {
    const summary = { total: children.length, running: 0, completed: 0, blocked: 0, stopped: 0, failed: 0 };
    for (const c of children) {
      if (['STARTING', 'RUNNING', 'STOPPING'].includes(c.state)) summary.running++;
      else if (c.state === 'COMPLETED') {
        summary.completed++;
        if (c.outcome === 'BLOCKED') summary.blocked++;
      } else if (c.state === 'STOPPED') summary.stopped++;
      else if (c.state === 'FAILED') summary.failed++;
    }
    return summary;
  }

  private toSnapshot(c: InternalCampaign): MixCampaignStatus {
    return {
      campaign_id: c.campaign_id,
      mode: c.input.mode,
      state: c.state,
      scenarios: [...c.input.scenarios],
      active_scenarios: [...c.active_scenarios],
      phase_index: c.phase_index,
      round: c.round,
      rounds: c.input.rounds,
      duration_sec: c.input.duration_sec,
      phase_duration_sec: c.input.phase_duration_sec,
      switch_gap_ms: c.input.switch_gap_ms,
      started_at: c.started_at,
      ended_at: c.ended_at,
      child_runs: c.child_runs.map(child => ({ ...child })),
      summary: this.summarize(c.child_runs),
      ...(c.error ? { error: c.error } : {}),
      allowed_scenarios: ALLOWED_MIX_SCENARIOS,
    };
  }

  status(): MixCampaignStatus {
    if (this.current) return this.toSnapshot(this.current);
    if (this.history.length > 0) return this.history[0]!;
    return {
      campaign_id: null,
      mode: null,
      state: 'IDLE',
      scenarios: [],
      active_scenarios: [],
      phase_index: 0,
      round: 0,
      rounds: 0,
      duration_sec: 15,
      phase_duration_sec: 4,
      switch_gap_ms: 300,
      started_at: null,
      ended_at: null,
      child_runs: [],
      summary: { total: 0, running: 0, completed: 0, blocked: 0, stopped: 0, failed: 0 },
      allowed_scenarios: ALLOWED_MIX_SCENARIOS,
    };
  }

  listCampaigns(): MixCampaignStatus[] {
    const out = this.history.slice(0, 20);
    if (this.current && out[0]?.campaign_id !== this.current.campaign_id) {
      return [this.toSnapshot(this.current), ...out].slice(0, 20);
    }
    return out;
  }

  private notifyGodView(c: InternalCampaign) {
    void this.telemetry.publishMixStatus(this.toSnapshot(c));
  }

  private recordHistory(c: InternalCampaign) {
    const snap = this.toSnapshot(c);
    const idx = this.history.findIndex(item => item.campaign_id === snap.campaign_id);
    if (idx >= 0) this.history[idx] = snap;
    else this.history.unshift(snap);
    if (this.history.length > 20) this.history.pop();
  }

  start(body: unknown): MixCampaignStatus {
    if (this.isActive()) {
      throw new ConflictError('A mix campaign is already active; stop it or wait for completion');
    }
    if (this.runs.hasActiveSingleRun()) {
      throw new ConflictError('A single run is already active; stop it before starting a mix campaign');
    }
    if (this.runs.journalError) throw new Error(this.runs.journalError);
    const input = validateMixStart(body);

    let resolveDone!: () => void;
    const done = new Promise<void>(resolve => { resolveDone = resolve; });
    const campaign: InternalCampaign = {
      campaign_id: randomUUID(),
      input,
      state: 'STARTING',
      active_scenarios: new Set(),
      phase_index: 0,
      round: 0,
      started_at: new Date().toISOString(),
      ended_at: null,
      child_runs: [],
      activeRunIds: new Set(),
      activeL7Aborts: new Set(),
      campaignAbort: new AbortController(),
      stopRequested: false,
      done,
      resolveDone,
    };
    this.current = campaign;
    this.recordHistory(campaign);
    this.notifyGodView(campaign);

    const runner = input.mode === 'concurrent'
      ? this.executeConcurrent(campaign)
      : this.executeRotation(campaign);

    void runner.catch(error => {
      campaign.error = error instanceof Error ? error.message : String(error);
      campaign.state = 'FAILED';
      campaign.active_scenarios.clear();
      campaign.ended_at = new Date().toISOString();
      this.recordHistory(campaign);
      this.notifyGodView(campaign);
    }).finally(() => {
      campaign.resolveDone();
    });

    return this.toSnapshot(campaign);
  }

  private makeContext(c: InternalCampaign): () => MixTelemetryContext {
    return () => ({
      campaign_id: c.campaign_id,
      mix_mode: c.input.mode,
      active_scenarios: [...c.active_scenarios],
      phase_index: c.phase_index,
      round: c.round,
    });
  }

  private async runSingleChild(
    c: InternalCampaign,
    scenario: MixScenario,
    windowSec: number,
    phaseIndex: number,
    round: number,
  ): Promise<void> {
    const rawParams = c.input.parameters[scenario] ?? {};
    const params = clampParametersForWindow(scenario, rawParams, windowSec);
    c.active_scenarios.add(scenario);

    if (isL7Scenario(scenario)) {
      const childId = randomUUID();
      const entry: MixChildRun = {
        id: childId,
        run_id: childId,
        scenario,
        layer: scenarioLayer(scenario),
        execution_mode: 'real',
        state: 'RUNNING',
        phase_index: phaseIndex,
        round,
        started_at: new Date().toISOString(),
        cleanup_pending: false,
      };
      c.child_runs.push(entry);
      const childAbort = new AbortController();
      c.activeL7Aborts.add(childAbort);
      const onCampaignAbort = () => childAbort.abort();
      if (c.campaignAbort.signal.aborted) childAbort.abort();
      else c.campaignAbort.signal.addEventListener('abort', onCampaignAbort, { once: true });

      this.notifyGodView(c);
      try {
        const res = await this.l7Runner({
          scenario,
          targetAppUrl: this.config.targetAppUrl,
          durationMs: windowSec * 1000,
          parameters: params,
          campaignId: c.campaign_id,
          mixMode: c.input.mode,
          signal: childAbort.signal,
        });
        entry.ended_at = new Date().toISOString();
        entry.outcome = res.outcome;
        entry.summary = res.summary;
        entry.measurements = res.measurements;
        if (res.error && !c.stopRequested) {
          entry.state = 'FAILED';
          entry.error = res.error;
        } else if (c.stopRequested) {
          entry.state = 'STOPPED';
        } else {
          entry.state = 'COMPLETED';
        }
      } catch (err) {
        entry.ended_at = new Date().toISOString();
        entry.state = c.stopRequested ? 'STOPPED' : 'FAILED';
        entry.error = err instanceof Error ? err.message : String(err);
      } finally {
        c.campaignAbort.signal.removeEventListener('abort', onCampaignAbort);
        c.activeL7Aborts.delete(childAbort);
        c.active_scenarios.delete(scenario);
        this.recordHistory(c);
        this.notifyGodView(c);
      }
      return;
    }

    // L1 / L2 worker managed via Runs
    const hostScenario: Scenario = scenario;
    const entry: MixChildRun = {
      id: '',
      run_id: '',
      scenario: hostScenario,
      layer: scenarioLayer(hostScenario),
      execution_mode: executionMode(hostScenario),
      state: 'STARTING',
      phase_index: phaseIndex,
      round,
      started_at: new Date().toISOString(),
      cleanup_pending: false,
    };

    const syncFromRun = (run: Run) => {
      entry.id = run.run_id;
      entry.run_id = run.run_id;
      entry.state = run.state;
      entry.started_at = run.started_at;
      entry.ended_at = run.ended_at;
      entry.cleanup_pending = run.cleanup_pending;
      entry.error = run.error;
      if (run.result) {
        entry.outcome = run.result.outcome;
        entry.summary = run.result.summary;
        entry.measurements = run.result.measurements;
      }
      this.recordHistory(c);
    };

    const spawned = this.runs.startCampaignRun(hostScenario, params, {
      mixContext: this.makeContext(c),
      onUpdate: syncFromRun,
      watchdogMs: (windowSec + 10) * 1000,
    });
    syncFromRun(spawned.run);
    c.child_runs.push(entry);
    c.activeRunIds.add(spawned.run.run_id);
    this.notifyGodView(c);

    // Enforce bounded phase/campaign window gracefully if the worker outlives it.
    const windowTimer = setTimeout(() => {
      if (c.activeRunIds.has(spawned.run.run_id)) {
        this.runs.stop(spawned.run.run_id);
      }
    }, windowSec * 1000);
    windowTimer.unref();

    try {
      const finished = await spawned.closed;
      syncFromRun(finished);
    } finally {
      clearTimeout(windowTimer);
      c.activeRunIds.delete(spawned.run.run_id);
      c.active_scenarios.delete(scenario);
      this.recordHistory(c);
      this.notifyGodView(c);
    }
  }

  private finalizeCampaign(c: InternalCampaign) {
    c.active_scenarios.clear();
    c.ended_at = new Date().toISOString();
    if (c.stopRequested) {
      c.state = 'STOPPED';
    } else if (c.child_runs.length > 0 && c.child_runs.every(ch => ch.state === 'FAILED')) {
      c.state = 'FAILED';
      c.error ||= 'All child runs failed';
    } else {
      c.state = 'COMPLETED';
    }
    this.recordHistory(c);
    this.notifyGodView(c);
  }

  private async executeConcurrent(c: InternalCampaign): Promise<void> {
    c.state = 'RUNNING';
    c.round = 1;
    c.phase_index = 1;
    this.recordHistory(c);
    this.notifyGodView(c);

    const tasks = c.input.scenarios.map(scenario =>
      this.runSingleChild(c, scenario, c.input.duration_sec, 1, 1),
    );
    await Promise.allSettled(tasks);
    this.finalizeCampaign(c);
  }

  private async executeRotation(c: InternalCampaign): Promise<void> {
    c.state = 'RUNNING';
    this.recordHistory(c);
    this.notifyGodView(c);

    const maxRounds = c.input.rounds === 0 ? 1000 : c.input.rounds;
    for (let round = 1; round <= maxRounds; round++) {
      if (c.stopRequested) break;
      c.round = round;
      for (let idx = 0; idx < c.input.scenarios.length; idx++) {
        if (c.stopRequested) break;
        const scenario = c.input.scenarios[idx]!;
        c.phase_index += 1;
        this.recordHistory(c);
        this.notifyGodView(c);
        await this.runSingleChild(c, scenario, c.input.phase_duration_sec, c.phase_index, round);
        const hasMore = !c.stopRequested && (idx + 1 < c.input.scenarios.length || round < maxRounds);
        if (hasMore && c.input.switch_gap_ms > 0) {
          await sleepAbortable(c.input.switch_gap_ms, c.campaignAbort.signal);
        }
      }
    }
    this.finalizeCampaign(c);
  }

  stop(reason?: string): MixCampaignStatus {
    const c = this.current;
    if (!c || !['STARTING', 'RUNNING', 'STOPPING'].includes(c.state)) {
      return this.status();
    }
    c.stopRequested = true;
    if (c.state !== 'STOPPING') {
      c.state = 'STOPPING';
      if (reason) c.error = reason;
    }
    c.campaignAbort.abort();
    for (const ac of c.activeL7Aborts) ac.abort();
    for (const runId of [...c.activeRunIds]) {
      this.runs.stop(runId);
    }
    this.recordHistory(c);
    this.notifyGodView(c);
    return this.toSnapshot(c);
  }

  async close(): Promise<void> {
    const c = this.current;
    if (!c || !this.isActive()) return;
    this.stop();
    await c.done;
  }
}
