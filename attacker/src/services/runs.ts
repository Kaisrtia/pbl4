import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { readdirSync, readFileSync, writeFileSync, renameSync, rmSync } from 'node:fs';
import type { Config } from '../config.js';
import { hostScenarios, isL7Scenario, validateStart } from '../attacks/catalog.js';
import type { HostScenario, L7Scenario, Run, WorkerResult } from '../types.js';
import { createDefaultL7Runner, type L7Runner } from './l7.js';
import { Telemetry } from './telemetry.js';

export class ConflictError extends Error {}
const activeStates = new Set(['STARTING', 'RUNNING', 'STOPPING']);
export type Launch = (script: string, scenario?: HostScenario) => { command: string; args: string[] };

interface ManagedProcess {
  run: Run;
  child?: ChildProcess;
  abort?: AbortController;
  watchdog: NodeJS.Timeout;
  killer?: NodeJS.Timeout;
  closed: Promise<Run>;
}

export class Runs {
  private records = new Map<string, Run>();
  private active?: ManagedProcess;
  journalError: string | null = null;
  corruptedFiles = 0;

  private l7Runner: L7Runner;

  constructor(
    private config: Config,
    private telemetry: Telemetry,
    private launch: Launch = script => ({ command: config.python, args: ['-u', join(config.scriptsDir, script)] }),
    private graceMs = 5000,
    private watchdogMs = 45000,
    l7Runner?: L7Runner,
  ) {
    this.l7Runner = l7Runner ?? createDefaultL7Runner(config, graceMs);
    for (const name of readdirSync(config.dataDir).filter(n => n.endsWith('.run.json'))) {
      try {
        const parsed = JSON.parse(readFileSync(join(config.dataDir, name), 'utf8')) as Run;
        if (!parsed || typeof parsed.run_id !== 'string' || typeof parsed.state !== 'string') {
          throw new Error('Malformed run record');
        }
        const run = parsed;
        if (activeStates.has(run.state)) {
          run.state = 'FAILED';
          run.error = 'Controller restarted; inspect Target cleanup before retrying';
          run.cleanup_pending = true;
          run.ended_at = new Date().toISOString();
          this.save(run);
        }
        this.records.set(run.run_id, run);
      } catch {
        this.corruptedFiles++;
      }
    }
  }

  hasActiveRun() {
    return Boolean(this.active);
  }

  activeRunId() {
    return this.active?.run.run_id ?? null;
  }

  private save(run: Run) {
    const path = join(this.config.dataDir, `${run.run_id}.run.json`);
    writeFileSync(path + '.tmp', JSON.stringify(run));
    renameSync(path + '.tmp', path);
  }

  private publish(run: Run, kind: 'RUN_STATE' | 'WORKER_EVENT', payload: Record<string, unknown>) {
    try {
      this.save(run);
      this.telemetry.emit(run, kind, payload);
    } catch {
      this.journalError = 'Cannot persist run evidence';
      if (this.active?.run === run) {
        this.stop(run.run_id, this.journalError);
      }
    }
  }

  list() {
    return [...this.records.values()].sort((a, b) => b.started_at.localeCompare(a.started_at)).slice(0, 100);
  }
  get(id: string) {
    return this.records.get(id);
  }

  clearHistory() {
    const activeId = this.active?.run.run_id ?? null;
    let cleared = 0;
    for (const id of [...this.records.keys()]) {
      if (id === activeId) continue;
      this.records.delete(id);
      rmSync(join(this.config.dataDir, `${id}.run.json`), { force: true });
      rmSync(join(this.config.dataDir, `${id}.jsonl`), { force: true });
      cleared++;
    }
    this.telemetry.clearHistory(activeId ?? undefined);
    return { cleared, active_kept: Boolean(activeId) };
  }

  start(body: unknown) {
    if (this.active) {
      throw new ConflictError('A run is already active; stop it or wait for completion');
    }
    if (this.journalError) throw new Error(this.journalError);
    const input = validateStart(body);
    if (isL7Scenario(input.scenario)) {
      return this.spawnL7Run(input.scenario, input.parameters as Record<string, number>).run;
    }
    return this.spawnHostRun(input.scenario, input.parameters).run;
  }

  private spawnL7Run(scenario: L7Scenario, parameters: Record<string, number>) {
    const run: Run = {
      run_id: randomUUID(),
      scenario,
      parameters,
      execution_mode: 'real',
      state: 'STARTING',
      started_at: new Date().toISOString(),
      cleanup_pending: false,
    };
    this.save(run);
    this.records.set(run.run_id, run);

    const abort = new AbortController();
    const durationSec = Number(parameters.duration_sec ?? 8);
    const effectiveWatchdogMs = Math.max(this.watchdogMs, (durationSec + 10) * 1000);
    const watchdog = setTimeout(() => this.stop(run.run_id, 'Run deadline exceeded'), effectiveWatchdogMs);

    let resolveClosed!: (r: Run) => void;
    const closed = new Promise<Run>(resolve => { resolveClosed = resolve; });
    const managed: ManagedProcess = { run, abort, watchdog, closed };
    this.active = managed;

    this.publish(run, 'RUN_STATE', { state: run.state });

    const finalize = (result?: WorkerResult, errMessage?: string) => {
      if (this.active !== managed) return;
      this.active = undefined;
      clearTimeout(managed.watchdog);
      if (managed.killer) clearTimeout(managed.killer);
      run.cleanup_pending = false;
      if (run.error || errMessage) {
        run.state = 'FAILED';
        run.error ||= errMessage;
      } else if (run.state === 'STOPPING') {
        run.state = 'STOPPED';
      } else {
        run.state = 'COMPLETED';
      }
      run.result = result;
      run.ended_at = new Date().toISOString();
      this.publish(run, 'RUN_STATE', {
        state: run.state,
        error: run.error,
        cleanup_pending: run.cleanup_pending,
        result: run.result,
      });
      resolveClosed(run);
    };

    void (async () => {
      try {
        if (run.state === 'STARTING') {
          run.state = 'RUNNING';
          this.publish(run, 'RUN_STATE', { state: run.state });
          this.publish(run, 'WORKER_EVENT', {
            run_id: run.run_id,
            type: 'ready',
            stage: `${scenario} -> ${this.config.targetAppUrl}`,
          });
        }

        const res = await this.l7Runner({
          scenario,
          targetAppUrl: this.config.targetAppUrl,
          durationMs: durationSec * 1000,
          parameters,
          signal: abort.signal,
          onProgress: (ev) => {
            if (this.active !== managed) return;
            this.publish(run, 'WORKER_EVENT', {
              run_id: run.run_id,
              type: 'progress',
              stage: `W${ev.worker_id} ${ev.outcome} HTTP ${ev.status} (${ev.latency_ms}ms)`,
              attempt: ev.attempt,
              status: ev.status,
              latency_ms: ev.latency_ms,
              outcome: ev.outcome,
              rule_id: ev.rule_id || undefined,
              blocked_by: ev.blocked_by || undefined,
              detail: ev.detail,
            });
          },
        });

        const workerResult: WorkerResult = {
          outcome: res.outcome,
          summary: res.summary,
          measurements: res.measurements,
          cleanup_pending: false,
        };
        this.publish(run, 'WORKER_EVENT', {
          run_id: run.run_id,
          type: 'result',
          result: workerResult,
        });
        finalize(workerResult, res.error && run.state !== 'STOPPING' ? res.error : undefined);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        finalize(undefined, run.state === 'STOPPING' ? undefined : message);
      }
    })();

    return { run, closed };
  }

  private spawnHostRun(scenario: HostScenario, parameters: Record<string, number | string>) {
    const run: Run = {
      run_id: randomUUID(),
      scenario,
      parameters,
      execution_mode: 'real',
      state: 'STARTING',
      started_at: new Date().toISOString(),
      cleanup_pending: false,
    };
    this.save(run);
    this.records.set(run.run_id, run);
    const script = hostScenarios.find(s => s.id === scenario)!.script;
    const command = this.launch(script, scenario);
    const child = spawn(command.command, command.args, {
      detached: process.platform !== 'win32',
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const watchdog = setTimeout(() => this.stop(run.run_id, 'Run deadline exceeded'), this.watchdogMs);

    let resolveClosed!: (r: Run) => void;
    const closed = new Promise<Run>(resolve => { resolveClosed = resolve; });
    const managed: ManagedProcess = { run, child, watchdog, closed };
    this.active = managed;

    this.publish(run, 'RUN_STATE', { state: run.state });

    let buffer = '';
    let finalResult: WorkerResult | undefined;
    let protocolError: string | undefined;
    let stderrBytes = 0;
    let finalized = false;

    const finalize = (code: number | null, signal: NodeJS.Signals | null) => {
      if (finalized) return;
      finalized = true;
      if (this.active !== managed) return;
      this.active = undefined;
      clearTimeout(managed.watchdog);
      if (managed.killer) clearTimeout(managed.killer);
      if (buffer.trim()) protocolError ||= 'Incomplete worker output';
      run.cleanup_pending = finalResult?.cleanup_pending ?? true;
      if (run.error || protocolError || (run.state !== 'STOPPING' && (code !== 0 || !finalResult))) {
        run.state = 'FAILED';
        run.error ||= protocolError || `Worker exited without a valid result (${code ?? signal}; diagnostic bytes: ${stderrBytes})`;
      } else if (run.state === 'STOPPING') {
        run.state = 'STOPPED';
      } else {
        run.state = 'COMPLETED';
      }
      run.result = finalResult;
      run.ended_at = new Date().toISOString();
      this.publish(run, 'RUN_STATE', {
        state: run.state,
        error: run.error,
        cleanup_pending: run.cleanup_pending,
        result: run.result,
      });
      resolveClosed(run);
    };

    const fail = (message: string) => {
      protocolError ||= message;
      this.stop(run.run_id, message);
    };

    child.stdout!.setEncoding('utf8');
    child.stdout!.on('data', (chunk: string) => {
      if (protocolError) return;
      buffer += chunk;
      if (Buffer.byteLength(buffer) > 16 * 1024 * 1024) { fail('Worker output exceeded limit'); return; }
      let position: number;
      while ((position = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, position);
        buffer = buffer.slice(position + 1);
        if (!line.trim()) continue;
        try {
          const event = JSON.parse(line) as Record<string, unknown>;
          if (event.run_id !== run.run_id || !['ready', 'progress', 'result', 'error'].includes(String(event.type))) throw new Error();
          if (finalResult) throw new Error();
          if (event.type === 'ready' && run.state === 'STARTING') {
            run.state = 'RUNNING';
            this.publish(run, 'RUN_STATE', { state: run.state });
          }
          if (event.type === 'error') { protocolError = String(event.message || 'Worker failed'); }
          if (event.type === 'result') {
            const result = event.result as WorkerResult;
            if (!result || !['OBSERVED', 'BLOCKED', 'INCONCLUSIVE'].includes(result.outcome) ||
                typeof result.summary !== 'string' || typeof result.cleanup_pending !== 'boolean' ||
                !result.measurements || typeof result.measurements !== 'object' || Array.isArray(result.measurements)) throw new Error();
            finalResult = result;
          }
          this.publish(run, 'WORKER_EVENT', event);
        } catch {
          fail('Invalid worker protocol');
          return;
        }
      }
    });
    child.stderr!.on('data', (chunk: Buffer) => { stderrBytes += chunk.length; });
    child.on('error', () => {
      protocolError ||= 'Worker could not start (check Python and dependencies)';
      if (!child.pid) finalize(null, null);
    });
    child.stdin!.on('error', () => { if (run.state !== 'STOPPING') protocolError ||= 'Worker input pipe failed'; });
    child.on('close', (code, signal) => finalize(code, signal));

    const request = { schema_version: '1.0', run_id: run.run_id, scenario: run.scenario, parameters: run.parameters };
    const target = { ip: this.config.targetIp, ssh_port: this.config.sshPort, http_port: this.config.httpPort };
    child.stdin!.end(JSON.stringify({
      ...request,
      target,
      ssh: this.config.ssh,
      ...(scenario === 'S2' ? { arp: this.config.arp, attacker_ip: this.config.attackerIp } : {}),
    }));
    return { run, closed };
  }

  stop(id: string, error?: string) {
    const run = this.records.get(id);
    if (!run) return undefined;
    const managed = this.active?.run.run_id === id ? this.active : undefined;
    if (!managed || run.state === 'STOPPING') return run;
    run.state = 'STOPPING';
    if (error) run.error = error;
    this.publish(run, 'RUN_STATE', { state: run.state, reason: error || 'requested' });
    if (managed.abort) {
      managed.abort.abort();
      return run;
    }
    const signal = (name: NodeJS.Signals) => {
      if (!managed.child?.pid) return;
      try {
        if (process.platform === 'win32') managed.child.kill(name);
        else process.kill(-managed.child.pid, name);
      } catch { /* Already exited. */ }
    };
    signal('SIGTERM');
    managed.killer = setTimeout(() => signal('SIGKILL'), this.graceMs);
    return run;
  }

  stopAll(reason = 'stop-all requested') {
    if (!this.active) return [];
    const id = this.active.run.run_id;
    this.stop(id, reason === 'stop-all requested' ? undefined : reason);
    return [id];
  }

  async close() {
    if (!this.active) return;
    const closed = this.active.closed;
    this.stop(this.active.run.run_id);
    await closed;
  }
}
