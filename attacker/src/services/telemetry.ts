import { appendFileSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import type { Config } from '../config.js';
import type { AttackEvent, MixCampaignStatus, Run } from '../types.js';

export class Telemetry {
  private sending = false;
  private timer: NodeJS.Timeout;
  private stopped = false;
  private pending = new Map<string, AttackEvent>();
  private history: AttackEvent[] = [];
  lastError: string | null = null;
  dropped = 0;
  constructor(private config: Config) {
    mkdirSync(join(config.dataDir, 'outbox'), { recursive: true });
    for (const file of readdirSync(join(config.dataDir, 'outbox')).filter(f => f.endsWith('.json'))) {
      try {
        const event = JSON.parse(readFileSync(join(config.dataDir, 'outbox', file), 'utf8')) as AttackEvent;
        if (!event || typeof event.event_id !== 'string') throw new Error('Invalid event');
        this.pending.set(event.event_id, event);
      } catch {
        this.lastError = 'Unreadable event in outbox';
      }
    }
    this.timer = setInterval(() => void this.flush(), 2000);
    this.timer.unref();
  }
  emit(run: Run, eventType: AttackEvent['event_type'], payload: Record<string, unknown>) {
    const event: AttackEvent = {
      schema_version: '1.0', event_id: randomUUID(), run_id: run.run_id,
      timestamp: new Date().toISOString(), source_node: 'ATTACKER',
      source_ip: this.config.attackerIp, target_ip: this.config.targetIp,
      scenario: run.scenario, event_type: eventType, execution_mode: run.execution_mode ?? 'real', payload: structuredClone(payload),
    };
    // Persist before attempting delivery. No network wait in the run lifecycle.
    appendFileSync(join(this.config.dataDir, `${run.run_id}.jsonl`), JSON.stringify(event) + '\n');
    this.history.push(event);
    if (this.history.length > 500) this.history.shift();
    if (this.pending.size >= 500) {
      const oldest = this.pending.keys().next().value!;
      this.pending.delete(oldest);
      rmSync(join(this.config.dataDir, 'outbox', `${oldest}.json`), { force: true });
      this.dropped++;
    }
    const destination = join(this.config.dataDir, 'outbox', `${event.event_id}.json`);
    writeFileSync(destination + '.tmp', JSON.stringify(event));
    renameSync(destination + '.tmp', destination);
    this.pending.set(event.event_id, event);
    return event;
  }
  /** Best-effort campaign status push to God-View (non-blocking, does not block attack event outbox). */
  async publishMixStatus(status: MixCampaignStatus) {
    if (this.stopped) return;
    try {
      const response = await fetch(this.config.mixTelemetryUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          schema_version: '1.0',
          source_node: 'ATTACKER',
          source_ip: this.config.attackerIp,
          target_ip: this.config.targetIp,
          timestamp: new Date().toISOString(),
          campaign_id: status.campaign_id,
          mix_mode: status.mode,
          state: status.state,
          scenarios: status.scenarios,
          active_scenarios: status.active_scenarios,
          phase_index: status.phase_index,
          round: status.round,
          rounds: status.rounds,
          started_at: status.started_at,
          ended_at: status.ended_at,
          summary: status.summary,
          child_runs: status.child_runs,
        }),
        signal: AbortSignal.timeout(1000),
      });
      await response.body?.cancel();
    } catch {
      // Best-effort: God-View may be offline or on a version without /api/mix/status.
    }
  }
  events(runId?: string) { return this.history.filter(e => !runId || e.run_id === runId); }
  status() { return { pending: this.pending.size, delivery_error: this.lastError, dropped_from_outbox: this.dropped }; }
  async flush() {
    if (this.sending || this.stopped) return;
    this.sending = true;
    try {
      for (const [id, event] of [...this.pending.entries()]) {
        if (this.stopped) break;
        try {
          const response = await fetch(this.config.telemetryUrl, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(event), signal: AbortSignal.timeout(1500),
          });
          await response.body?.cancel();
          if (response.status === 400 || response.status === 422) {
            // Permanently rejected payload: drop to prevent head-of-line blocking for newer events.
            rmSync(join(this.config.dataDir, 'outbox', `${id}.json`), { force: true });
            this.pending.delete(id);
            this.dropped++;
            this.lastError = `Rejected event dropped (HTTP ${response.status})`;
            continue;
          }
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          rmSync(join(this.config.dataDir, 'outbox', `${id}.json`), { force: true });
          this.pending.delete(id);
          this.lastError = null;
        } catch (error) { this.lastError = (error as Error).message; break; }
      }
    } finally { this.sending = false; }
  }
  close() { this.stopped = true; clearInterval(this.timer); }
}
