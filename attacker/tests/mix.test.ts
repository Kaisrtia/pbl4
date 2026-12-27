import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createServer } from 'node:http';
import { loadConfig } from '../src/config.js';
import { ALLOWED_MIX_SCENARIOS, validateMixStart } from '../src/attacks/catalog.js';
import { startServer } from '../src/server.js';
import type { L7Runner } from '../src/services/mix.js';

async function until(predicate: () => boolean, limit = 300) {
  for (let i = 0; i < limit; i++) {
    if (predicate()) return;
    await new Promise(r => setTimeout(r, 15));
  }
  throw new Error('Timed out waiting for condition');
}

test('validateMixStart enforces 6 allowed scenarios and rejects S4, S6, duplicates and invalid bounds', () => {
  assert.deepEqual([...ALLOWED_MIX_SCENARIOS], ['S1', 'S2', 'S3', 'S5', 'L7_SQLI', 'L7_DOS']);
  const valid = validateMixStart({
    mode: 'concurrent',
    scenarios: ['S2', 'S3', 'L7_SQLI', 'L7_DOS'],
    duration_sec: 12,
  });
  assert.equal(valid.mode, 'concurrent');
  assert.deepEqual(valid.scenarios, ['S2', 'S3', 'L7_SQLI', 'L7_DOS']);
  assert.equal(valid.duration_sec, 12);

  for (const invalid of [
    null,
    { mode: 'invalid', scenarios: ['S2'] },
    { mode: 'concurrent', scenarios: [] },
    { mode: 'concurrent', scenarios: ['S2', 'S4'] },
    { mode: 'rotation', scenarios: ['S6'] },
    { mode: 'concurrent', scenarios: ['S2', 'S2'] },
    { mode: 'rotation', scenarios: ['S2'], phase_duration_sec: 0 },
    { mode: 'rotation', scenarios: ['S2'], switch_gap_ms: 99999 },
    { mode: 'concurrent', scenarios: ['S2'], unknown_field: true },
    { mode: 'concurrent', scenarios: ['S2'], parameters: { S4: {} } },
  ]) {
    assert.throws(() => validateMixStart(invalid));
  }
});

test('concurrent mix runs L1/L2 and L3 scenarios simultaneously and enriches telemetry', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-mix-concurrent-'));
  const mixPushes: Array<Record<string, unknown>> = [];
  const attackPushes: Array<Record<string, unknown>> = [];
  const sink = createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const parsed = JSON.parse(raw);
    if (req.url === '/api/mix/status') mixPushes.push(parsed);
    else attackPushes.push(parsed);
    res.writeHead(200).end('{"success":true}');
  });
  await new Promise<void>(r => sink.listen(0, '127.0.0.1', r));
  const sinkPort = (sink.address() as { port: number }).port;

  let currentConcurrentL7 = 0;
  let peakConcurrentL7 = 0;
  const mockL7: L7Runner = async ({ scenario, signal }) => {
    currentConcurrentL7++;
    peakConcurrentL7 = Math.max(peakConcurrentL7, currentConcurrentL7);
    await new Promise(r => setTimeout(r, 80));
    currentConcurrentL7--;
    return {
      outcome: signal.aborted ? 'INCONCLUSIVE' : 'BLOCKED',
      summary: `${scenario} simulated L7 result`,
      measurements: { sent: 5, blocked_401_400: scenario === 'L7_SQLI' ? 5 : 0, rate_limited_429: scenario === 'L7_DOS' ? 5 : 0 },
    };
  };

  const config = loadConfig({
    ATTACKER_DATA_DIR: dir,
    GODVIEW_TELEMETRY_URL: `http://127.0.0.1:${sinkPort}/api/events/attack`,
    GODVIEW_MIX_TELEMETRY_URL: `http://127.0.0.1:${sinkPort}/api/mix/status`,
  });
  config.port = 0;

  const app = await startServer(config, {
    launch: () => ({ command: process.execPath, args: [resolve('tests/fixtures/worker.mjs'), 'fragmented'] }),
    l7Runner: mockL7,
    graceMs: 100,
    watchdogMs: 5000,
  });
  const base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`;

  try {
    const startRes = await fetch(base + '/api/v1/mix/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mode: 'concurrent',
        scenarios: ['S2', 'S3', 'L7_SQLI', 'L7_DOS'],
        duration_sec: 5,
      }),
    });
    assert.equal(startRes.status, 202);
    const started = await startRes.json();
    assert.ok(started.campaign_id);
    assert.equal(started.mode, 'concurrent');

    // Cannot start overlapping mix or single run while active.
    const dupMix = await fetch(base + '/api/v1/mix/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'concurrent', scenarios: ['S2'] }),
    });
    assert.equal(dupMix.status, 409);

    const dupSingle = await fetch(base + '/api/v1/runs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: 'S2' }),
    });
    assert.equal(dupSingle.status, 409);

    await until(() => !app.mix.isActive());
    await app.telemetry.flush();

    const status = await (await fetch(base + '/api/v1/mix/status')).json();
    assert.equal(status.state, 'COMPLETED');
    assert.equal(status.child_runs.length, 4);
    assert.equal(status.summary.completed, 4);
    assert.equal(status.summary.failed, 0);
    assert.equal(peakConcurrentL7, 2);

    // Every emitted AttackEvent for S2/S3 includes campaign_id & mix_mode inside payload.
    assert.ok(attackPushes.length >= 2);
    assert.ok(attackPushes.every(ev => (ev.payload as Record<string, unknown>).campaign_id === started.campaign_id));
    assert.ok(attackPushes.every(ev => (ev.payload as Record<string, unknown>).mix_mode === 'concurrent'));
    assert.ok(mixPushes.some(ev => ev.state === 'COMPLETED' && ev.campaign_id === started.campaign_id));
  } finally {
    await app.close();
    sink.closeAllConnections();
    sink.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('rapid rotation mix switches sequentially across rounds without overlapping phases', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-mix-rotation-'));
  const order: string[] = [];
  let activeCount = 0;
  let maxConcurrent = 0;

  const mockL7: L7Runner = async ({ scenario }) => {
    activeCount++;
    maxConcurrent = Math.max(maxConcurrent, activeCount);
    order.push(scenario);
    await new Promise(r => setTimeout(r, 30));
    activeCount--;
    return { outcome: 'OBSERVED', summary: `${scenario} ok`, measurements: { sent: 2 } };
  };

  const config = loadConfig({ ATTACKER_DATA_DIR: dir, GODVIEW_TELEMETRY_URL: 'http://127.0.0.1:1/api/events/attack' });
  config.port = 0;
  const app = await startServer(config, {
    launch: (_script, scenario) => {
      if (scenario) order.push(scenario);
      return { command: process.execPath, args: [resolve('tests/fixtures/worker.mjs'), 'fragmented'] };
    },
    l7Runner: mockL7,
    graceMs: 100,
    watchdogMs: 5000,
  });
  const base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`;

  try {
    const res = await fetch(base + '/api/v1/mix/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mode: 'rotation',
        scenarios: ['S2', 'L7_SQLI', 'L7_DOS'],
        phase_duration_sec: 2,
        switch_gap_ms: 20,
        rounds: 2,
      }),
    });
    assert.equal(res.status, 202);
    await until(() => !app.mix.isActive());

    const status = await (await fetch(base + '/api/v1/mix/status')).json();
    assert.equal(status.state, 'COMPLETED');
    assert.equal(status.round, 2);
    assert.equal(status.phase_index, 6);
    assert.equal(status.child_runs.length, 6);
    assert.equal(maxConcurrent, 1);
    assert.deepEqual(order, ['S2', 'L7_SQLI', 'L7_DOS', 'S2', 'L7_SQLI', 'L7_DOS']);
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('POST /api/v1/mix/stop and POST /api/runs/stop-all halt continuous rotation and running children cleanly', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-mix-stop-'));
  let l7Aborted = false;
  const mockL7: L7Runner = async ({ scenario, signal }) => new Promise(resolve => {
    const timer = setTimeout(() => resolve({ outcome: 'OBSERVED', summary: 'done', measurements: {} }), 5000);
    signal.addEventListener('abort', () => {
      l7Aborted = true;
      clearTimeout(timer);
      resolve({ outcome: 'INCONCLUSIVE', summary: `${scenario} aborted`, measurements: {} });
    }, { once: true });
  });

  const config = loadConfig({ ATTACKER_DATA_DIR: dir, GODVIEW_TELEMETRY_URL: 'http://127.0.0.1:1/api/events/attack' });
  config.port = 0;
  const app = await startServer(config, {
    launch: () => ({ command: process.execPath, args: [resolve('tests/fixtures/worker.mjs'), 'stop'] }),
    l7Runner: mockL7,
    graceMs: 100,
    watchdogMs: 5000,
  });
  const base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`;

  try {
    // 1. Concurrent mix stopped via /api/v1/mix/stop
    const r1 = await fetch(base + '/api/v1/mix/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'concurrent', scenarios: ['S2', 'L7_SQLI'], duration_sec: 15 }),
    });
    assert.equal(r1.status, 202);
    await until(() => app.mix.status().child_runs.length === 2 && app.mix.status().child_runs.every(c => c.state === 'RUNNING'));

    const stopRes = await fetch(base + '/api/v1/mix/stop', { method: 'POST' });
    assert.equal(stopRes.status, 202);
    await until(() => !app.mix.isActive());
    assert.equal(app.mix.status().state, 'STOPPED');
    assert.equal(l7Aborted, true);
    assert.ok(app.mix.status().child_runs.every(c => c.cleanup_pending === false));

    // 2. Continuous rotation (rounds=0) stopped via /api/runs/stop-all (God-View Reset Lab contract)
    const r2 = await fetch(base + '/api/v1/mix/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'rotation', scenarios: ['S2', 'S3'], phase_duration_sec: 5, switch_gap_ms: 100, rounds: 0 }),
    });
    assert.equal(r2.status, 202);
    await until(() => app.mix.status().child_runs.some(c => c.state === 'RUNNING'));

    const stopAll = await fetch(base + '/api/runs/stop-all', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: 'god-view-1-touch-reset' }),
    });
    assert.equal(stopAll.status, 200);
    const stopAllBody = await stopAll.json();
    assert.equal(stopAllBody.success, true);
    assert.ok(stopAllBody.stopped_campaign_id);
    await until(() => !app.mix.isActive());
    assert.equal(app.mix.status().state, 'STOPPED');

    // 3. Mix scenarios & UI contract check (zero S4/S6)
    const mixScenarios = await (await fetch(base + '/api/v1/mix/scenarios')).json();
    assert.deepEqual(mixScenarios.map((s: { id: string }) => s.id), ['S1', 'S2', 'S3', 'S5', 'L7_SQLI', 'L7_DOS']);
    const badS4 = await fetch(base + '/api/v1/mix/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'concurrent', scenarios: ['S4', 'S2'] }),
    });
    assert.equal(badS4.status, 400);
    const html = await (await fetch(base + '/')).text();
    assert.ok(html.includes('Mix Campaign Controller'));
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
