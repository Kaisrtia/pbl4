import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { loadConfig } from '../src/config.js';
import { startServer } from '../src/server.js';

test('F3-T2: Continuous Attack Loop controls and /api/runs/stop-all reset hook', { timeout: 15000 }, async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'pbl4-attacker-loop-'));
  const config = loadConfig({
    ATTACKER_BIND: '127.0.0.1',
    HACKER_API_PORT: '19190',
    EXFIL_RECEIVER_PORT: '19191',
    SERVER_IP: '127.0.0.1',
    SERVER_PORT: '18000',
    HACKER_IP: '127.0.0.1',
    GODVIEW_TELEMETRY_URL: 'http://127.0.0.1:1/api/events/attack',
    ATTACKER_API_TOKEN: 'unit-test-token-1234567890',
    ATTACKER_DATA_DIR: dataDir,
    ALLOW_GODVIEW_RESET: '1',
  });

  const controller = await startServer(config);
  const base = `http://127.0.0.1:${config.port}`;
  const auth = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${config.apiToken}`,
  };

  after(async () => {
    await controller.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  // 1) GET /health reports loop_state
  const healthRes = await fetch(`${base}/health`);
  assert.equal(healthRes.status, 200);
  const health = (await healthRes.json()) as { status: string; loop_state: string };
  assert.equal(health.status, 'ok');
  assert.equal(health.loop_state, 'IDLE');

  // 2) Reject invalid scenario list
  const badRes = await fetch(`${base}/api/v1/loop/start`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify({ scenarios: ['INVALID'] }),
  });
  assert.equal(badRes.status, 400);

  // 3) Start loop -> Pause -> Resume -> Stop
  const startRes = await fetch(`${base}/api/v1/loop/start`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify({ scenarios: ['S5', 'S6'], delay_ms: 1500, include_l7: false }),
  });
  assert.equal(startRes.status, 200);
  const started = (await startRes.json()) as { state: string; scenarios: string[]; delay_ms: number };
  assert.equal(started.state, 'RUNNING');
  assert.deepEqual(started.scenarios, ['S5', 'S6']);
  assert.equal(started.delay_ms, 1500);

  const pauseRes = await fetch(`${base}/api/v1/loop/pause`, { method: 'POST', headers: auth, body: '{}' });
  assert.equal(((await pauseRes.json()) as { state: string }).state, 'PAUSED');

  const resumeRes = await fetch(`${base}/api/v1/loop/resume`, { method: 'POST', headers: auth, body: '{}' });
  assert.equal(((await resumeRes.json()) as { state: string }).state, 'RUNNING');

  // 4) God-View 1-Touch Reset calls POST /api/runs/stop-all without needing manual UI click
  const stopAllRes = await fetch(`${base}/api/runs/stop-all`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: 'god-view-1-touch-reset' }),
  });
  assert.equal(stopAllRes.status, 200);
  const stopAllData = (await stopAllRes.json()) as { success: boolean; loop: { state: string } };
  assert.equal(stopAllData.success, true);
  assert.equal(stopAllData.loop.state, 'IDLE');
});
