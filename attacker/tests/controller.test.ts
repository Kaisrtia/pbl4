import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createServer } from 'node:http';
import { loadConfig } from '../src/config.js';
import { validateStart } from '../src/attacks/catalog.js';
import { Runs, ConflictError } from '../src/services/runs.js';
import { Telemetry } from '../src/services/telemetry.js';
import { startServer } from '../src/server.js';

async function until(predicate: () => boolean) {
  for (let i = 0; i < 200; i++) { if (predicate()) return; await new Promise(r => setTimeout(r, 10)); }
  throw new Error('Timed out');
}
function fixture(mode: string, python = process.execPath, watchdog = 2000) {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-controller-'));
  const config = loadConfig({ ATTACKER_DATA_DIR: dir, GODVIEW_TELEMETRY_URL: 'http://127.0.0.1:1/events' });
  const telemetry = new Telemetry(config);
  const runs = new Runs(config, telemetry, () => ({ command: python, args: [resolve('tests/fixtures/worker.mjs'), mode] }), 100, watchdog);
  return { dir, config, runs, telemetry, async close() { await runs.close(); telemetry.close(); rmSync(dir, { recursive: true, force: true }); } };
}
test('validation rejects destination injection, removed S4/S6 scenarios and invalid bounds', () => {
  for (const input of [null, { scenario: 'S4' }, { scenario: 'S6' }, { scenario: 'S7' }, { scenario: 'S2', target: '8.8.8.8' },
    { scenario: 'S1', parameters: { hold_sec: -1 } }, { scenario: 'S1', parameters: { hold_sec: 16 } },
    { scenario: 'S2', parameters: { pps: -1 } }, { scenario: 'S2', parameters: { pps: 151 } },
    { scenario: 'S2', parameters: { duration_sec: 1.5 } }, { scenario: 'S3', parameters: { command: 'anything' } }])
    assert.throws(() => validateStart(input));
  assert.deepEqual(validateStart({ scenario: 'S1' }).parameters, { hold_sec: 5 });
  assert.deepEqual(validateStart({ scenario: 'S1', parameters: { hold_sec: 0 } }).parameters, { hold_sec: 0 });
  assert.deepEqual(validateStart({ scenario: 'S2' }).parameters, { pps: 50, duration_sec: 5 });
});
test('fragmented NDJSON is parsed; actual zero measurements remain zero', async () => {
  const f = fixture('fragmented');
  try {
    const run = f.runs.start({ scenario: 'S2' });
    await until(() => run.state === 'COMPLETED');
    assert.equal(run.result?.measurements.count, 0);
    assert.equal(run.cleanup_pending, false);
    assert.ok(readFileSync(join(f.dir, run.run_id + '.jsonl'), 'utf8').includes('COMPLETED'));
  } finally { await f.close(); }
});
test('stop stays STOPPING until exit, is idempotent and prevents concurrent starts', async () => {
  const f = fixture('stop');
  try {
    const run = f.runs.start({ scenario: 'S1' });
    await until(() => run.state === 'RUNNING');
    assert.throws(() => f.runs.start({ scenario: 'S2' }), ConflictError);
    f.runs.stop(run.run_id);
    assert.equal(run.state, 'STOPPING');
    f.runs.stop(run.run_id);
    await until(() => run.state === 'STOPPED');
    assert.equal(run.cleanup_pending, false);
    assert.equal(f.runs.stop(run.run_id)?.state, 'STOPPED');
  } finally { await f.close(); }
});
test('forced stop records unconfirmed cleanup', async () => {
  const f = fixture('hang');
  try {
    const run = f.runs.start({ scenario: 'S3' });
    await until(() => run.state === 'RUNNING'); f.runs.stop(run.run_id);
    await until(() => run.state === 'STOPPED'); assert.equal(run.cleanup_pending, true);
  } finally { await f.close(); }
});
test('watchdog terminates a hung worker and records FAILED', async () => {
  const f = fixture('hang', process.execPath, 200);
  try {
    const run = f.runs.start({ scenario: 'S2' });
    await until(() => run.state === 'FAILED');
    assert.equal(run.error, 'Run deadline exceeded');
    assert.equal(run.cleanup_pending, true);
  } finally { await f.close(); }
});
for (const mode of ['fail', 'malformed', 'missing']) test(`${mode} cannot become a successful experiment`, async () => {
  const f = fixture(mode, mode === 'missing' ? '/missing-pbl4-python' : process.execPath);
  try {
    const run = f.runs.start({ scenario: 'S2' });
    await until(() => run.state === 'FAILED'); assert.ok(run.error); assert.equal(run.result, undefined);
  } finally { await f.close(); }
});
test('restart marks interrupted runs FAILED, not completed', async () => {
  const f = fixture('fragmented');
  try {
    writeFileSync(join(f.dir, 'interrupted.run.json'), JSON.stringify({ run_id: 'interrupted', scenario: 'S1', state: 'RUNNING', started_at: new Date().toISOString(), parameters: {}, cleanup_pending: false }));
    const recovered = new Runs(f.config, f.telemetry);
    assert.equal(recovered.get('interrupted')?.state, 'FAILED');
    assert.equal(recovered.get('interrupted')?.cleanup_pending, true);
  } finally { await f.close(); }
});
test('telemetry persists while offline and retries with the same event id', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-telemetry-'));
  let fail = true;
  const seen: string[] = [];
  const server = createServer(async (req, res) => {
    let raw = ''; for await (const chunk of req) raw += chunk;
    seen.push(JSON.parse(raw).event_id); res.writeHead(fail ? 503 : 200).end();
  });
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
  const config = loadConfig({ ATTACKER_DATA_DIR: dir, GODVIEW_TELEMETRY_URL: `http://127.0.0.1:${(server.address() as { port: number }).port}/events` });
  let t = new Telemetry(config);
  try {
    const payload = { state: 'STARTING' };
    t.emit({ run_id: 'test', scenario: 'S1', state: 'STARTING', parameters: {}, started_at: '', cleanup_pending: false }, 'RUN_STATE', payload);
    payload.state = 'COMPLETED';
    assert.equal(t.events()[0]?.payload.state, 'STARTING');
    await t.flush(); assert.equal(t.status().pending, 1); t.close();
    t = new Telemetry(config); assert.equal(t.status().pending, 1);
    fail = false; await t.flush(); assert.equal(t.status().pending, 0); assert.equal(seen[0], seen[1]);
  } finally { t.close(); server.closeAllConnections(); server.close(); rmSync(dir, { recursive: true, force: true }); }
});
test('HTTP auth, input errors (including removed S4/S6) and no false start', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-api-'));
  const config = loadConfig({ ATTACKER_DATA_DIR: dir, ATTACKER_API_TOKEN: 'test-only-token-12345' });
  config.port = 0;
  const app = await startServer(config);
  const base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`;
  try {
    assert.equal((await fetch(base + '/api/v1/runs')).status, 401);
    const headers = { Authorization: 'Bearer test-only-token-12345', 'Content-Type': 'application/json' };
    assert.equal((await fetch(base + '/api/v1/runs', { method: 'POST', headers, body: '{' })).status, 400);
    assert.equal((await fetch(base + '/api/v1/runs', { method: 'POST', headers, body: '{"scenario":"S4"}' })).status, 400);
    assert.equal((await fetch(base + '/api/v1/runs', { method: 'POST', headers, body: '{"scenario":"S6"}' })).status, 400);
    assert.equal((await fetch(base + '/api/v1/runs', { method: 'POST', headers, body: '{"scenario":"S2","parameters":{"pps":5000}}' })).status, 400);
    assert.deepEqual(app.runs.list(), []);
    const configResponse = await (await fetch(base + '/api/v1/config', { headers })).text();
    assert.ok(!configResponse.includes('test-only-token'));
    assert.equal((await fetch(base + '/api/v1/runs', { headers: { ...headers, Origin: 'http://unrelated.test' } })).status, 403);
  } finally { await app.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('S5 parameters are bounded and execution mode is controller-owned', () => {
  assert.deepEqual(validateStart({ scenario: 'S5' }).parameters, { duration_sec: 8, interval_sec: 2, observe: 1 });
  for (const body of [
    { scenario: 'S5', execution_mode: 'real' },
    { scenario: 'S5', lab: {} },
    { scenario: 'S5', parameters: { observe: 2 } },
    { scenario: 'S5', parameters: { interval_sec: 0 } },
    { scenario: 'S4' },
    { scenario: 'S6' },
  ]) assert.throws(() => validateStart(body));
});

test('controller selects the real S5 worker, passes LAN scope, and labels every event', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-replay-'));
  const config = loadConfig({ ATTACKER_DATA_DIR: dir, GODVIEW_TELEMETRY_URL: 'http://127.0.0.1:1' });
  config.arp.client_ip = '192.168.9.30';
  config.port = 0;
  const app = await startServer(config, { launch: (script) => {
    assert.equal(script, 'arp_spoof.py');
    return { command: process.execPath, args: [resolve('tests/fixtures/worker.mjs'), 's5-scope'] };
  } });
  try {
    const run = app.runs.start({ scenario: 'S5' });
    await until(() => run.state === 'RUNNING');
    await until(() => app.telemetry.events(run.run_id).some(e => e.payload.stage === 'TEST_SCOPE'));
    const scope = app.telemetry.events(run.run_id).find(e => e.payload.stage === 'TEST_SCOPE')!.payload;
    assert.deepEqual(scope.arp, config.arp);
    assert.equal(scope.attacker_ip, config.attackerIp);
    assert.equal((scope.target as { ip: string }).ip, config.targetIp);
    assert.throws(() => app.runs.start({ scenario: 'S2' }), ConflictError);
    app.runs.stop(run.run_id);
    await until(() => run.state === 'STOPPED');
    assert.equal(run.execution_mode, 'real');
    assert.equal(run.cleanup_pending, false);
    assert.ok(app.telemetry.events(run.run_id).every(event => event.execution_mode === 'real'));
  } finally { await app.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('EC-04: corrupt .run.json file does not crash controller startup', async () => {
  const f = fixture('fragmented');
  try {
    writeFileSync(join(f.dir, 'broken.run.json'), '{not-valid-json');
    writeFileSync(join(f.dir, 'valid.run.json'), JSON.stringify({
      run_id: 'valid', scenario: 'S2', state: 'COMPLETED', started_at: new Date().toISOString(), parameters: {}, cleanup_pending: false,
    }));
    const recovered = new Runs(f.config, f.telemetry);
    assert.equal(recovered.corruptedFiles, 1);
    assert.equal(recovered.get('valid')?.state, 'COMPLETED');
  } finally { await f.close(); }
});

test('EC-05: telemetry drops permanently rejected HTTP 400 event without blocking newer events', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-telemetry-400-'));
  const received: string[] = [];
  let first = true;
  const server = createServer(async (req, res) => {
    let raw = ''; for await (const chunk of req) raw += chunk;
    const ev = JSON.parse(raw);
    received.push(ev.run_id);
    if (first) { first = false; res.writeHead(400).end('{"error":"bad schema"}'); return; }
    res.writeHead(200).end('{"success":true}');
  });
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
  const config = loadConfig({ ATTACKER_DATA_DIR: dir, GODVIEW_TELEMETRY_URL: `http://127.0.0.1:${(server.address() as { port: number }).port}/events` });
  const t = new Telemetry(config);
  try {
    t.emit({ run_id: 'bad-old', scenario: 'S1', state: 'STARTING', parameters: {}, started_at: '', cleanup_pending: false }, 'RUN_STATE', { state: 'STARTING' });
    t.emit({ run_id: 'good-new', scenario: 'S2', state: 'RUNNING', parameters: {}, started_at: '', cleanup_pending: false }, 'RUN_STATE', { state: 'RUNNING' });
    await t.flush();
    assert.deepEqual(received, ['bad-old', 'good-new']);
    assert.equal(t.status().pending, 0);
    assert.equal(t.status().dropped_from_outbox, 1);
    assert.equal(readdirSync(join(dir, 'outbox')).length, 0);
  } finally { t.close(); server.closeAllConnections(); server.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('EC-06: strict Bearer prefix required and POST /api/runs/stop-all supports God-View reset', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pbl4-stop-all-'));
  const config = loadConfig({
    ATTACKER_DATA_DIR: dir,
    ATTACKER_API_TOKEN: 'test-only-token-12345',
    GODVIEW_TELEMETRY_URL: 'http://127.0.0.1:1/api/events/attack',
  });
  config.port = 0;
  const app = await startServer(config, { launch: () => ({ command: process.execPath, args: [resolve('tests/fixtures/worker.mjs'), 'stop'] }) });
  const base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`;
  try {
    // Raw token without "Bearer " prefix must be rejected.
    assert.equal((await fetch(base + '/api/v1/runs', { headers: { Authorization: 'test-only-token-12345' } })).status, 401);
    // Whitespace/CR around bearer token is trimmed cleanly.
    assert.equal((await fetch(base + '/api/v1/runs', { headers: { Authorization: 'Bearer  test-only-token-12345 \t' } })).status, 200);
    assert.equal(loadConfig({ ATTACKER_DATA_DIR: dir, ATTACKER_API_TOKEN: 'test-only-token-12345\r\n' }).apiToken, 'test-only-token-12345');
    const run = app.runs.start({ scenario: 'S5' });
    await until(() => run.state === 'RUNNING');
    // Server-to-server call from monitor host (127.0.0.1) without Origin header stops active runs.
    const res = await fetch(base + '/api/runs/stop-all', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: 'god-view-1-touch-reset' }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.success, true);
    assert.equal(body.stopped_run_id, run.run_id);
    await until(() => run.state === 'STOPPED');
  } finally { await app.close(); rmSync(dir, { recursive: true, force: true }); }
});
