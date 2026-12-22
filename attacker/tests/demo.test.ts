import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { demoServer, Replay } from '../src/demo.js';

test('all four local scenes (S1, S2, S3, S5), pause, live speed, wrap and reset use a monotonic clock', () => {
  let now = 0;
  const loop = new Replay(() => now);
  loop.control('start');
  for (const id of ['S1', 'S2', 'S3', 'S5']) {
    assert.equal(loop.state().scene?.[0], id);
    now += 6000;
  }
  assert.equal(loop.state().round, 2);
  loop.control('pause');
  const paused = loop.state();
  now += 30000;
  assert.deepEqual(loop.state(), paused);
  loop.control('start');
  now += 3000;
  loop.control('4');
  assert.equal(loop.state().progress, 0.5);
  now += 750;
  assert.equal(loop.state().scene?.[0], 'S2');
  assert.equal(loop.control('1000'), false);
  loop.control('reset');
  assert.deepEqual(loop.state(), new Replay().state());
});

test('demo only exposes simulated state and accepts the SIEM stop-all contract', async t => {
  const server = demoServer('127.0.0.1', '127.0.0.1');
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const base = 'http://127.0.0.1:' + (server.address() as AddressInfo).port;
  const control = (path: string, origin?: string) =>
    fetch(base + path, { method: 'POST', headers: origin ? { origin } : {} });
  assert.equal((await control('/demo/start', 'http://example.invalid')).status, 403);
  assert.equal((await control('/api/v1/runs', base)).status, 404);
  assert.equal((await control('/demo/start', base)).status, 200);
  assert.equal((await (await fetch(base + '/demo')).json()).running, true);
  assert.equal((await control('/api/runs/stop-all')).status, 200);
  const state = await (await fetch(base + '/demo')).json();
  assert.equal(state.running, false);
  assert.equal(state.execution_mode, 'simulated');
});

test('a separate Monitor can start playback only from the demo origin', async t => {
  const server = demoServer('127.0.0.2', '127.0.0.1');
  await new Promise<void>(resolve => server.listen(0, '127.0.0.2', resolve));
  t.after(() => server.close());
  const base = 'http://127.0.0.2:' + (server.address() as AddressInfo).port;
  const post = (action: string, origin: string) =>
    fetch(base + '/demo/' + action, { method: 'POST', headers: { origin } });
  assert.equal((await post('start', 'http://example.invalid')).status, 403);
  const start = await post('start', base);
  assert.equal(start.status, 200);
  const state = await start.json();
  assert.equal(state.local_control, false);
  assert.equal(state.running, true);
  for (const action of ['pause', 'reset', '4']) assert.equal((await post(action, base)).status, 403);
});
