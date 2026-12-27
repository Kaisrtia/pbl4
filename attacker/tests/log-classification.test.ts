import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

// Exercise the browser's actual classifier without starting the controller or workers.
const source = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
const start = source.indexOf('function classifyLogLine(');
const end = source.indexOf('\nfunction renderEvents(', start);
assert.ok(start >= 0 && end > start);
const classify = runInNewContext(`(${source.slice(start, end)})`) as (payload: unknown) => string[];
const label = (payload: unknown) => Array.from(classify(payload));

test('unblocked result and completion have separate accurate labels', () => {
  const result = {
    outcome: 'OBSERVED',
    summary: '449 req · allowed=449 · blocked=0',
    measurements: { allowed: 449, blocked_4xx: 0, rate_limited_429: 0, ip_banned_403: 0, errors: 0 },
    cleanup_pending: false,
  };
  assert.deepEqual(label({ type: 'result', result }), ['is-sent', 'OBSERVED']);
  assert.deepEqual(label({ state: 'COMPLETED', result }), ['is-ok', 'COMPLETED']);
});

test('explicit blocking outcomes remain red, including nested worker results', () => {
  for (const outcome of ['BLOCKED', 'DROPPED', 'RATE_LIMITED', 'IP_BANNED']) {
    assert.deepEqual(label({ type: 'progress', outcome }), ['is-blocked', 'BLOCKED']);
  }
  assert.deepEqual(label({ type: 'result', result: { outcome: 'BLOCKED' } }), ['is-blocked', 'BLOCKED']);
  assert.deepEqual(label({ state: 'COMPLETED', result: { outcome: 'BLOCKED' } }), ['is-ok', 'COMPLETED']);
});

test('measurements and free text cannot override event fields', () => {
  assert.deepEqual(label({ outcome: 'OBSERVED', result: { measurements: { blocked_4xx: 2, errors: 1 } } }), ['is-sent', 'OBSERVED']);
  assert.deepEqual(label({ outcome: 'ALLOWED', detail: 'No BLOCKED, ERROR, or TIMEOUT responses' }), ['is-ok', 'ALLOWED']);
  assert.deepEqual(label({ summary: 'BLOCKED ERROR COMPLETED', cleanup_pending: false }), ['is-sent', 'SENT']);
  assert.deepEqual(label(null), ['is-sent', 'SENT']);
});

test('failures, stopped runs, inconclusive outcomes and active stages stay distinguishable', () => {
  for (const payload of [{ type: 'error' }, { state: 'FAILED' }, { outcome: 'ERROR' }, { error: 'Worker failed' }]) {
    assert.deepEqual(label(payload), ['is-error', 'ERROR']);
  }
  assert.deepEqual(label({ state: 'STOPPED', result: { outcome: 'INCONCLUSIVE' } }), ['is-sent', 'STOPPED']);
  assert.deepEqual(label({ result: { outcome: 'INCONCLUSIVE' } }), ['is-sent', 'INCONCLUSIVE']);
  assert.deepEqual(label({ stage: '2_SSH_CONNECTED' }), ['is-exploited', 'ACTIVE']);
});
