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

const fmtStart = source.indexOf('function formatEventSummary(');
const fmtEnd = source.indexOf('\nlet lastRenderedEventsKey =', fmtStart);
assert.ok(fmtStart >= 0 && fmtEnd > fmtStart);
const { formatEventSummary, formatRunSummary } = runInNewContext(
  `(() => {
    function formatDuration() { return '5.0s'; }
    ${source.slice(fmtStart, fmtEnd)}
    return { formatEventSummary, formatRunSummary };
  })()`,
) as {
  formatEventSummary: (payload: unknown) => string;
  formatRunSummary: (run: unknown) => string;
};

test('formatEventSummary outputs pruned JSON with only key fields', () => {
  assert.deepEqual(
    JSON.parse(formatEventSummary({
      run_id: 'abc',
      type: 'progress',
      stage: 'ARP_BASELINE',
      measurements: { interface: 'eth0', target_ip: '192.168.1.10', client_ip: '192.168.1.30', traffic_mode: 'RAW_ARP_REPLY', ip_forward_before: '0' },
    })),
    { stage: 'ARP_START', iface: 'eth0', target: '192.168.1.10', client: '192.168.1.30' },
  );
  assert.deepEqual(
    JSON.parse(formatEventSummary({
      run_id: 'abc',
      type: 'progress',
      attempt: 7,
      status: 429,
      latency_ms: 4,
      outcome: 'RATE_LIMITED',
      rule_id: 'L7-DOS-001',
      detail: 'Rate limited (429)',
    })),
    { attempt: 7, status: 429, latency_ms: 4, outcome: 'RATE_LIMITED', rule_id: 'L7-DOS-001', detail: 'Rate limited (429)' },
  );
  const completed = JSON.parse(formatEventSummary({
    state: 'COMPLETED',
    cleanup_pending: false,
    result: { outcome: 'OBSERVED', summary: 'SSH thành công', measurements: { captured_file: { content: 'SECRET_BLOB' } } },
  }));
  assert.deepEqual(completed, { state: 'COMPLETED', outcome: 'OBSERVED', summary: 'SSH thành công' });
});

test('formatRunSummary outputs pruned JSON with params and key stats, omitting bulky blobs', () => {
  const s3 = JSON.parse(formatRunSummary({
    scenario: 'S3',
    state: 'COMPLETED',
    parameters: { concurrency: 6, duration_sec: 8 },
    result: {
      outcome: 'OBSERVED',
      summary: 'S3 App DDoS finished',
      measurements: { sent: 40, rps: 8, allowed: 10, blocked_4xx: 0, rate_limited_429: 25, ip_banned_403: 5, errors: 0, avg_latency_ms: 15, max_latency_ms: 90 },
    },
  }));
  assert.deepEqual(s3.parameters, { concurrency: 6, duration_sec: 8 });
  assert.equal(s3.stats.blocked, 30);
  assert.equal(s3.stats.rate_limited_429, 25);
  assert.equal('cleanup_pending' in s3, false);

  const s2Text = formatRunSummary({
    scenario: 'S2',
    state: 'COMPLETED',
    result: {
      outcome: 'OBSERVED',
      summary: 'ARP finished',
      measurements: {
        interface: 'eth0',
        target_ip: '192.168.1.10',
        client_ip: '192.168.1.30',
        send_calls_succeeded: 6,
        restore_send_calls_succeeded: 12,
        captured_packet_total: 4,
        captured_packets: [{ seq: 1, preview: 'HUGE_RAW_PACKET_DATA' }],
      },
    },
  });
  const s2 = JSON.parse(s2Text);
  assert.equal(s2.stats.arp_sent, 6);
  assert.equal(s2.stats.http_captured, 4);
  assert.ok(!s2Text.includes('HUGE_RAW_PACKET_DATA'));
});
