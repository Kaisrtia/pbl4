import test from 'node:test';
import assert from 'node:assert/strict';
import { MultiLayerCorrelationEngine } from '../src/correlation-engine';

test('single-layer repeated signals (DDoS or SSH) never escalate to L1', () => {
  const engine = new MultiLayerCorrelationEngine({ windowMs: 25_000 });
  const baseMs = 1_700_000_000_000;

  for (let i = 0; i < 10; i += 1) {
    const res = engine.recordSignal({
      source_ip: '172.20.10.4',
      rule_id: 'L7-DOS-001',
      nowMs: baseMs + i * 200,
    });
    assert.equal(res.shouldEscalate, false);
    assert.deepEqual(res.incident?.layers, ['L3_APP']);
  }

  for (let i = 0; i < 10; i += 1) {
    const res = engine.recordSignal({
      source_ip: '172.20.10.5',
      rule_id: 'L1-SSH-001',
      nowMs: baseMs + i * 200,
    });
    assert.equal(res.shouldEscalate, false);
    assert.deepEqual(res.incident?.layers, ['L2_OS']);
  }
});

test('multi-layer signals from the same IP within 25s escalate to L1, but signals outside the window do not', () => {
  const engine = new MultiLayerCorrelationEngine({ windowMs: 25_000 });
  const baseMs = 1_700_000_000_000;

  // Same IP: S1 (L2_OS) then S3 (L3_APP) within 25s -> escalates
  const first = engine.recordSignal({
    source_ip: '172.20.10.4',
    rule_id: 'L1-SSH-001',
    nowMs: baseMs,
  });
  assert.equal(first.shouldEscalate, false);

  const second = engine.recordSignal({
    source_ip: '172.20.10.4',
    rule_id: 'L7-DOS-001',
    nowMs: baseMs + 5_000,
  });
  assert.equal(second.shouldEscalate, true);
  assert.deepEqual(second.incident?.layers, ['L2_OS', 'L3_APP']);

  // Different IP: S1 at t=0, then S3 at t=30s (outside 25s window) -> does NOT escalate
  const expiredFirst = engine.recordSignal({
    source_ip: '172.20.10.9',
    rule_id: 'L1-SSH-001',
    nowMs: baseMs,
  });
  assert.equal(expiredFirst.shouldEscalate, false);

  const expiredSecond = engine.recordSignal({
    source_ip: '172.20.10.9',
    rule_id: 'L7-DOS-001',
    nowMs: baseMs + 30_000,
  });
  assert.equal(expiredSecond.shouldEscalate, false);
});
