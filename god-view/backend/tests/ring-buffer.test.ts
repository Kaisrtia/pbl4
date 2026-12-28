import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RingBuffer } from '../src/ring-buffer';

test('RingBuffer: pushing fewer items than capacity preserves FIFO and LIFO order', () => {
  const rb = new RingBuffer<string>(5);
  assert.equal(rb.getCapacity(), 5);
  assert.equal(rb.size(), 0);
  assert.deepEqual(rb.getAll(), []);
  assert.deepEqual(rb.getRecentFirst(), []);

  rb.push('a');
  rb.push('b');
  rb.push('c');

  assert.equal(rb.size(), 3);
  assert.deepEqual(rb.getAll(), ['a', 'b', 'c']);
  assert.deepEqual(rb.getRecentFirst(), ['c', 'b', 'a']);

  // Returned arrays are fresh copies
  const copy = rb.getAll();
  copy.push('mutated');
  assert.deepEqual(rb.getAll(), ['a', 'b', 'c']);
});

test('RingBuffer: pushing beyond capacity overwrites oldest items across wrap-arounds', () => {
  const rb = new RingBuffer<number>(3);
  rb.push(1);
  rb.push(2);
  rb.push(3);
  assert.equal(rb.size(), 3);
  assert.deepEqual(rb.getAll(), [1, 2, 3]);
  assert.deepEqual(rb.getRecentFirst(), [3, 2, 1]);

  // Overwrite oldest (1)
  rb.push(4);
  assert.equal(rb.size(), 3);
  assert.deepEqual(rb.getAll(), [2, 3, 4]);
  assert.deepEqual(rb.getRecentFirst(), [4, 3, 2]);

  // Multiple wrap-arounds
  rb.push(5);
  rb.push(6);
  rb.push(7);
  assert.equal(rb.size(), 3);
  assert.deepEqual(rb.getAll(), [5, 6, 7]);
  assert.deepEqual(rb.getRecentFirst(), [7, 6, 5]);
});

test('RingBuffer: clear() resets pointers, releases references, and supports subsequent pushes', () => {
  const rb = new RingBuffer<{ id: number }>(3);
  rb.push({ id: 1 });
  rb.push({ id: 2 });
  rb.push({ id: 3 });
  rb.push({ id: 4 });

  rb.clear();
  assert.equal(rb.size(), 0);
  assert.deepEqual(rb.getAll(), []);
  assert.deepEqual(rb.getRecentFirst(), []);

  // Verify internal backing array entries were cleared to undefined
  const backing = (rb as unknown as { buffer: Array<unknown> }).buffer;
  assert.equal(backing.length, 3);
  assert.ok(backing.every((slot) => slot === undefined));

  // Subsequent pushes work cleanly after clear
  rb.push({ id: 10 });
  rb.push({ id: 20 });
  assert.equal(rb.size(), 2);
  assert.deepEqual(rb.getAll(), [{ id: 10 }, { id: 20 }]);
  assert.deepEqual(rb.getRecentFirst(), [{ id: 20 }, { id: 10 }]);
});

test('RingBuffer: safely handles capacity <= 0 and default capacity', () => {
  const def = new RingBuffer<number>();
  assert.equal(def.getCapacity(), 300);

  for (const cap of [0, -5]) {
    const rb = new RingBuffer<string>(cap);
    assert.equal(rb.getCapacity(), 0);
    rb.push('ignored');
    assert.equal(rb.size(), 0);
    assert.deepEqual(rb.getAll(), []);
    assert.deepEqual(rb.getRecentFirst(), []);
    rb.clear();
    assert.equal(rb.size(), 0);
  }
});
