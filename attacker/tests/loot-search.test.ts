import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatPacketPayload, matchesPacketSearch } from '../web/src/lib/lootSearch.ts';

const loginReq = {
  seq: 12,
  proto: 'HTTP',
  direction: 'client->target',
  src: '192.168.50.30:54120',
  dst: '192.168.50.10:18000',
  info: 'POST /api/auth/login HTTP/1.1',
  preview:
    'POST /api/auth/login HTTP/1.1\r\nHost: 192.168.50.10:18000\r\n\r\n{"username":"admin","password":"secret"}',
};

const telemetryReq = {
  seq: 123,
  proto: 'HTTP',
  direction: 'target->client',
  src: '192.168.50.10:48340',
  dst: '192.168.50.30:4000',
  info: 'POST /api/telemetry/packets HTTP/1.1',
  preview:
    'POST /api/telemetry/packets HTTP/1.1\r\nContent-Length: 530\r\n\r\n{"protocol":"ARP"}',
};

const cartResp = {
  seq: 15,
  proto: 'HTTP',
  direction: 'target->client',
  src: '192.168.50.10:18000',
  dst: '192.168.50.30:54120',
  info: 'HTTP/1.1 200 OK',
  preview:
    'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"items":[{"name":"ESP32"}]}',
};

test('empty query matches all packets and multi-term AND filters across fields', () => {
  assert.equal(matchesPacketSearch(loginReq, ''), true);
  assert.equal(matchesPacketSearch(loginReq, 'login secret'), true);
  assert.equal(matchesPacketSearch(loginReq, 'login esp32'), false);
  assert.equal(matchesPacketSearch(cartResp, '"200 ok" esp32'), true);
});

test('structured smart search tokens match method, status, dir, port, path, body, seq', () => {
  assert.equal(
    matchesPacketSearch(loginReq, 'method:post path:/api/auth dir:req body:secret port:18000'),
    true,
  );
  assert.equal(matchesPacketSearch(loginReq, 'method:get'), false);
  assert.equal(matchesPacketSearch(cartResp, 'status:200 dir:res src:50.10'), true);
  assert.equal(matchesPacketSearch(cartResp, 'status:4'), false);
  assert.equal(matchesPacketSearch(telemetryReq, 'port:4000 seq:#123'), true);
});

test('negation excludes noisy packets like telemetry', () => {
  assert.equal(matchesPacketSearch(telemetryReq, '-telemetry'), false);
  assert.equal(matchesPacketSearch(loginReq, '-telemetry'), true);
  assert.equal(matchesPacketSearch(telemetryReq, 'method:post -port:4000'), false);
  assert.equal(matchesPacketSearch(loginReq, 'method:post -port:4000'), true);
});

test('formatPacketPayload pretty-prints JSON HTTP bodies and keeps non-JSON raw', () => {
  const formatted = formatPacketPayload(loginReq);
  assert.ok(formatted.includes('POST /api/auth/login HTTP/1.1'));
  assert.ok(formatted.includes('{\n  "username": "admin",\n  "password": "secret"\n}'));

  const plain = { info: 'GET / HTTP/1.1', preview: 'HTTP/1.1 200 OK\r\n\r\n<html>ok</html>' };
  assert.equal(formatPacketPayload(plain), plain.preview);
});
