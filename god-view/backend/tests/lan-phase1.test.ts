import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import Ajv from 'ajv';
import { io as connect } from 'socket.io-client';
import { LanConfigManager } from '../src/lan-config';
import { LanHeartbeatService } from '../src/lan-heartbeat';
import {
  isCapturedPacketEvent,
  isDetectionRuleHitEvent,
  isValidIpv4OrHost,
} from '../../../shared/schemas/lan-v2';

test('F1-ALL: JSON Schema v2 validates Packet Capture, Detection Rule Hit, and IP Block commands', () => {
  const schemaPath = path.resolve(process.cwd(), '../../shared/schemas/lan-v2.schema.json');
  const rawSchema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const ajv = new Ajv({ strict: false });
  ajv.addSchema(rawSchema, 'lan-v2');

  const validatePacket = ajv.compile({ $ref: 'lan-v2#/definitions/CapturedPacketEvent' });
  const validateRuleHit = ajv.compile({ $ref: 'lan-v2#/definitions/DetectionRuleHitEvent' });
  const validateBlockCmd = ajv.compile({ $ref: 'lan-v2#/definitions/IpBlockCommand' });

  const samplePacket = {
    schema_version: '2.0',
    packet_id: 'pkt-001',
    timestamp: new Date().toISOString(),
    capture_node: 'target-server',
    iface: 'eth0',
    osi_layer: 4,
    protocol: 'TCP',
    src_ip: '192.168.1.102',
    src_port: 51234,
    dst_ip: '192.168.1.101',
    dst_port: 18000,
    length_bytes: 60,
    tcp_flags: ['SYN'],
    verdict: 'FLAGGED',
    matched_rule_id: 'RULE-L4-SYN-01',
    wireshark_filter: 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 192.168.1.102',
  };
  assert.equal(validatePacket(samplePacket), true);
  assert.equal(isCapturedPacketEvent(samplePacket), true);
  assert.equal(validatePacket({ ...samplePacket, verdict: 'INVALID' }), false);

  const sampleRuleHit = {
    schema_version: '2.0',
    hit_id: 'hit-001',
    timestamp: new Date().toISOString(),
    rule_id: 'RULE-L7-SQLI-01',
    rule_name: 'SQL Injection Pattern Detected',
    attack_category: 'SQL_INJECTION',
    defense_layer: 'L3_APP',
    osi_layer: 7,
    severity: 'CRITICAL',
    src_ip: '192.168.1.102',
    dst_ip: '192.168.1.101',
    observed_value: "admin' --",
    threshold_value: 'REGEX_SQLI_SIGNATURE',
    mitigation_applied: 'AUTO_BLOCKED',
  };
  assert.equal(validateRuleHit(sampleRuleHit), true);
  assert.equal(isDetectionRuleHitEvent(sampleRuleHit), true);

  const sampleBlockCmd = {
    schema_version: '2.0',
    action: 'BLOCK',
    ip: '192.168.1.102',
    source: 'MANUAL_ADMIN',
    enforcement: 'BOTH',
    reason: 'Blocked from God-View Monitor during live demo',
    rule_id: null,
    requested_at: new Date().toISOString(),
  };
  assert.equal(validateBlockCmd(sampleBlockCmd), true);
  assert.equal(isValidIpv4OrHost('192.168.1.101'), true);
  assert.equal(isValidIpv4OrHost('999.168.1.1'), false);
});

test('F1-T1: LanConfigManager persists updates, protects Monitor whitelist, and validates inputs', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pbl4-lan-cfg-'));
  const tmpFile = path.join(tmpDir, 'lan-config.json');

  const manager = new LanConfigManager({ monitorPort: 4000, persistPath: tmpFile });
  const updated = manager.update({
    deployment_mode: 'lan-3-machines',
    target_ip: '192.168.50.11',
    attacker_ip: '192.168.50.22',
    monitor_ip: '192.168.50.33',
    client_ip: '192.168.50.33',
  });

  assert.equal(updated.config_source, 'ui_override');
  assert.equal(updated.endpoints.target_ip, '192.168.50.11');
  assert.equal(updated.endpoints.target_app_url, 'http://192.168.50.11:18000');
  assert.equal(updated.endpoints.target_agent_url, 'http://192.168.50.11:18080');
  assert.equal(updated.endpoints.attacker_url, 'http://192.168.50.22:19090');
  assert.equal(updated.endpoints.whitelist_ips.includes('192.168.50.33'), true);
  assert.equal(updated.endpoints.whitelist_ips.includes('127.0.0.1'), true);

  // Kiểm tra đọc lại từ file cục bộ
  const reloaded = new LanConfigManager({ monitorPort: 4000, persistPath: tmpFile });
  assert.equal(reloaded.getConfig().config_source, 'runtime_file');
  assert.equal(reloaded.getConfig().endpoints.target_ip, '192.168.50.11');

  // Từ chối IP/URL sai định dạng
  assert.throws(() => manager.update({ target_ip: '300.1.2.3' }));
  assert.throws(() => manager.update({ attacker_url: 'ftp://192.168.50.22:21' }));

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('F1-T1: LanHeartbeatService detects ONLINE/OFFLINE machines and passive telemetry sightings', { timeout: 10000 }, async () => {
  const mockTarget = createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/api/system/health') {
      res.end(JSON.stringify({ status: 'online' }));
      return;
    }
    res.writeHead(404);
    res.end('{}');
  });
  const mockAttacker = createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/health') {
      res.end(JSON.stringify({ status: 'ok', service: 'attacker' }));
      return;
    }
    res.writeHead(404);
    res.end('{}');
  });

  mockTarget.listen(0, '127.0.0.1');
  mockAttacker.listen(0, '127.0.0.1');
  await Promise.all([once(mockTarget, 'listening'), once(mockAttacker, 'listening')]);
  const targetPort = (mockTarget.address() as { port: number }).port;
  const attackerPort = (mockAttacker.address() as { port: number }).port;

  after(async () => {
    mockTarget.closeAllConnections();
    mockAttacker.closeAllConnections();
    await Promise.all([
      new Promise<void>((r) => mockTarget.close(() => r())),
      new Promise<void>((r) => mockAttacker.close(() => r())),
    ]);
  });

  const cfgMgr = new LanConfigManager({ monitorPort: 4000, persistPath: null });
  cfgMgr.update({
    target_ip: '127.0.0.1',
    target_app_url: `http://127.0.0.1:${targetPort}`,
    target_agent_url: 'http://127.0.0.1:1',
    attacker_ip: '127.0.0.1',
    attacker_url: `http://127.0.0.1:${attackerPort}`,
  });

  const hb = new LanHeartbeatService(cfgMgr, () => 2, undefined, { probeTimeoutMs: 600 });
  hb.recordSighting('target_host_agent');
  hb.recordSighting('attacker_events');

  const snap = await hb.probeAll();
  assert.equal(snap.overall_status, 'ONLINE');
  assert.equal(snap.machines.target.status, 'ONLINE');
  assert.equal(snap.machines.attacker.status, 'ONLINE');
  assert.equal(snap.machines.monitor.status, 'ONLINE');
  assert.equal(
    snap.machines.target.services.find((s) => s.name === 'Host Telemetry Agent')?.status,
    'ONLINE',
  );
  assert.equal(
    snap.machines.attacker.services.find((s) => s.name === 'Attack Event Stream')?.status,
    'ONLINE',
  );

  // Ngắt mockAttacker -> Máy 2 chuyển DEGRADED (do passive sighting vừa có) hoặc OFFLINE nếu tạo hb mới
  mockAttacker.closeAllConnections();
  await new Promise<void>((r) => mockAttacker.close(() => r()));
  const hbFresh = new LanHeartbeatService(cfgMgr, () => 1, undefined, { probeTimeoutMs: 400 });
  const snapDown = await hbFresh.probeAll();
  assert.equal(snapDown.machines.target.status, 'ONLINE');
  assert.equal(snapDown.machines.attacker.status, 'OFFLINE');
  assert.equal(snapDown.overall_status, 'DEGRADED');
});

test('F1-T1: Hub /api/lan/config dynamically switches TargetDefense URL and broadcasts Socket.IO updates', { timeout: 15000 }, async () => {
  const createMockTarget = (initialMaster: boolean) =>
    createServer((req, res) => {
      res.setHeader('Content-Type', 'application/json');
      const flags = {
        l3_master: initialMaster,
        anti_sqli: initialMaster,
        rate_limit: initialMaster,
        input_sanitization: initialMaster,
      };
      if (req.url === '/api/system/health') {
        res.end(JSON.stringify({ status: 'online' }));
        return;
      }
      res.end(JSON.stringify({ flags, current_state: flags }));
    });

  const targetA = createMockTarget(false);
  const targetB = createMockTarget(true);
  targetA.listen(0, '127.0.0.1');
  targetB.listen(0, '127.0.0.1');
  await Promise.all([once(targetA, 'listening'), once(targetB, 'listening')]);
  const portA = (targetA.address() as { port: number }).port;
  const portB = (targetB.address() as { port: number }).port;

  process.env.PORT = '0';
  process.env.HOST = '127.0.0.1';
  process.env.LAN_CONFIG_PATH = 'none';
  process.env.TARGET_APP_URL = `http://127.0.0.1:${portA}`;

  const { server, io } = await import('../src/server');
  if (!server.listening) await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const socket = connect(base, { transports: ['websocket'], autoConnect: false });

  after(async () => {
    socket.disconnect();
    await new Promise<void>((r) => io.close(() => r()));
    targetA.closeAllConnections();
    targetB.closeAllConnections();
    await Promise.all([
      new Promise<void>((r) => targetA.close(() => r())),
      new Promise<void>((r) => targetB.close(() => r())),
    ]);
  });

  const initialP = once(socket, 'INITIAL_STATE');
  socket.connect();
  const [initialState] = await initialP;
  assert.ok(initialState.lan_config);
  assert.ok(initialState.lan_heartbeat);

  // Cập nhật động sang Target B qua PUT /api/lan/config
  const cfgEventP = once(socket, 'LAN_CONFIG_UPDATE');
  const putRes = await fetch(`${base}/api/lan/config`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target_ip: '127.0.0.1',
      target_app_url: `http://127.0.0.1:${portB}`,
      attacker_ip: '192.168.99.66',
      attacker_url: 'http://192.168.99.66:19090',
    }),
  });
  assert.equal(putRes.status, 200);
  const [cfgPayload] = await cfgEventP;
  assert.equal(cfgPayload.lan_config.endpoints.target_app_url, `http://127.0.0.1:${portB}`);
  assert.equal(cfgPayload.nodes.attacker, '192.168.99.66');

  // Kiểm tra TargetDefense đã thực sự trỏ sang Target B (l3_master = true)
  const defRes = await fetch(`${base}/api/defense/status`);
  const defData = (await defRes.json()) as { defense_l3_app: boolean };
  assert.equal(defData.defense_l3_app, true);

  // Kiểm tra POST /api/lan/probe trả snapshot hợp lệ
  const probeRes = await fetch(`${base}/api/lan/probe`, { method: 'POST' });
  assert.equal(probeRes.status, 200);
  const probeData = (await probeRes.json()) as { heartbeat: { machines: { target: { status: string } } } };
  assert.equal(probeData.heartbeat.machines.target.status, 'ONLINE');
});
