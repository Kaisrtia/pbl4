import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, test } from 'node:test';
import { createServer, type Server } from 'node:http';
import { once } from 'node:events';
import { io as connect, type Socket } from 'socket.io-client';
import { DetectionRulesEngine, normalizeHttpInspectText } from '../src/detection-rules';
import { TargetDefense, mergeEnforcement } from '../src/defense';
import type { DetectionRuleHitEvent, ThreeLayerDefenseState } from '@shared/schemas';

const ALL_OFF: ThreeLayerDefenseState = {
  l1_network: false,
  l2_os: false,
  l3_app: false,
  l3_subflags: { anti_sqli: false, rate_limit: false, input_sanitization: false },
  updated_at: new Date().toISOString(),
};

describe('Unit Edge Cases (DetectionRulesEngine & TargetDefense)', () => {
  test('EC-S2-01: Random Source IP Spoofing triggers L1-SYN-001 via synWindowByDst and keeps single-IP flood distinct', () => {
    const engine = new DetectionRulesEngine();
    const hits: DetectionRuleHitEvent[] = [];
    const verdicts: string[] = [];

    for (let i = 1; i <= 30; i += 1) {
      const res = engine.ingestCapturedPacket(
        {
          protocol: 'TCP',
          osi_layer: 4,
          src_ip: `10.0.1.${i}`,
          src_port: 40000 + i,
          dst_ip: '192.168.90.20',
          dst_port: 18000,
          tcp_flags: ['SYN'],
          length_bytes: 60,
        },
        ALL_OFF,
      );
      verdicts.push(res.packet.verdict);
      if (res.rule_hit) hits.push(res.rule_hit);
    }

    for (let i = 0; i < 19; i += 1) assert.equal(verdicts[i], 'OBSERVED');
    for (let i = 19; i < 30; i += 1) assert.equal(verdicts[i], 'FLAGGED');

    assert.equal(hits.length, 1);
    assert.equal(hits[0].rule_id, 'L1-SYN-001');
    assert.equal(hits[0].metadata?.distributed_spoofed_syn, true);
    assert.equal(hits[0].metadata?.dst_syn_count, 20);
    assert.equal(hits[0].metadata?.unique_src_ips, 20);
    assert.equal(engine.getRuleStats().total_hits, 11);
    assert.equal(engine.getRuleStats().suppressed_hits, 10);

    // Reset clears synWindowByDst & synSourcesByDst
    engine.reset();
    for (let i = 1; i <= 19; i += 1) {
      const res = engine.ingestCapturedPacket(
        {
          protocol: 'TCP',
          osi_layer: 4,
          src_ip: `10.0.2.${i}`,
          src_port: 41000 + i,
          dst_ip: '192.168.90.20',
          dst_port: 18000,
          tcp_flags: ['SYN'],
          length_bytes: 60,
        },
        ALL_OFF,
      );
      assert.equal(res.rule_hit, null);
    }

    // Single-IP SYN flood does NOT set distributed_spoofed_syn
    engine.reset();
    let singleIpHit: DetectionRuleHitEvent | null = null;
    for (let i = 1; i <= 25; i += 1) {
      const res = engine.ingestCapturedPacket(
        {
          protocol: 'TCP',
          osi_layer: 4,
          src_ip: '192.168.90.66',
          src_port: 42000 + i,
          dst_ip: '192.168.90.20',
          dst_port: 18000,
          tcp_flags: ['SYN'],
          length_bytes: 60,
        },
        ALL_OFF,
      );
      if (res.rule_hit && !singleIpHit) singleIpHit = res.rule_hit;
    }
    assert.ok(singleIpHit);
    assert.equal(Boolean(singleIpHit.metadata?.distributed_spoofed_syn), false);
  });

  test('EC-S2-01 & EC-S2-02: TargetDefense enables L1+L2 protocol shields without blocking spoofed/whitelist IPs', async () => {
    let l1SyncCalls = 0;
    let l2SyncCalls = 0;
    let l1BlockCalls = 0;
    let l3BlockCalls = 0;

    const mockTarget = createServer(async (req, res) => {
      for await (const _chunk of req) {
        /* drain */
      }
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/defense/blocklist/block') l3BlockCalls += 1;
      res.end(JSON.stringify({ status: 'ok' }));
    });

    const mockAgent = createServer(async (req, res) => {
      let raw = '';
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/defense/l1' && body.enabled === true) {
        l1SyncCalls += 1;
        res.end(JSON.stringify({ success: true, layer: 'l1', enabled: true }));
        return;
      }
      if (req.url === '/api/defense/l2' && body.enabled === true) {
        l2SyncCalls += 1;
        res.end(JSON.stringify({ success: true, layer: 'l2', enabled: true }));
        return;
      }
      if (req.url === '/api/blocklist/block') l1BlockCalls += 1;
      res.end(JSON.stringify({ success: true }));
    });

    mockTarget.listen(0, '127.0.0.1');
    mockAgent.listen(0, '127.0.0.1');
    await Promise.all([once(mockTarget, 'listening'), once(mockAgent, 'listening')]);
    const targetPort = (mockTarget.address() as { port: number }).port;
    const agentPort = (mockAgent.address() as { port: number }).port;

    after(async () => {
      for (const s of [mockTarget, mockAgent]) {
        s.closeAllConnections();
        await new Promise<void>((r) => s.close(() => r()));
      }
    });

    const defense = new TargetDefense(`http://127.0.0.1:${targetPort}`, {
      targetAgentUrl: `http://127.0.0.1:${agentPort}`,
      whitelistIps: ['192.168.90.30'],
    });
    await defense.setAutoMitigation({
      enabled: true,
      auto_block_ip: true,
      auto_enable_shield: true,
    });

    // EC-S2-01: Distributed spoofed SYN
    const spoofedHit: DetectionRuleHitEvent = {
      schema_version: '2.0',
      hit_id: 'hit-ec-s2-01',
      timestamp: new Date().toISOString(),
      rule_id: 'L1-SYN-001',
      rule_name: 'TCP SYN Flood / Backlog Overflow',
      attack_category: 'SYN_FLOOD',
      defense_layer: 'L1_NETWORK',
      osi_layer: 4,
      severity: 'CRITICAL',
      src_ip: '10.0.1.20',
      dst_ip: '192.168.90.20',
      observed_value: '20 SYN / 5s',
      threshold_value: 20,
      mitigation_applied: 'NONE',
      metadata: { distributed_spoofed_syn: true },
    };

    const out1 = await defense.handleRuleHitAutoMitigation(spoofedHit);
    assert.equal(out1.triggered, true);
    assert.equal(out1.blocked_ip, null);
    assert.deepEqual(out1.shields_enabled, ['l1', 'l2']);
    assert.equal(defense.l1Network, true);
    assert.equal(defense.l2Os, true);
    assert.equal(l1BlockCalls, 0);
    assert.equal(l3BlockCalls, 0);
    assert.equal(spoofedHit.mitigation_applied, 'SHIELD_BLOCKED');

    // EC-S2-02: Whitelist IP Spoofing (Monitor IP 192.168.90.30)
    defense.setLayer('l1', false);
    defense.setLayer('l2', false);
    const wlHit: DetectionRuleHitEvent = {
      ...spoofedHit,
      hit_id: 'hit-ec-s2-02',
      src_ip: '192.168.90.30',
      mitigation_applied: 'NONE',
      metadata: { whitelist_spoof_suspected: true },
    };

    const out2 = await defense.handleRuleHitAutoMitigation(wlHit);
    assert.equal(out2.triggered, true);
    assert.equal(out2.blocked_ip, null);
    assert.deepEqual(out2.shields_enabled, ['l1', 'l2']);
    assert.equal(defense.isIpBlocked('192.168.90.30'), false);
    assert.equal(defense.l1Network, true);
    assert.equal(defense.l2Os, true);
    assert.equal(l1SyncCalls, 2);
    assert.equal(l2SyncCalls, 2);
    assert.equal(l1BlockCalls, 0);
    assert.equal(l3BlockCalls, 0);
    assert.equal(wlHit.mitigation_applied, 'SHIELD_BLOCKED');
    assert.equal(wlHit.metadata?.whitelist_spoof_suspected, true);
    assert.equal(wlHit.metadata?.ip_block_skipped_reason, 'whitelist_protected');
  });

  test('EC-S2-03: Boundary & Handshake Noise (7 SYN < EWMA floor 8, 30 SYN+ACK, expired 5s window) -> 0 False Positives', () => {
    const engine = new DetectionRulesEngine();
    const t0 = Date.now();

    // 1) 7 gói TCP SYN thuần (< sàn EWMA 8 và < ngưỡng 20) -> 0 alert
    for (let i = 0; i < 7; i += 1) {
      const res = engine.ingestCapturedPacket(
        {
          protocol: 'TCP',
          src_ip: '192.168.90.50',
          dst_ip: '192.168.90.20',
          dst_port: 18000,
          tcp_flags: ['SYN'],
          timestamp: new Date(t0 + i * 50).toISOString(),
        },
        ALL_OFF,
      );
      assert.equal(res.rule_hit, null, `SYN #${i + 1} (< 8) must NOT trigger`);
      assert.equal(res.packet.verdict, 'OBSERVED');
    }

    // 2) 30 gói SYN+ACK hợp lệ -> 0 alert
    for (let i = 0; i < 30; i += 1) {
      const res = engine.ingestCapturedPacket(
        {
          protocol: 'TCP',
          src_ip: '192.168.90.50',
          dst_ip: '192.168.90.20',
          dst_port: 18000,
          tcp_flags: ['SYN', 'ACK'],
          timestamp: new Date(t0 + 400 + i * 10).toISOString(),
        },
        ALL_OFF,
      );
      assert.equal(res.rule_hit, null, `SYN+ACK #${i + 1} must NOT trigger`);
      assert.equal(res.packet.verdict, 'OBSERVED');
    }

    // 3) 7 gói SYN tiếp theo sau khi cửa sổ 5s đã hết hạn (t0 + 6500ms) -> 0 alert
    for (let i = 0; i < 7; i += 1) {
      const res = engine.ingestCapturedPacket(
        {
          protocol: 'TCP',
          src_ip: '192.168.90.50',
          dst_ip: '192.168.90.20',
          dst_port: 18000,
          tcp_flags: ['SYN'],
          timestamp: new Date(t0 + 6500 + i * 50).toISOString(),
        },
        ALL_OFF,
      );
      assert.equal(res.rule_hit, null, `Post-window SYN #${i + 1} must NOT trigger`);
    }

    assert.equal(engine.getRuleStats().total_hits, 0);
  });

  test('EC-SQLI-01: normalizeHttpInspectText & DetectionRulesEngine catch URL-encoded, comment-obfuscated, and malformed %ZZ SQLi without crashing', () => {
    assert.equal(normalizeHttpInspectText('%27%20OR%201%3D1--'), "' OR 1=1--");
    assert.equal(normalizeHttpInspectText('UNION/**/SELECT * FROM users'), 'UNION SELECT * FROM users');
    assert.equal(normalizeHttpInspectText('%ZZ%27%20OR%201%3D1--'), "%ZZ' OR 1=1--");

    const engine = new DetectionRulesEngine();

    // Packet capture: URL-encoded SQLi
    const pkt1 = engine.ingestCapturedPacket(
      {
        protocol: 'HTTP',
        src_ip: '192.168.90.66',
        dst_ip: '192.168.90.20',
        dst_port: 18000,
        http_method: 'GET',
        http_path: '/api/products?q=%27%20OR%201%3D1--',
      },
      ALL_OFF,
    );
    assert.equal(pkt1.rule_hit?.rule_id, 'L7-SQLI-001');
    assert.equal(pkt1.packet.verdict, 'FLAGGED');

    // Packet capture: inline comment + malformed %ZZ
    const pkt2 = engine.ingestCapturedPacket(
      {
        protocol: 'HTTP',
        src_ip: '192.168.90.66',
        dst_ip: '192.168.90.20',
        dst_port: 18000,
        http_method: 'GET',
        http_path: '/api/products?q=%ZZ%20UNION/**/SELECT%20password%20FROM%20users',
      },
      ALL_OFF,
    );
    assert.equal(pkt2.rule_hit?.rule_id, 'L7-SQLI-001');

    // L7 Telemetry without attack_tag/rule_id
    const l7Res = engine.evaluateL7Telemetry(
      {
        timestamp: new Date().toISOString(),
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 200,
        response_time: 12,
        client_ip: '192.168.90.66',
        payload_summary: { body_preview: { username: 'admin%27%20OR%201%3D1--' } },
        is_suspicious: false,
        attack_tag: 'NORMAL',
      },
      ALL_OFF,
      { target: '192.168.90.20', attacker: '192.168.90.66' },
    );
    assert.equal(l7Res.rule_hit?.rule_id, 'L7-SQLI-001');
  });

  test('EC-SQLI-02: mergeEnforcement only upgrades and never downgrades BOTH to L3_APP_BAN', () => {
    assert.equal(mergeEnforcement(undefined, 'L3_APP_BAN'), 'L3_APP_BAN');
    assert.equal(mergeEnforcement('L3_APP_BAN', 'L1_IPTABLES'), 'BOTH');
    assert.equal(mergeEnforcement('L1_IPTABLES', 'L3_APP_BAN'), 'BOTH');
    assert.equal(mergeEnforcement('BOTH', 'L3_APP_BAN'), 'BOTH');
    assert.equal(mergeEnforcement('BOTH', 'L1_IPTABLES'), 'BOTH');
  });
});

describe('E2E Edge Cases Suite (All 14 Cases on Live God-View Hub)', () => {
  let agentL1Enabled = false;
  let agentL2Enabled = false;
  const l1Blocked: string[] = [];
  const l3Blocked: string[] = [];

  let mockTarget: Server;
  let mockAgent: Server;
  let base = '';
  let socket: Socket;
  let ioRef: { close: (cb: () => void) => void };

  before(async () => {
    mockTarget = createServer(async (req, res) => {
      let raw = '';
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/system/reset') {
        l3Blocked.length = 0;
        res.end(
          JSON.stringify({
            status: 'ok',
            reset_summary: {
              defense_flags_reset: {
                l3_master: false,
                anti_sqli: false,
                rate_limit: false,
                input_sanitization: false,
              },
            },
          }),
        );
        return;
      }
      if (req.url === '/api/defense/blocklist/block') {
        if (body.ip && !l3Blocked.includes(body.ip)) l3Blocked.push(body.ip);
        res.end(JSON.stringify({ status: 'success', ip: body.ip }));
        return;
      }
      if (req.url === '/api/defense/blocklist' && req.method === 'DELETE') {
        l3Blocked.length = 0;
        res.end(JSON.stringify({ status: 'success' }));
        return;
      }
      if (req.url === '/api/defense/blocklist' && req.method === 'GET') {
        res.end(JSON.stringify({ blocked_ips: [] }));
        return;
      }
      res.end(
        JSON.stringify({
          status: 'online',
          flags: { l3_master: false, anti_sqli: false, rate_limit: false, input_sanitization: false },
          current_state: { l3_master: false, anti_sqli: false, rate_limit: false, input_sanitization: false },
        }),
      );
    });

    mockAgent = createServer(async (req, res) => {
      let raw = '';
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/defense/l1') {
        agentL1Enabled = Boolean(body.enabled);
        res.end(JSON.stringify({ success: true, layer: 'l1', enabled: agentL1Enabled }));
        return;
      }
      if (req.url === '/api/defense/l2') {
        agentL2Enabled = Boolean(body.enabled);
        res.end(JSON.stringify({ success: true, layer: 'l2', enabled: agentL2Enabled }));
        return;
      }
      if (req.url === '/api/blocklist/block') {
        if (body.ip && !l1Blocked.includes(body.ip)) l1Blocked.push(body.ip);
        res.end(JSON.stringify({ success: true, ip: body.ip }));
        return;
      }
      if (req.url === '/api/blocklist' && req.method === 'DELETE') {
        l1Blocked.length = 0;
        res.end(JSON.stringify({ success: true }));
        return;
      }
      if (req.url === '/api/reset') {
        agentL1Enabled = false;
        agentL2Enabled = false;
        l1Blocked.length = 0;
        res.end(JSON.stringify({ success: true }));
        return;
      }
      res.end(JSON.stringify({ success: true }));
    });

    mockTarget.listen(0, '127.0.0.1');
    mockAgent.listen(0, '127.0.0.1');
    await Promise.all([once(mockTarget, 'listening'), once(mockAgent, 'listening')]);
    const targetPort = (mockTarget.address() as { port: number }).port;
    const agentPort = (mockAgent.address() as { port: number }).port;

    process.env.PORT = '0';
    process.env.HOST = '127.0.0.1';
    process.env.LAN_CONFIG_PATH = 'none';
    process.env.MONITOR_IP = '192.168.90.30';
    process.env.TARGET_IP = '192.168.90.20';
    process.env.ATTACKER_IP = '192.168.90.66';
    process.env.CLIENT_IP = '192.168.90.10';
    process.env.TARGET_APP_URL = `http://127.0.0.1:${targetPort}`;
    process.env.TARGET_AGENT_URL = `http://127.0.0.1:${agentPort}`;
    process.env.ATTACKER_URL = '';

    const { server, io } = await import('../src/server');
    ioRef = io;
    if (!server.listening) await once(server, 'listening');
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    socket = connect(base, { transports: ['websocket'], autoConnect: false });

    const initialP = once(socket, 'INITIAL_STATE');
    socket.connect();
    await initialP;
  });

  beforeEach(async () => {
    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: false, auto_block_ip: true, auto_enable_shield: true }),
    });
    await fetch(`${base}/api/lab/reset`, { method: 'POST' });
    l1Blocked.length = 0;
    l3Blocked.length = 0;
    agentL1Enabled = false;
    agentL2Enabled = false;
  });

  after(async () => {
    socket.disconnect();
    await new Promise<void>((r) => ioRef.close(() => r()));
    for (const s of [mockTarget, mockAgent]) {
      s.closeAllConnections();
      await new Promise<void>((r) => s.close(() => r()));
    }
  });

  test('EC-S2-01 E2E: 30 random-IP SYN packets trigger L1-SYN-001, enable L1+L2 shields, drop subsequent SYNs, and keep Blocklist empty', { timeout: 15000 }, async () => {
    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
    });

    const defenseEventP = once(socket, 'DEFENSE_TOGGLED');
    const spoofedBatch = Array.from({ length: 30 }, (_, i) => ({
      protocol: 'TCP',
      osi_layer: 4,
      src_ip: `10.0.1.${i + 1}`,
      src_port: 45000 + i,
      dst_ip: '192.168.90.20',
      dst_port: 18000,
      tcp_flags: ['SYN'],
      length_bytes: 60,
    }));

    const res = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ packets: spoofedBatch }),
    });
    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      rule_hits_count: number;
      packets: Array<{ verdict: string }>;
      rule_hits: Array<{ rule_id: string; mitigation_applied: string; metadata?: Record<string, unknown> }>;
      packet_stats: { observed_count: number; flagged_count: number; dropped_count: number };
    };

    assert.equal(data.rule_hits_count, 1);
    assert.equal(data.rule_hits[0].rule_id, 'L1-SYN-001');
    assert.equal(data.rule_hits[0].metadata?.distributed_spoofed_syn, true);
    assert.equal(data.rule_hits[0].mitigation_applied, 'SHIELD_BLOCKED');
    assert.equal(agentL1Enabled, true);
    assert.equal(agentL2Enabled, true);

    const [defensePayload] = await defenseEventP;
    assert.equal(defensePayload.defense_l1_network, true);
    assert.equal(defensePayload.defense_l2_os, true);
    assert.deepEqual(l1Blocked, []);
    assert.deepEqual(l3Blocked, []);
    assert.equal(data.packet_stats.observed_count, 19);
    assert.equal(data.packet_stats.flagged_count, 0);
    assert.equal(data.packet_stats.dropped_count, 11);
  });

  test('EC-S2-02 E2E: Whitelist IP Spoofing (src_ip = Monitor IP) never self-blocks SIEM and enables L1+L2 shields', { timeout: 15000 }, async () => {
    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
    });

    const batch = Array.from({ length: 22 }, (_, i) => ({
      protocol: 'TCP',
      osi_layer: 4,
      src_ip: '192.168.90.30', // Monitor IP (Whitelisted!)
      src_mac: 'de:ad:be:ef:00:99',
      src_port: 47000 + i,
      dst_ip: '192.168.90.20',
      dst_port: 18000,
      tcp_flags: ['SYN'],
      length_bytes: 60,
    }));

    const res = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ packets: batch }),
    });
    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      rule_hits: Array<{ rule_id: string; mitigation_applied: string; metadata?: Record<string, unknown> }>;
      packet_stats: { dropped_count: number };
    };

    assert.equal(data.rule_hits.length, 1);
    assert.equal(data.rule_hits[0].rule_id, 'L1-SYN-001');
    assert.equal(data.rule_hits[0].metadata?.whitelist_spoof_suspected, true);
    assert.equal(data.rule_hits[0].mitigation_applied, 'SHIELD_BLOCKED');
    assert.equal(agentL1Enabled, true);
    assert.equal(agentL2Enabled, true);
    assert.equal(l1Blocked.includes('192.168.90.30'), false);
    assert.equal(l3Blocked.includes('192.168.90.30'), false);
    assert.ok(data.packet_stats.dropped_count > 0);
  });

  test('EC-S5-01, EC-S5-02 & EC-S5-03 E2E: Real ARP Reply MAC mismatch triggers MITM, S5 cleanup restores clean ARP, and L1 Static ARP blocks late spoofed telemetry', { timeout: 15000 }, async () => {
    // EC-S5-01: Gói ARP REPLY thật mang src_ip = Target IP nhưng src_mac = MAC giả (không có metadata.spoofed, src_ip != attacker)
    const arpRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: '192.168.90.20',
        src_mac: 'aa:bb:cc:dd:ee:99',
        dst_ip: '192.168.90.10',
        length_bytes: 42,
      }),
    });
    assert.equal(arpRes.status, 200);
    const arpData = (await arpRes.json()) as {
      rule_hits: Array<{ rule_id: string; metadata?: Record<string, unknown> }>;
    };
    assert.equal(arpData.rule_hits.length, 1);
    assert.equal(arpData.rule_hits[0].rule_id, 'L1-ARP-001');
    assert.equal(arpData.rule_hits[0].metadata?.arp_mac_mismatch, true);

    const netAfterPoison = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
      network_state: { mitm_active: boolean; arp_table: Array<{ ip: string; spoofed: boolean; mac: string }> };
    };
    assert.equal(netAfterPoison.network_state.mitm_active, true);
    const targetRow = netAfterPoison.network_state.arp_table.find((e) => e.ip === '192.168.90.20');
    assert.equal(targetRow?.spoofed, true);
    assert.equal(targetRow?.mac, 'aa:bb:cc:dd:ee:99');

    // EC-S5-02: Gửi sự kiện S5 kết thúc với cleanup_pending: false -> tự gỡ MITM & khôi phục bảng ARP sạch
    const stopRes = await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        schema_version: '1.0',
        event_id: 'ec-s5-02-stop-1',
        run_id: 'run-s5-cleanup',
        scenario: 'S5',
        event_type: 'RUN_STATE',
        source_node: 'ATTACKER',
        execution_mode: 'real',
        timestamp: new Date().toISOString(),
        source_ip: '192.168.90.66',
        target_ip: '192.168.90.20',
        payload: { state: 'STOPPED', cleanup_pending: false },
      }),
    });
    assert.equal(stopRes.status, 200);
    const netAfterStop = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
      network_state: { mitm_active: boolean; arp_table: Array<{ ip: string; spoofed: boolean }> };
    };
    assert.equal(netAfterStop.network_state.mitm_active, false);
    assert.ok(netAfterStop.network_state.arp_table.every((e) => e.spoofed === false));

    // EC-S5-03: Bật Khiên L1 (Static ARP) rồi bắn gói ARP giả + host telemetry spoofed đến trễ
    await fetch(`${base}/api/defense/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l1', enabled: true }),
    });

    const latePktRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: '192.168.90.20',
        src_mac: 'aa:bb:cc:dd:ee:88',
        dst_ip: '192.168.90.10',
        length_bytes: 42,
      }),
    });
    const latePktData = (await latePktRes.json()) as {
      packets: Array<{ verdict: string }>;
      rule_hits: Array<{ rule_id: string; mitigation_applied: string }>;
    };
    assert.equal(latePktData.packets[0].verdict, 'DROPPED');
    assert.equal(latePktData.rule_hits[0].rule_id, 'L1-ARP-001');
    assert.equal(latePktData.rule_hits[0].mitigation_applied, 'SHIELD_BLOCKED');

    await fetch(`${base}/api/telemetry/host`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        node: 'target-server',
        metrics: { open_fds: 42, max_fds: 1024 },
        arp_table: [
          {
            ip: '192.168.90.20',
            mac: 'aa:bb:cc:dd:ee:88',
            expected_mac: '02:42:ac:14:00:14',
            iface: 'eth0',
            role: 'TARGET_SERVER',
            spoofed: true,
            updated_at: new Date().toISOString(),
          },
        ],
      }),
    });
    const netProtected = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
      network_state: { mitm_active: boolean; arp_table: Array<{ ip: string; spoofed: boolean }> };
    };
    assert.equal(netProtected.network_state.mitm_active, false);
    assert.ok(netProtected.network_state.arp_table.every((e) => e.spoofed === false));
  });

  test('EC-S3-01, EC-S3-02 & EC-S3-03 E2E: S3 suppresses SSH false-positive, guards FD boundary (max_fds=0/EMFILE), and isolates client host telemetry', { timeout: 15000 }, async () => {
    // EC-S3-01: S3 RUNNING qua SSH :22 không kích hoạt nhầm L1-SSH-001
    const s3Res = await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        schema_version: '1.0',
        event_id: 'ec-s3-01-run',
        run_id: 'run-s3-only',
        scenario: 'S3',
        event_type: 'RUN_STATE',
        source_node: 'ATTACKER',
        execution_mode: 'real',
        timestamp: new Date().toISOString(),
        source_ip: '192.168.90.66',
        target_ip: '192.168.90.20',
        payload: { state: 'RUNNING' },
      }),
    });
    assert.equal(s3Res.status, 200);
    const s3Json = (await s3Res.json()) as { rule_hit: { rule_id: string } | null };
    assert.equal(s3Json.rule_hit?.rule_id, 'L2-FD-001');

    const sshPktRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'SSH',
        src_ip: '192.168.90.66',
        dst_ip: '192.168.90.20',
        dst_port: 22,
        length_bytes: 96,
      }),
    });
    const sshPktData = (await sshPktRes.json()) as { rule_hits: Array<{ rule_id: string }> };
    assert.equal(sshPktData.rule_hits.length, 0, 'S3 SSH traffic must not trigger L1-SSH-001');

    // EC-S3-02 (L2 OFF): max_fds = 0, open_fds = 1500, hit_emfile = true -> không NaN, status = EXHAUSTED
    const fdOffRes = await fetch(`${base}/api/telemetry/host`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        node: 'target-server',
        metrics: { open_fds: 1500, max_fds: 0, hit_emfile: true },
      }),
    });
    const fdOffData = (await fdOffRes.json()) as {
      os_l7_state: { fd_metrics: { open_fds: number; max_fds: number; status: string } };
      rule_hits: Array<{ rule_id: string; mitigation_applied: string }>;
    };
    assert.equal(Number.isNaN(fdOffData.os_l7_state.fd_metrics.open_fds), false);
    assert.equal(fdOffData.os_l7_state.fd_metrics.max_fds, 1024);
    assert.equal(fdOffData.os_l7_state.fd_metrics.open_fds, 1024);
    assert.equal(fdOffData.os_l7_state.fd_metrics.status, 'EXHAUSTED');
    assert.equal(fdOffData.rule_hits.some((h) => h.rule_id === 'L2-FD-001' && h.mitigation_applied === 'NONE'), true);

    // EC-S3-03: Client gửi host telemetry open_fds = 18 không được ghi đè Target open_fds (đang là 1024)
    const clientRes = await fetch(`${base}/api/telemetry/host`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        node: 'client',
        metrics: { open_fds: 18, max_fds: 1024, tcp_established: 2 },
      }),
    });
    const clientData = (await clientRes.json()) as {
      metrics_updated: boolean;
      os_l7_state: { fd_metrics: { open_fds: number } };
    };
    assert.equal(clientData.metrics_updated, false);
    assert.equal(clientData.os_l7_state.fd_metrics.open_fds, 1024);

    // EC-S3-02 (L2 ON): bật L2 rồi gửi max_fds = 0, open_fds = 1500, hit_emfile = true -> ép trần 512 / <= 180 + SHIELD_BLOCKED
    await fetch(`${base}/api/defense/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l2', enabled: true }),
    });
    // Đợi/reset cooldown không cần vì ta kiểm tra trực tiếp trạng thái fd_metrics và hit mới trên fresh engine sau reset
    const fdOnRes = await fetch(`${base}/api/telemetry/host`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        node: 'target-server',
        metrics: { open_fds: 1500, max_fds: 0, hit_emfile: true },
      }),
    });
    const fdOnData = (await fdOnRes.json()) as {
      os_l7_state: { fd_metrics: { open_fds: number; max_fds: number; status: string } };
    };
    assert.equal(fdOnData.os_l7_state.fd_metrics.max_fds, 512);
    assert.ok(fdOnData.os_l7_state.fd_metrics.open_fds <= 180);
  });

  test('EC-S1-01 & EC-S1-02 E2E: S1 right after S3 is not swallowed by grace window, and L2-only shield blocks S1 cleanly', { timeout: 15000 }, async () => {
    // EC-S1-01: Kết thúc S3, sau đó ngay lập tức (< 1s) chạy S1 và gửi gói SSH cổng 22 -> nổ L1-SSH-001 kịp thời
    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        schema_version: '1.0',
        event_id: 'ec-s1-01-s3-stop',
        run_id: 'run-s3-before-s1',
        scenario: 'S3',
        event_type: 'RUN_STATE',
        source_node: 'ATTACKER',
        execution_mode: 'real',
        timestamp: new Date().toISOString(),
        source_ip: '192.168.90.66',
        target_ip: '192.168.90.20',
        payload: { state: 'COMPLETED' },
      }),
    });

    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        schema_version: '1.0',
        event_id: 'ec-s1-01-s1-start',
        run_id: 'run-s1-immediate',
        scenario: 'S1',
        event_type: 'RUN_STATE',
        source_node: 'ATTACKER',
        execution_mode: 'real',
        timestamp: new Date().toISOString(),
        source_ip: '192.168.90.66',
        target_ip: '192.168.90.20',
        payload: { state: 'RUNNING' },
      }),
    });

    const sshPktRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'SSH',
        src_ip: '192.168.90.66',
        dst_ip: '192.168.90.20',
        dst_port: 22,
        length_bytes: 96,
      }),
    });
    const sshPktData = (await sshPktRes.json()) as { rule_hits: Array<{ rule_id: string }> };
    assert.equal(sshPktData.rule_hits.length, 1);
    assert.equal(sshPktData.rule_hits[0].rule_id, 'L1-SSH-001');

    // EC-S1-02: Reset lab, tắt L1, chỉ bật L2 -> S1 trả SHIELD_BLOCKED và KHÔNG spawn ssh_chain vào pstree
    await fetch(`${base}/api/lab/reset`, { method: 'POST' });
    await fetch(`${base}/api/defense/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l2', enabled: true }),
    });

    const s1BlockedRes = await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        schema_version: '1.0',
        event_id: 'ec-s1-02-l2-blocked',
        run_id: 'run-s1-l2-shield',
        scenario: 'S1',
        event_type: 'RUN_STATE',
        source_node: 'ATTACKER',
        execution_mode: 'real',
        timestamp: new Date().toISOString(),
        source_ip: '192.168.90.66',
        target_ip: '192.168.90.20',
        payload: { state: 'COMPLETED' },
      }),
    });
    const s1BlockedData = (await s1BlockedRes.json()) as {
      rule_hit: { rule_id: string; defense_layer: string; mitigation_applied: string };
    };
    assert.equal(s1BlockedData.rule_hit.rule_id, 'L1-SSH-001');
    assert.equal(s1BlockedData.rule_hit.defense_layer, 'L2_OS');
    assert.equal(s1BlockedData.rule_hit.mitigation_applied, 'SHIELD_BLOCKED');

    const osRes = await fetch(`${base}/api/telemetry/os`);
    const osData = (await osRes.json()) as {
      os_l7_state: { reverse_shell: { active: boolean }; suspicious_processes: string[] };
    };
    assert.equal(osData.os_l7_state.reverse_shell.active, false);
    assert.deepEqual(osData.os_l7_state.suspicious_processes, []);
  });

  test('EC-SQLI-02, EC-DOS-01 & EC-DOS-02 E2E: Single 401 no false-positive, BOTH never downgrades, 403 Heavy DoS blocked cleanly, and Auto-Mitigation OFF->ON clears cooldown', { timeout: 15000 }, async () => {
    // EC-SQLI-02 (1): 1 login sai thường 401 -> 0 rule hit, 0 alert
    const badLoginRes = await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: '192.168.90.10',
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 401,
        response_time: 10,
        payload_summary: { body_preview: { username: 'alice' } },
        is_suspicious: false,
        attack_tag: 'NORMAL',
      }),
    });
    const badLoginData = (await badLoginRes.json()) as { rule_hit: unknown };
    assert.equal(badLoginData.rule_hit, null);
    const osAfter401 = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
      os_l7_state: { l7_counters: { sqli_count: number; brute_force_count: number } };
    };
    assert.equal(osAfter401.os_l7_state.l7_counters.sqli_count, 0);
    assert.equal(osAfter401.os_l7_state.l7_counters.brute_force_count, 0);

    // EC-SQLI-02 (2): Chặn IP mức BOTH rồi đồng bộ log SQLi có l7_ip_ban: true -> giữ nguyên BOTH (không hạ xuống L3_APP_BAN)
    await fetch(`${base}/api/defense/blocklist/block`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: '192.168.90.66', enforcement: 'BOTH', reason: 'Manual BOTH block' }),
    });
    await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: '192.168.90.66',
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 403,
        response_time: 5,
        attack_tag: 'SQL_INJECTION',
        defense_action: 'blocked',
        is_suspicious: true,
        metadata: { l7_ip_ban: true },
      }),
    });
    const blData = (await (await fetch(`${base}/api/defense/blocklist`)).json()) as {
      blocklist: Array<{ ip: string; enforcement: string }>;
    };
    const entry = blData.blocklist.find((e) => e.ip === '192.168.90.66');
    assert.equal(entry?.enforcement, 'BOTH');

    // EC-DOS-01: Heavy CPU DoS bị chặn bởi HTTP 403 (blocked) -> blocked=true, không cộng +45 FD, map vào Kill Chain stage 5
    await fetch(`${base}/api/lab/reset`, { method: 'POST' });
    await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: '192.168.90.66',
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=90000',
        status_code: 403,
        response_time: 3,
        attack_tag: 'HEAVY_DOS',
        defense_action: 'blocked',
        is_suspicious: true,
      }),
    });
    const osDos = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
      os_l7_state: { fd_metrics: { open_fds: number }; l7_alerts: Array<{ category: string; blocked: boolean }> };
    };
    assert.equal(osDos.os_l7_state.fd_metrics.open_fds, 42, 'Blocked 403 Heavy DoS must not add +45 open_fds');
    assert.equal(osDos.os_l7_state.l7_alerts[0]?.category, 'HEAVY_DOS');
    assert.equal(osDos.os_l7_state.l7_alerts[0]?.blocked, true);

    const kcDos = (await (await fetch(`${base}/api/killchain/status`)).json()) as {
      kill_chain: { stages: Array<{ stage: number; state: string; last_tag?: string }> };
    };
    const stage5 = kcDos.kill_chain.stages.find((s) => s.stage === 5);
    assert.equal(stage5?.state, 'BLOCKED');
    assert.equal(stage5?.last_tag, 'HEAVY_DOS');

    // EC-DOS-02: Bắn 6 req Heavy DoS khi Auto-Mitigation TẮT (rơi vào Adaptive Cooldown) -> Bật Auto-Mitigation ON -> req #7 chặn ngay lập tức
    await fetch(`${base}/api/lab/reset`, { method: 'POST' });
    for (let i = 0; i < 6; i += 1) {
      await fetch(`${base}/api/telemetry`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_ip: '192.168.90.88',
          method: 'GET',
          endpoint: '/api/reports/analytics?iterations=80000',
          status_code: 200,
          response_time: 210,
          attack_tag: 'HEAVY_DOS',
          is_suspicious: true,
        }),
      });
    }
    assert.equal(l1Blocked.includes('192.168.90.88'), false);

    // Bật Auto-Mitigation ON -> phải clearCooldowns() ngay lập tức
    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
    });

    const req7Res = await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: '192.168.90.88',
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=80000',
        status_code: 200,
        response_time: 210,
        attack_tag: 'HEAVY_DOS',
        is_suspicious: true,
      }),
    });
    const req7Data = (await req7Res.json()) as { rule_hit: { rule_id: string; mitigation_applied: string } | null };
    assert.ok(req7Data.rule_hit, 'Request #7 right after enabling Auto-Mitigation must not be swallowed by old cooldown');
    assert.equal(req7Data.rule_hit?.rule_id, 'L7-DOS-001');
    assert.equal(req7Data.rule_hit?.mitigation_applied, 'AUTO_BLOCKED');
    assert.equal(l1Blocked.includes('192.168.90.88'), true);
    assert.equal(l3Blocked.includes('192.168.90.88'), true);
  });

  test('Regression [CRITICAL-1]: EC-S5-01 with Auto-Mitigation ON enables L1 Static ARP shield, NEVER blocks Target IP (192.168.90.20), and NEVER pushes Target IP into /api/incidents', { timeout: 15000 }, async () => {
    await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
    });

    // 1) Gói ARP REPLY giả mạo IP Target Server (192.168.90.20) với MAC lệch
    const arpRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: '192.168.90.20',
        src_mac: 'aa:bb:cc:dd:ee:99',
        dst_ip: '192.168.90.10',
        length_bytes: 42,
      }),
    });
    assert.equal(arpRes.status, 200);
    const arpData = (await arpRes.json()) as {
      rule_hits: Array<{ rule_id: string; mitigation_applied: string; metadata?: Record<string, unknown> }>;
    };
    assert.equal(arpData.rule_hits.length, 1);
    assert.equal(arpData.rule_hits[0].rule_id, 'L1-ARP-001');
    assert.equal(arpData.rule_hits[0].mitigation_applied, 'SHIELD_BLOCKED');
    assert.equal(arpData.rule_hits[0].metadata?.mitigation_strategy, 'STATIC_ARP_SHIELD_L1');
    assert.equal(arpData.rule_hits[0].metadata?.ip_block_skipped_reason, 'arp_spoofed_victim_ip');

    // Khiên L1 đã bật, nhưng Target Server IP TUYỆT ĐỐI không bị chặn
    assert.equal(agentL1Enabled, true);
    assert.equal(l1Blocked.includes('192.168.90.20'), false);
    assert.equal(l3Blocked.includes('192.168.90.20'), false);
    const blData = (await (await fetch(`${base}/api/defense/blocklist`)).json()) as {
      blocklist: Array<{ ip: string }>;
    };
    assert.equal(blData.blocklist.some((e) => e.ip === '192.168.90.20'), false);

    // 2) Kể cả khi có thêm tín hiệu lớp L3 mang IP 192.168.90.20, Target IP vẫn không được đẩy vào /api/incidents từ ARP mismatch
    await fetch(`${base}/api/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_ip: '192.168.90.20',
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 200,
        response_time: 10,
        attack_tag: 'SQL_INJECTION',
        is_suspicious: true,
      }),
    });
    const incData = (await (await fetch(`${base}/api/incidents`)).json()) as {
      count: number;
      incidents: Array<{ source_ip: string }>;
    };
    assert.equal(
      incData.incidents.some((i) => i.source_ip === '192.168.90.20'),
      false,
      'Spoofed victim Target IP must not be pushed into MultiLayerCorrelationEngine from ARP MAC mismatch',
    );
  });

  test('Regression [CRITICAL-1 & MEDIUM-2]: Legitimate attacker ARP REPLY with matching expected_mac produces 0 FP, and syncBlockedIpFromTarget preserves BOTH & permanent expires_at', async () => {
    const engine = new DetectionRulesEngine();
    const res = engine.ingestCapturedPacket(
      {
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: '192.168.90.66',
        src_mac: '02:42:ac:14:00:42',
        dst_ip: '192.168.90.20',
        length_bytes: 42,
      },
      ALL_OFF,
      { attacker: '192.168.90.66', target: '192.168.90.20' },
      { expectedMacByIp: { '192.168.90.66': '02:42:ac:14:00:42' } },
    );
    assert.equal(res.rule_hit, null, 'Legitimate attacker ARP matching expected_mac must not false-positive');
    assert.equal(res.packet.verdict, 'OBSERVED');

    const td = new TargetDefense('http://127.0.0.1:1');
    await td.blockIp({
      ip: '192.168.90.71',
      reason: 'Permanent BOTH ban',
      source: 'MANUAL_ADMIN',
      enforcement: 'BOTH',
      duration_ms: null,
    });
    const expiredSync = td.syncBlockedIpFromTarget({
      ip: '192.168.90.71',
      expires_at: new Date(Date.now() - 10_000).toISOString(),
    });
    assert.equal(expiredSync.changed, false);
    assert.equal(td.isIpBlocked('192.168.90.71'), true, 'Expired L3 sync must not delete BOTH blocklist entry');

    const futureIso = new Date(Date.now() + 60_000).toISOString();
    td.syncBlockedIpFromTarget({
      ip: '192.168.90.71',
      expires_at: futureIso,
      is_poll_sync: true,
    });
    const entry = td.getAutoMitigationState().active_blocklist.find((e) => e.ip === '192.168.90.71');
    assert.equal(entry?.enforcement, 'BOTH');
    assert.equal(entry?.expires_at, null, 'Permanent BOTH entry must keep expires_at === null');
  });

  test('Regression [ARP-FP-DOCKER-LAN]: Legitimate kernel ARP REPLY from attacker with random real NIC MAC must NOT trigger L1-ARP-001 or MITM, and host arp_neighbors updates real baseline MACs', { timeout: 15000 }, async () => {
    // 1) Gói ARP REPLY bình thường từ Attacker (MAC thật ngẫu nhiên kiểu Docker/LAN != 02:42:ac:14:00:42)
    const realAttackerMac = '22:ee:a6:26:e7:4f';
    const realTargetMac = 'a2:77:4d:f4:5c:c8';
    const realClientMac = '2e:4f:57:14:24:ee';

    const arpRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: '192.168.90.66',
        src_mac: realAttackerMac,
        dst_ip: '192.168.90.20',
        dst_mac: realTargetMac,
        length_bytes: 42,
        verdict: 'OBSERVED',
      }),
    });
    assert.equal(arpRes.status, 200);
    const arpData = (await arpRes.json()) as {
      packets: Array<{ verdict: string; matched_rule_id: string | null }>;
      rule_hits: Array<{ rule_id: string }>;
    };
    assert.equal(arpData.rule_hits.length, 0, 'Normal kernel ARP REPLY from attacker must produce 0 rule hits');
    assert.equal(arpData.packets[0].verdict, 'OBSERVED');
    assert.equal(arpData.packets[0].matched_rule_id, null);

    const netAfterSelfArp = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
      network_state: {
        mitm_active: boolean;
        arp_table: Array<{ ip: string; mac: string; expected_mac: string; spoofed: boolean }>;
      };
    };
    assert.equal(netAfterSelfArp.network_state.mitm_active, false, 'Normal attacker ARP REPLY must NOT enable MITM');
    const hackerRow = netAfterSelfArp.network_state.arp_table.find((e) => e.ip === '192.168.90.66');
    assert.equal(hackerRow?.spoofed, false);
    assert.equal(hackerRow?.mac, realAttackerMac);
    assert.equal(hackerRow?.expected_mac, realAttackerMac);

    // 2) Host telemetry gửi arp_neighbors chứa MAC thật của Client và Target -> cập nhật baseline mà không bật spoof
    await fetch(`${base}/api/telemetry/host`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        node: 'client',
        metrics: { open_fds: 12, max_fds: 1024 },
        arp_neighbors: [{ ip: '192.168.90.20', mac: realTargetMac, iface: 'eth0', role: 'TARGET_SERVER' }],
      }),
    });
    await fetch(`${base}/api/telemetry/host`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        node: 'target-server',
        metrics: { open_fds: 30, max_fds: 1024 },
        arp_neighbors: [{ ip: '192.168.90.10', mac: realClientMac, iface: 'eth0', role: 'CLIENT' }],
      }),
    });

    const netAfterNeighbors = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
      network_state: {
        mitm_active: boolean;
        arp_table: Array<{ ip: string; mac: string; expected_mac: string; spoofed: boolean }>;
      };
    };
    assert.equal(netAfterNeighbors.network_state.mitm_active, false);
    assert.equal(netAfterNeighbors.network_state.arp_table.find((e) => e.ip === '192.168.90.20')?.expected_mac, realTargetMac);
    assert.equal(netAfterNeighbors.network_state.arp_table.find((e) => e.ip === '192.168.90.10')?.expected_mac, realClientMac);

    // 3) Tấn công ARP Spoofing thật giả mạo IP Target bằng MAC của Attacker -> vẫn nổ L1-ARP-001 & bật MITM bình thường
    const spoofRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        protocol: 'ARP',
        osi_layer: 2,
        arp_opcode: 'REPLY',
        src_ip: '192.168.90.20',
        src_mac: realAttackerMac,
        dst_ip: '192.168.90.10',
        length_bytes: 42,
      }),
    });
    const spoofData = (await spoofRes.json()) as {
      rule_hits: Array<{ rule_id: string; metadata?: Record<string, unknown> }>;
    };
    assert.equal(spoofData.rule_hits.length, 1);
    assert.equal(spoofData.rule_hits[0].rule_id, 'L1-ARP-001');
    assert.equal(spoofData.rule_hits[0].metadata?.arp_mac_mismatch, true);

    const netAfterSpoof = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
      network_state: {
        mitm_active: boolean;
        arp_table: Array<{ ip: string; mac: string; expected_mac: string; spoofed: boolean }>;
      };
    };
    assert.equal(netAfterSpoof.network_state.mitm_active, true);
    const targetRow = netAfterSpoof.network_state.arp_table.find((e) => e.ip === '192.168.90.20');
    assert.equal(targetRow?.spoofed, true);
    assert.equal(targetRow?.mac, realAttackerMac);
    assert.equal(targetRow?.expected_mac, realTargetMac);
  });
});
