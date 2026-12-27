import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { createServer, type Server } from 'node:http';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { io as connect, type Socket } from 'socket.io-client';
import { TargetDefense } from '../src/defense';

test('BF-01: TargetDefense coalesces concurrent AUTO_RULE blockIp calls for the same IP', async () => {
  let l3BlockCalls = 0;
  let l1BlockCalls = 0;

  const mockTarget = createServer(async (req, res) => {
    for await (const _chunk of req) {
      /* drain */
    }
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/api/defense/blocklist/block') {
      l3BlockCalls += 1;
      await new Promise((r) => setTimeout(r, 50));
      res.end(JSON.stringify({ status: 'success' }));
      return;
    }
    res.end(JSON.stringify({ status: 'online' }));
  });

  const mockAgent = createServer(async (req, res) => {
    for await (const _chunk of req) {
      /* drain */
    }
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/api/blocklist/block') {
      l1BlockCalls += 1;
      await new Promise((r) => setTimeout(r, 50));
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

  after(async () => {
    for (const s of [mockTarget, mockAgent]) {
      s.closeAllConnections();
      await new Promise<void>((r) => s.close(() => r()));
    }
  });

  const defense = new TargetDefense(`http://127.0.0.1:${targetPort}`, {
    targetAgentUrl: `http://127.0.0.1:${agentPort}`,
  });

  const [r1, r2, r3] = await Promise.all([
    defense.blockIp({
      ip: '192.168.90.66',
      reason: 'Burst 1',
      source: 'AUTO_RULE',
      enforcement: 'BOTH',
      rule_id: 'L1-SYN-001',
    }),
    defense.blockIp({
      ip: '192.168.90.66',
      reason: 'Burst 2',
      source: 'AUTO_RULE',
      enforcement: 'BOTH',
      rule_id: 'L1-SYN-001',
    }),
    defense.blockIp({
      ip: '192.168.90.66',
      reason: 'Burst 3',
      source: 'AUTO_RULE',
      enforcement: 'BOTH',
      rule_id: 'L1-SYN-001',
    }),
  ]);

  assert.equal(l3BlockCalls, 1, 'Concurrent AUTO_RULE blockIp must coalesce L3 fetch calls');
  assert.equal(l1BlockCalls, 1, 'Concurrent AUTO_RULE blockIp must coalesce L1 fetch calls');
  assert.equal(r1.l1_synced, true);
  assert.equal(r2.l3_synced, true);
  assert.equal(r3.entry.ip, '192.168.90.66');
  assert.equal(defense.isIpBlocked('192.168.90.66'), true);
});

describe('BF-01 & BF-02: Server ingestion synchronization and reset ghost-data guard', () => {
  let agentL1Enabled = false;
  const l1Blocked: string[] = [];
  const l3Blocked: string[] = [];
  let targetResetDelayMs = 0;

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
        if (targetResetDelayMs > 0) {
          await new Promise((r) => setTimeout(r, targetResetDelayMs));
        }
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
        await new Promise((r) => setTimeout(r, 60));
        if (body.ip && !l3Blocked.includes(body.ip)) l3Blocked.push(body.ip);
        res.end(JSON.stringify({ status: 'success', ip: body.ip }));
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
        await new Promise((r) => setTimeout(r, 60));
        agentL1Enabled = Boolean(body.enabled);
        res.end(JSON.stringify({ success: true, layer: 'l1', enabled: agentL1Enabled }));
        return;
      }
      if (req.url === '/api/blocklist/block') {
        await new Promise((r) => setTimeout(r, 60));
        if (body.ip && !l1Blocked.includes(body.ip)) l1Blocked.push(body.ip);
        res.end(JSON.stringify({ success: true, ip: body.ip }));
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

  after(async () => {
    socket.disconnect();
    await new Promise<void>((r) => ioRef.close(() => r()));
    for (const s of [mockTarget, mockAgent]) {
      s.closeAllConnections();
      await new Promise<void>((r) => s.close(() => r()));
    }
  });

  test('BF-01: POST /api/telemetry/packets awaits Auto-Mitigation and upgrades batch packet verdicts & stats synchronously', { timeout: 15000 }, async () => {
    // Bật Auto-Mitigation trong khi Khiên L1 vẫn đang TẮT
    const armRes = await fetch(`${base}/api/defense/auto-mitigation`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
    });
    assert.equal(armRes.status, 200);

    const pktEventP = once(socket, 'PACKET_CAPTURE_UPDATE');

    // Bắn 1 batch 25 gói TCP SYN thuần từ cùng IP Attacker -> gói thứ 20 chạm ngưỡng L1-SYN-001
    const synBatch = Array.from({ length: 25 }, (_, i) => ({
      protocol: 'TCP',
      osi_layer: 4,
      src_ip: '192.168.90.66',
      src_port: 41000 + i,
      dst_ip: '192.168.90.20',
      dst_port: 18000,
      tcp_flags: ['SYN'],
      length_bytes: 60,
    }));

    const postRes = await fetch(`${base}/api/telemetry/packets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ packets: synBatch }),
    });
    assert.equal(postRes.status, 200);

    const data = (await postRes.json()) as {
      ingested_count: number;
      rule_hits_count: number;
      packets: Array<{ packet_id: string; verdict: string; blocked_by_layer: string | null }>;
      rule_hits: Array<{ rule_id: string; packet_id: string | null; mitigation_applied: string }>;
      packet_stats: { dropped_count: number; flagged_count: number; observed_count: number };
    };

    // Ngay trong response HTTP 200 (không cần sleep/poll), Auto-Mitigation phải đã chạy xong hoàn toàn
    assert.equal(data.ingested_count, 25);
    assert.equal(data.rule_hits_count, 1);
    assert.equal(data.rule_hits[0].rule_id, 'L1-SYN-001');
    assert.equal(data.rule_hits[0].mitigation_applied, 'AUTO_BLOCKED');
    assert.equal(agentL1Enabled, true, 'Defense Agent L1 shield must be enabled before HTTP response returns');
    assert.equal(l1Blocked.includes('192.168.90.66'), true);
    assert.equal(l3Blocked.includes('192.168.90.66'), true);

    // Tìm đúng gói kích hoạt rule (gói #8 qua EWMA surge hoặc <= #20 qua ngưỡng cứng)
    // Mọi gói từ gói kích hoạt trở đi trong cùng batch đều phải được nâng cấp lên DROPPED đồng bộ với packet_stats
    const triggerIdx = data.packets.findIndex((p) => p.packet_id === data.rule_hits[0].packet_id);
    assert.ok(triggerIdx >= 0 && triggerIdx <= 19, `Expected trigger packet within first 20 packets, got index ${triggerIdx}`);
    const expectedDropped = 25 - triggerIdx;

    for (let i = 0; i < triggerIdx; i++) {
      assert.equal(data.packets[i].verdict, 'OBSERVED', `Packet #${i + 1} before trigger should remain OBSERVED`);
    }
    for (let i = triggerIdx; i < 25; i++) {
      assert.equal(data.packets[i].verdict, 'DROPPED', `Packet #${i + 1} at/after trigger must be DROPPED`);
    }
    assert.equal(data.packet_stats.dropped_count, expectedDropped);
    assert.equal(data.packet_stats.flagged_count, 0);
    assert.equal(data.packet_stats.observed_count, triggerIdx);

    // Socket event PACKET_CAPTURE_UPDATE cũng phải nhận được danh sách gói tin đã nâng verdict DROPPED
    const [pktPayload] = await pktEventP;
    assert.equal(pktPayload.packet_stats.dropped_count, expectedDropped);
    assert.equal(pktPayload.packets[triggerIdx].verdict, 'DROPPED');
    assert.equal(pktPayload.packets[24].verdict, 'DROPPED');

    // Biểu đồ SYN thật cũng phản ánh đúng số gói SYN bị drop
    const netRes = await fetch(`${base}/api/telemetry/network`);
    const netData = (await netRes.json()) as {
      network_state: { syn_pps: number; syn_dropped_total: number };
    };
    assert.equal(netData.network_state.syn_pps, 25);
    assert.equal(netData.network_state.syn_dropped_total, expectedDropped);
  });

  test('BF-02: Ingest endpoints ignore ghost data and emit no socket events while Reset Lab is running', { timeout: 15000 }, async () => {
    targetResetDelayMs = 220;

    const leakedEvents: string[] = [];
    const watchedEvents = [
      'GOD_VIEW_UPDATE',
      'ATTACK_EVENT',
      'PACKET_CAPTURE_UPDATE',
      'NETWORK_STATE_UPDATE',
      'OS_L7_STATE_UPDATE',
    ];
    const listeners = watchedEvents.map((ev) => {
      const fn = () => leakedEvents.push(ev);
      socket.on(ev, fn);
      return [ev, fn] as const;
    });

    try {
      const resetPromise = fetch(`${base}/api/lab/reset`, { method: 'POST' });
      // Chờ ngắn để đảm bảo performFullLabReset đã bật isResettingLab = true và đang chờ mockTarget
      await new Promise((r) => setTimeout(r, 40));

      const [telRes, atkRes, pktRes, hostRes] = await Promise.all([
        fetch(`${base}/api/telemetry`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            client_ip: '192.168.90.66',
            method: 'POST',
            endpoint: '/api/login',
            status_code: 200,
            attack_tag: 'SQL_INJECTION',
            is_suspicious: true,
          }),
        }),
        fetch(`${base}/api/events/attack`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            schema_version: '1.0',
            event_id: 'bf02-ghost-event-1',
            run_id: 'bf02-run-1',
            scenario: 'S2',
            event_type: 'RUN_STATE',
            timestamp: new Date().toISOString(),
            source_ip: '192.168.90.66',
            target_ip: '192.168.90.20',
            payload: { state: 'RUNNING' },
          }),
        }),
        fetch(`${base}/api/telemetry/packets`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            packets: [
              {
                protocol: 'TCP',
                osi_layer: 4,
                src_ip: '192.168.90.66',
                src_port: 44001,
                dst_ip: '192.168.90.20',
                dst_port: 18000,
                tcp_flags: ['SYN'],
                length_bytes: 60,
              },
            ],
          }),
        }),
        fetch(`${base}/api/telemetry/host`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            node: 'target-server',
            metrics: { open_fds: 900, max_fds: 1024, tcp_syn_recv: 120 },
          }),
        }),
      ]);

      for (const [label, res] of [
        ['/api/telemetry', telRes],
        ['/api/events/attack', atkRes],
        ['/api/telemetry/packets', pktRes],
        ['/api/telemetry/host', hostRes],
      ] as const) {
        assert.equal(res.status, 200, `${label} must return HTTP 200 during reset`);
        const json = (await res.json()) as { success: boolean; ignored_during_reset?: boolean };
        assert.equal(json.success, true);
        assert.equal(json.ignored_during_reset, true, `${label} must report ignored_during_reset: true`);
      }

      const resetRes = await resetPromise;
      assert.equal(resetRes.status, 200);
      await new Promise((r) => setTimeout(r, 40));

      assert.deepEqual(leakedEvents, [], 'No telemetry/attack/packet/host socket events may leak during Reset Lab');

      const [histRes, eventsRes, osRes] = await Promise.all([
        fetch(`${base}/api/telemetry/history`),
        fetch(`${base}/api/events/attack`),
        fetch(`${base}/api/telemetry/os`),
      ]);
      const hist = (await histRes.json()) as { count: number };
      const events = (await eventsRes.json()) as { count: number };
      const osData = (await osRes.json()) as { os_l7_state: { fd_metrics: { open_fds: number } } };
      assert.equal(hist.count, 0);
      assert.equal(events.count, 0);
      assert.equal(osData.os_l7_state.fd_metrics.open_fds, 42);
    } finally {
      targetResetDelayMs = 0;
      for (const [ev, fn] of listeners) {
        socket.off(ev, fn);
      }
    }
  });
});

test('BF-03: Frontend analytics 30s timeline counts attacks from a single source (RULE_HIT_UPDATE only)', () => {
  const appJsPath = path.resolve(__dirname, '../../frontend/app.js');
  const source = readFileSync(appJsPath, 'utf8');

  // Loại bỏ dòng khai báo hàm `function recordAnalyticsTrafficEvent(...)` và đếm tất cả lời gọi thực tế
  const callMatches = source.match(/(?<!function\s+)recordAnalyticsTrafficEvent\s*\(/g) || [];
  assert.equal(
    callMatches.length,
    1,
    `Expected exactly 1 call site for recordAnalyticsTrafficEvent (inside handleRuleHitUpdate), found ${callMatches.length}`,
  );

  // Xác nhận lời gọi duy nhất nằm trong handleRuleHitUpdate
  const handleRuleHitStart = source.indexOf('function handleRuleHitUpdate(');
  const nextFunctionStart = source.indexOf('\nfunction ', handleRuleHitStart + 1);
  const handleRuleHitBody = source.slice(handleRuleHitStart, nextFunctionStart);
  assert.match(handleRuleHitBody, /recordAnalyticsTrafficEvent\s*\(\s*true\s*,/);
});

test('BF-04: resetTargetAndLayers calls both /api/v1/mix/stop and /api/runs/stop-all with Bearer token', async () => {
  const expectedToken = 'super-secret-lab-token-2026';
  const calls: Array<{ url: string; auth: string | undefined }> = [];
  let mixStopStatus = 200;

  const mockTarget = createServer(async (req, res) => {
    for await (const _chunk of req) {
      /* drain */
    }
    res.setHeader('Content-Type', 'application/json');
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
  });

  const mockAttacker = createServer(async (req, res) => {
    for await (const _chunk of req) {
      /* drain */
    }
    calls.push({ url: req.url || '', auth: req.headers.authorization });
    res.setHeader('Content-Type', 'application/json');
    if (req.headers.authorization !== `Bearer ${expectedToken}`) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: 'Invalid API token' }));
      return;
    }
    if (req.url === '/api/v1/mix/stop') {
      res.statusCode = mixStopStatus;
      res.end(JSON.stringify(mixStopStatus === 200 ? { stopped: true } : { error: 'Not implemented' }));
      return;
    }
    if (req.url === '/api/runs/stop-all') {
      res.end(JSON.stringify({ stopped: true }));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Unknown endpoint' }));
  });

  mockTarget.listen(0, '127.0.0.1');
  mockAttacker.listen(0, '127.0.0.1');
  await Promise.all([once(mockTarget, 'listening'), once(mockAttacker, 'listening')]);
  const targetPort = (mockTarget.address() as { port: number }).port;
  const attackerPort = (mockAttacker.address() as { port: number }).port;

  const prevEnvToken = process.env.ATTACKER_API_TOKEN;
  after(async () => {
    if (prevEnvToken === undefined) delete process.env.ATTACKER_API_TOKEN;
    else process.env.ATTACKER_API_TOKEN = prevEnvToken;
    for (const s of [mockTarget, mockAttacker]) {
      s.closeAllConnections();
      await new Promise<void>((r) => s.close(() => r()));
    }
  });

  // 1) Có ATTACKER_API_TOKEN qua env -> gọi song song cả /api/v1/mix/stop và /api/runs/stop-all kèm Bearer token
  process.env.ATTACKER_API_TOKEN = expectedToken;
  const defenseWithToken = new TargetDefense(`http://127.0.0.1:${targetPort}`, {
    attackerUrl: `http://127.0.0.1:${attackerPort}`,
  });
  const res1 = await defenseWithToken.resetTargetAndLayers();
  assert.equal(res1.attacker_reset, true);
  assert.equal(res1.attacker_mix_stopped, true);
  assert.equal(res1.attacker_runs_stopped, true);
  const calledUrls = calls.map((c) => c.url).sort();
  assert.deepEqual(calledUrls, ['/api/runs/stop-all', '/api/v1/mix/stop']);
  assert.ok(calls.every((c) => c.auth === `Bearer ${expectedToken}`));

  // 2) Tương thích ngược nếu Attacker cũ chưa có /api/v1/mix/stop (404) nhưng /api/runs/stop-all vẫn 200
  calls.length = 0;
  mixStopStatus = 404;
  const res2 = await defenseWithToken.resetTargetAndLayers();
  assert.equal(res2.attacker_reset, true);
  assert.equal(res2.attacker_mix_stopped, false);
  assert.equal(res2.attacker_runs_stopped, true);

  // 3) Không có token trong khi Attacker bắt buộc Bearer -> bị 401 -> attacker_reset === false
  calls.length = 0;
  mixStopStatus = 200;
  const defenseWithoutToken = new TargetDefense(`http://127.0.0.1:${targetPort}`, {
    attackerUrl: `http://127.0.0.1:${attackerPort}`,
    attackerApiToken: '',
  });
  const res3 = await defenseWithoutToken.resetTargetAndLayers();
  assert.equal(res3.attacker_reset, false);
  assert.equal(res3.attacker_mix_stopped, false);
  assert.equal(res3.attacker_runs_stopped, false);
  assert.ok(calls.every((c) => c.auth === undefined));
});
