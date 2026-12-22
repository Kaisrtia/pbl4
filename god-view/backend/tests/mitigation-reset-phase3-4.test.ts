import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { io as connect } from 'socket.io-client';

test('F3-T1 & F4-T1: Auto-Mitigation, Manual IP Blocklist (L1+L3 sync + Whitelist), and 3-Machine 1-Touch Reset', { timeout: 15000 }, async () => {
  const l3Blocked: string[] = [];
  const l1Blocked: string[] = [];
  let agentResetCalled = false;
  let agentL1Enabled = false;
  let agentL2Enabled = false;
  let attackerStopAllCalled = false;
  let targetResetCalled = false;

  // Mock Máy 1 Target App (F3-T3 endpoints)
  const mockTarget = createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : {};
    res.setHeader('Content-Type', 'application/json');

    if (req.url === '/api/defense/blocklist/block') {
      if (body.ip && !l3Blocked.includes(body.ip)) l3Blocked.push(body.ip);
      res.end(JSON.stringify({ status: 'success', ip: body.ip }));
      return;
    }
    if (req.url === '/api/defense/blocklist/unblock') {
      const idx = l3Blocked.indexOf(body.ip);
      if (idx >= 0) l3Blocked.splice(idx, 1);
      res.end(JSON.stringify({ status: 'success', removed: idx >= 0 }));
      return;
    }
    if (req.url === '/api/defense/blocklist' && req.method === 'DELETE') {
      l3Blocked.length = 0;
      res.end(JSON.stringify({ status: 'success', cleared: true }));
      return;
    }
    if (req.url === '/api/system/reset') {
      targetResetCalled = true;
      l3Blocked.length = 0;
      res.end(
        JSON.stringify({
          status: 'success',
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
    res.end(
      JSON.stringify({
        status: 'online',
        flags: { l3_master: true, anti_sqli: true, rate_limit: true, input_sanitization: true },
        current_state: { l3_master: true, anti_sqli: true, rate_limit: true, input_sanitization: true },
      }),
    );
  });

  // Mock Máy 1 Defense Agent (TV2 iptables API)
  const mockAgent = createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : {};
    res.setHeader('Content-Type', 'application/json');

    if (req.url === '/api/blocklist/block') {
      if (body.ip && !l1Blocked.includes(body.ip)) l1Blocked.push(body.ip);
      res.end(JSON.stringify({ success: true, ip: body.ip }));
      return;
    }
    if (req.url === '/api/blocklist/unblock') {
      const idx = l1Blocked.indexOf(body.ip);
      if (idx >= 0) l1Blocked.splice(idx, 1);
      res.end(JSON.stringify({ success: true }));
      return;
    }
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
    if (req.url === '/api/reset') {
      agentResetCalled = true;
      agentL1Enabled = false;
      agentL2Enabled = false;
      l1Blocked.length = 0;
      res.end(JSON.stringify({ success: true }));
      return;
    }
    res.end(JSON.stringify({ status: 'ok' }));
  });

  // Mock Máy 2 Attacker Controller
  const mockAttacker = createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/api/runs/stop-all') {
      attackerStopAllCalled = true;
      res.end(JSON.stringify({ success: true, stopped: true }));
      return;
    }
    res.end(JSON.stringify({ status: 'ok', service: 'attacker' }));
  });

  mockTarget.listen(0, '127.0.0.1');
  mockAgent.listen(0, '127.0.0.1');
  mockAttacker.listen(0, '127.0.0.1');
  await Promise.all([
    once(mockTarget, 'listening'),
    once(mockAgent, 'listening'),
    once(mockAttacker, 'listening'),
  ]);

  const targetPort = (mockTarget.address() as { port: number }).port;
  const agentPort = (mockAgent.address() as { port: number }).port;
  const attackerPort = (mockAttacker.address() as { port: number }).port;

  process.env.PORT = '0';
  process.env.HOST = '127.0.0.1';
  process.env.LAN_CONFIG_PATH = 'none';
  process.env.MONITOR_IP = '192.168.77.30';
  process.env.TARGET_APP_URL = `http://127.0.0.1:${targetPort}`;
  process.env.TARGET_AGENT_URL = `http://127.0.0.1:${agentPort}`;
  process.env.ATTACKER_URL = `http://127.0.0.1:${attackerPort}`;

  const { server, io } = await import('../src/server');
  if (!server.listening) await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const socket = connect(base, { transports: ['websocket'], autoConnect: false });

  after(async () => {
    socket.disconnect();
    await new Promise<void>((r) => io.close(() => r()));
    for (const s of [mockTarget, mockAgent, mockAttacker]) {
      s.closeAllConnections();
      await new Promise<void>((r) => s.close(() => r()));
    }
  });

  const initialP = once(socket, 'INITIAL_STATE');
  socket.connect();
  const [initialState] = await initialP;
  assert.ok(initialState.auto_mitigation);
  assert.equal(initialState.auto_mitigation.enabled, false);

  // 1) Whitelist protection: cannot manually block Monitor IP
  const wlRes = await fetch(`${base}/api/defense/blocklist/block`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip: '192.168.77.30', reason: 'Accidental self-block' }),
  });
  assert.equal(wlRes.status, 400);

  // 2) Manual IP Block syncs to BOTH L1 (Defense Agent) and L3 (Target App)
  const manualRes = await fetch(`${base}/api/defense/blocklist/block`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ip: '192.168.77.66',
      enforcement: 'BOTH',
      reason: 'Manual admin block',
    }),
  });
  assert.equal(manualRes.status, 200);
  const manualData = (await manualRes.json()) as {
    entry: { ip: string; source: string };
    l1_synced: boolean;
    l3_synced: boolean;
  };
  assert.equal(manualData.entry.source, 'MANUAL_ADMIN');
  assert.equal(manualData.l1_synced, true);
  assert.equal(manualData.l3_synced, true);
  assert.equal(l1Blocked.includes('192.168.77.66'), true);
  assert.equal(l3Blocked.includes('192.168.77.66'), true);

  // 3) Manual IP Unblock removes from BOTH L1 and L3
  const unblockRes = await fetch(`${base}/api/defense/blocklist/unblock`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip: '192.168.77.66' }),
  });
  assert.equal(unblockRes.status, 200);
  assert.equal(l1Blocked.includes('192.168.77.66'), false);
  assert.equal(l3Blocked.includes('192.168.77.66'), false);

  // 4) Enable AUTO-MITIGATION -> incoming spoofed ARP packet triggers AUTO_RULE block + L1 shield
  const armRes = await fetch(`${base}/api/defense/auto-mitigation`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
  });
  assert.equal(armRes.status, 200);

  const autoUpdateP = once(socket, 'AUTO_MITIGATION_UPDATE');
  const pktRes = await fetch(`${base}/api/telemetry/packets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      protocol: 'ARP',
      src_ip: '192.168.77.99',
      dst_ip: '192.168.77.20',
      arp_opcode: 'REPLY',
      src_mac: 'aa:bb:cc:dd:ee:99',
      length_bytes: 42,
      metadata: { spoofed: true },
    }),
  });
  assert.equal(pktRes.status, 200);
  const [autoPayload] = await autoUpdateP;
  const autoEntry = autoPayload.auto_mitigation.active_blocklist.find(
    (e: { ip: string }) => e.ip === '192.168.77.99',
  );
  assert.ok(autoEntry);
  assert.equal(autoEntry.source, 'AUTO_RULE');
  assert.equal(autoEntry.rule_id, 'L1-ARP-001');
  assert.equal(agentL1Enabled, true);
  assert.equal(l1Blocked.includes('192.168.77.99'), true);
  assert.equal(l3Blocked.includes('192.168.77.99'), true);

  // 4b) F4-ALL: Direct L2 toggle syncs to Defense Agent (:18080)
  const l2Res = await fetch(`${base}/api/defense/toggle`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ layer: 'l2', enabled: true }),
  });
  assert.equal(l2Res.status, 200);
  assert.equal(((await l2Res.json()) as { agent_synced: boolean }).agent_synced, true);
  assert.equal(agentL2Enabled, true);

  // 5) F4-T1: 3-Machine 1-Touch Lab Reset clears blocklist, packets, rule hits & calls all 3 machines
  const resetRes = await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  assert.equal(resetRes.status, 200);
  const resetData = (await resetRes.json()) as { reset_summary: { within_3s_sla: boolean } };
  assert.equal(resetData.reset_summary.within_3s_sla, true);
  assert.equal(targetResetCalled, true);
  assert.equal(agentResetCalled, true);
  assert.equal(attackerStopAllCalled, true);

  const blAfter = (await (await fetch(`${base}/api/defense/blocklist`)).json()) as { count: number };
  assert.equal(blAfter.count, 0);
  const hitsAfter = (await (await fetch(`${base}/api/rules/hits`)).json()) as { count: number };
  assert.equal(hitsAfter.count, 0);
});
