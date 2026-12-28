import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';

test('God-View Hub handles S1 (SSH), S2 (ARP Spoof), S3 (App DDoS), rules, auto-mitigation, correlation, and 1-touch reset', { timeout: 15000 }, async () => {
  let l3Master = false;
  const blockedIps = new Set<string>();
  let resetCalled = 0;

  const mockTarget = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : {};
    if (req.url === '/api/system/health') {
      res.end(JSON.stringify({ status: 'online' }));
      return;
    }
    if (req.url === '/api/defense/status') {
      res.end(JSON.stringify({ flags: { l3_master: l3Master, rate_limit: l3Master, auto_block: false } }));
      return;
    }
    if (req.url === '/api/defense/set') {
      if (typeof body.l3_master === 'boolean') l3Master = body.l3_master;
      res.end(JSON.stringify({ current_state: { l3_master: l3Master, rate_limit: l3Master } }));
      return;
    }
    if (req.url === '/api/defense/toggle') {
      l3Master = !l3Master;
      res.end(JSON.stringify({ current_state: { l3_master: l3Master, rate_limit: l3Master } }));
      return;
    }
    if (req.url === '/api/defense/blocklist' && req.method === 'GET') {
      res.end(JSON.stringify({ blocked_ips: [...blockedIps].map(ip => ({ ip, mode: 'AUTO', reason: 'test' })) }));
      return;
    }
    if (req.url === '/api/defense/blocklist/block') {
      if (body.ip) blockedIps.add(body.ip);
      res.end(JSON.stringify({ status: 'success' }));
      return;
    }
    if (req.url === '/api/defense/blocklist/unblock') {
      if (body.ip) blockedIps.delete(body.ip);
      res.end(JSON.stringify({ status: 'success' }));
      return;
    }
    if (req.url === '/api/defense/blocklist' && req.method === 'DELETE') {
      blockedIps.clear();
      res.end(JSON.stringify({ status: 'success' }));
      return;
    }
    if (req.url === '/api/system/reset') {
      resetCalled += 1;
      l3Master = false;
      blockedIps.clear();
      res.end(JSON.stringify({ status: 'success', reset_summary: { defense_flags_reset: { l3_master: false, rate_limit: false } } }));
      return;
    }
    res.writeHead(404);
    res.end('{}');
  });

  mockTarget.listen(0, '127.0.0.1');
  await once(mockTarget, 'listening');
  const targetPort = (mockTarget.address() as { port: number }).port;

  process.env.PORT = '0';
  process.env.HOST = '127.0.0.1';
  process.env.LAN_CONFIG_PATH = 'none';
  process.env.TARGET_APP_URL = `http://127.0.0.1:${targetPort}`;

  const { server, io } = await import('../src/server');
  if (!server.listening) await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

  after(async () => {
    await new Promise<void>((r) => io.close(() => r()));
    mockTarget.closeAllConnections();
    await new Promise<void>((r) => mockTarget.close(() => r()));
  });

  // 1. Rules catalog has exactly 3 rules: L1-ARP-001, L1-SSH-001, L7-DOS-001
  const rulesRes = await fetch(`${base}/api/rules`);
  assert.equal(rulesRes.status, 200);
  const rulesBody = (await rulesRes.json()) as { rules: Array<{ rule_id: string }> };
  assert.deepEqual(rulesBody.rules.map((r) => r.rule_id), ['L1-ARP-001', 'L1-SSH-001', 'L7-DOS-001']);

  // Removed endpoints return 404
  assert.equal((await fetch(`${base}/api/edge-cases`)).status, 404);
  assert.equal((await fetch(`${base}/api/mix/status`)).status, 404);
  assert.equal((await fetch(`${base}/api/killchain/status`)).status, 404);

  // 2. S1 SSH event activates SSH session in OS state and triggers L1-SSH-001
  const s1Res = await fetch(`${base}/api/events/attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      schema_version: '1.0',
      event_id: 'ev-s1-1',
      run_id: '11111111-1111-1111-1111-111111111111',
      timestamp: new Date().toISOString(),
      source_node: 'ATTACKER',
      source_ip: '192.168.10.66',
      target_ip: '192.168.10.20',
      scenario: 'S1',
      event_type: 'RUN_STATE',
      execution_mode: 'real',
      payload: { state: 'RUNNING' },
    }),
  });
  assert.equal(s1Res.status, 200);
  const s1Data = (await s1Res.json()) as { rule_hit: { rule_id: string } };
  assert.equal(s1Data.rule_hit.rule_id, 'L1-SSH-001');

  const osAfterS1 = (await (await fetch(`${base}/api/telemetry/os`)).json()) as { os_l7_state: { reverse_shell: { active: boolean } } };
  assert.equal(osAfterS1.os_l7_state.reverse_shell.active, true);

  // 3. First clean ARP REPLY learns real MAC (no false positive against DEFAULT_MACS), then spoofed MAC triggers L1-ARP-001
  const cfg = (await (await fetch(`${base}/api/config`)).json()) as { nodes: { target: string; client: string; attacker: string } };
  const cleanArp = await fetch(`${base}/api/telemetry/packets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      protocol: 'ARP',
      osi_layer: 2,
      arp_opcode: 'REPLY',
      src_ip: cfg.nodes.target,
      src_mac: '2a:ae:39:2a:bf:97',
      dst_ip: cfg.nodes.client,
    }),
  });
  assert.equal(cleanArp.status, 200);
  const cleanArpData = (await cleanArp.json()) as { rule_hits: Array<{ rule_id: string }> };
  assert.equal(cleanArpData.rule_hits.length, 0);

  const s2Pkt = await fetch(`${base}/api/telemetry/packets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      protocol: 'ARP',
      osi_layer: 2,
      arp_opcode: 'REPLY',
      src_ip: cfg.nodes.target,
      src_mac: 'aa:bb:cc:dd:ee:99',
      dst_ip: cfg.nodes.client,
    }),
  });
  assert.equal(s2Pkt.status, 200);
  const s2Data = (await s2Pkt.json()) as { rule_hits: Array<{ rule_id: string }> };
  assert.equal(s2Data.rule_hits[0]?.rule_id, 'L1-ARP-001');

  const netAfterS2 = (await (await fetch(`${base}/api/telemetry/network`)).json()) as { network_state: { mitm_active: boolean } };
  assert.equal(netAfterS2.network_state.mitm_active, true);

  // 4. S3 App-layer DDoS telemetry triggers L7-DOS-001 + multi-layer correlation incident with S1
  const s3Tel = await fetch(`${base}/api/telemetry`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_ip: '192.168.10.66',
      method: 'GET',
      endpoint: '/api/reports/analytics?iterations=80000',
      status_code: 200,
      response_time: 120,
      payload_summary: { query: { iterations: 80000 } },
      attack_tag: 'HEAVY_DOS',
      is_suspicious: true,
    }),
  });
  assert.equal(s3Tel.status, 200);
  const s3Data = (await s3Tel.json()) as { rule_hit: { rule_id: string } };
  assert.equal(s3Data.rule_hit.rule_id, 'L7-DOS-001');

  const incRes = (await (await fetch(`${base}/api/incidents`)).json()) as { count: number; incidents: Array<{ source_ip: string; layers: string[] }> };
  assert.equal(incRes.count, 1);
  assert.equal(incRes.incidents[0].source_ip, '192.168.10.66');
  assert.deepEqual(incRes.incidents[0].layers, ['L2_OS', 'L3_APP']);

  // 5. Auto-Mitigation blocks attacker IP on next S3 hit and enables L3 shield
  await fetch(`${base}/api/defense/auto-mitigation`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled: true, auto_block_ip: true, auto_enable_shield: true }),
  });
  await fetch(`${base}/api/telemetry`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_ip: '192.168.10.66',
      method: 'GET',
      endpoint: '/api/reports/analytics?iterations=90000',
      status_code: 200,
      response_time: 150,
      payload_summary: { query: { iterations: 90000 } },
      attack_tag: 'HEAVY_DOS',
      is_suspicious: true,
    }),
  });
  const bl = (await (await fetch(`${base}/api/defense/blocklist`)).json()) as { count: number; blocklist: Array<{ ip: string }> };
  assert.equal(bl.count, 1);
  assert.equal(bl.blocklist[0].ip, '192.168.10.66');
  assert.equal(l3Master, true);

  // 5b. Legitimate ARP REPLY from an already-blocked IP must NOT false-positive as L1-ARP-001
  const blockedIpArpRes = await fetch(`${base}/api/telemetry/packets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      protocol: 'ARP',
      osi_layer: 2,
      arp_opcode: 'REPLY',
      src_ip: '192.168.10.66',
      src_mac: '52:54:00:50:00:20',
      dst_ip: cfg.nodes.target,
    }),
  });
  assert.equal(blockedIpArpRes.status, 200);
  const blockedIpArpData = (await blockedIpArpRes.json()) as { rule_hits: Array<{ rule_id: string }> };
  assert.equal(blockedIpArpData.rule_hits.length, 0);

  // 6. 1-Touch Lab Reset restores clean state across layers
  const resetRes = await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  assert.equal(resetRes.status, 200);
  const resetBody = (await resetRes.json()) as { reset_summary: { within_3s_sla: boolean }; network_state: { mitm_active: boolean }; os_l7_state: { reverse_shell: { active: boolean } } };
  assert.equal(resetBody.reset_summary.within_3s_sla, true);
  assert.equal(resetBody.network_state.mitm_active, false);
  assert.equal(resetBody.os_l7_state.reverse_shell.active, false);
  assert.ok(resetCalled >= 1);
});
