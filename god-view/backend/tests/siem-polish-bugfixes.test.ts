import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { DetectionRulesEngine } from '../src/detection-rules';
import { TargetDefense } from '../src/defense';
import type { ThreeLayerDefenseState } from '@shared/schemas';

const ALL_OFF: ThreeLayerDefenseState = {
  l1_network: false,
  l2_os: false,
  l3_app: false,
  l3_subflags: { anti_sqli: false, rate_limit: false, input_sanitization: false },
  updated_at: new Date().toISOString(),
};

test('DetectionRulesEngine: Sliding Window L7-DOS-001 & Adaptive Cooldown deduplicates bursts while preserving exact hit counts', () => {
  const engine = new DetectionRulesEngine();

  // 1) Bắn 15 request Heavy CPU DoS liên tiếp -> chỉ emit 1 cảnh báo tức thì (chống bão Auto-Mitigation)
  // nhưng vẫn ghi nhận đủ 15 total_hits & 14 suppressed_hits
  let emittedHits = 0;
  for (let i = 0; i < 15; i++) {
    const res = engine.evaluateL7Telemetry(
      {
        timestamp: new Date().toISOString(),
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=50000',
        status_code: 200,
        response_time: 120,
        client_ip: '192.168.1.202',
        payload_summary: { query: { iterations: 50000 } },
        is_suspicious: true,
        attack_tag: 'HEAVY_DOS',
        defense_action: 'none',
        rule_id: 'L7-DOS-001',
      },
      ALL_OFF,
      { target: '192.168.1.101', attacker: '192.168.1.202' },
    );
    if (res.rule_hit) emittedHits += 1;
  }

  assert.equal(emittedHits, 1);
  const stats = engine.getRuleStats();
  assert.equal(stats.total_hits, 15);
  assert.equal(stats.by_rule['L7-DOS-001'], 15);
  assert.equal(stats.suppressed_hits, 14);
  assert.equal(stats.unmitigated_by_layer.L3_APP, 15);

  // 2) Sliding Window tự phát hiện burst >= 5 req/5s trên /api/reports/analytics ngay cả khi không gắn sẵn rule_id/tag
  engine.reset();
  let detectedAtIndex = -1;
  for (let i = 0; i < 6; i++) {
    const res = engine.evaluateL7Telemetry(
      {
        timestamp: new Date().toISOString(),
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=1000',
        status_code: 200,
        response_time: 25,
        client_ip: '192.168.1.205',
        payload_summary: {},
        is_suspicious: false,
        attack_tag: 'NORMAL',
        defense_action: 'none',
      },
      ALL_OFF,
      { target: '192.168.1.101', attacker: '192.168.1.205' },
    );
    if (res.rule_hit?.rule_id === 'L7-DOS-001' && detectedAtIndex === -1) {
      detectedAtIndex = i;
    }
  }
  assert.equal(detectedAtIndex, 4, 'Sliding window must trigger L7-DOS-001 on the 5th request in 5s');
});

test('TargetDefense: Blocklist expiry pruning, Target unblock reconciliation, no false hit_count increment, and reaction latency measurement', async () => {
  let remoteBlocklist: Array<{
    ip: string;
    mode: string;
    reason: string;
    rule_id: string;
    expires_at: string | null;
    violation_count: number;
  }> = [
    {
      ip: '192.168.88.55',
      mode: 'AUTO',
      reason: 'Target L7 auto-ban',
      rule_id: 'L7-SQLI-001',
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      violation_count: 3,
    },
  ];

  const mockTarget = createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/api/defense/blocklist' && req.method === 'GET') {
      res.end(JSON.stringify({ blocked_ips: remoteBlocklist }));
      return;
    }
    if (req.url === '/api/defense/blocklist/block') {
      res.end(JSON.stringify({ status: 'success' }));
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
  mockTarget.listen(0, '127.0.0.1');
  await once(mockTarget, 'listening');
  const targetPort = (mockTarget.address() as { port: number }).port;

  after(async () => {
    mockTarget.closeAllConnections();
    await new Promise<void>((r) => mockTarget.close(() => r()));
  });

  const defense = new TargetDefense(`http://127.0.0.1:${targetPort}`, {
    whitelistIps: ['192.168.88.10'],
  });

  // 1) Đồng bộ từ Target lần 1 -> changed = true, hit_count = 3
  const firstSync = await defense.syncBlocklistFromTarget();
  assert.equal(firstSync, true);
  let autoState = defense.getAutoMitigationState();
  assert.equal(autoState.active_blocklist.length, 1);
  assert.equal(autoState.active_blocklist[0].hit_count, 3);

  // 2) Đồng bộ lại với dữ liệu không đổi -> changed = false và KHÔNG tự cộng hit_count ảo
  const secondSync = await defense.syncBlocklistFromTarget();
  assert.equal(secondSync, false);
  autoState = defense.getAutoMitigationState();
  assert.equal(autoState.active_blocklist[0].hit_count, 3);

  // 3) Target gỡ chặn / hết hạn IP -> God-View tự gỡ entry L3_APP_BAN tương ứng
  remoteBlocklist = [];
  const thirdSync = await defense.syncBlocklistFromTarget();
  assert.equal(thirdSync, true);
  assert.equal(defense.getAutoMitigationState().active_blocklist.length, 0);

  // 4) Local expires_at tự hết hạn sau duration_ms
  await defense.blockIp({
    ip: '192.168.88.66',
    reason: 'Short TTL ban',
    source: 'MANUAL_ADMIN',
    enforcement: 'L3_APP_BAN',
    duration_ms: 40,
  });
  assert.equal(defense.getAutoMitigationState().active_blocklist.length, 1);
  await new Promise((r) => setTimeout(r, 70));
  assert.equal(defense.getAutoMitigationState().active_blocklist.length, 0);

  // 5) Đo reaction_latency_ms khi Auto-Mitigation kích hoạt
  await defense.setAutoMitigation({ enabled: true, auto_block_ip: true, auto_enable_shield: false });
  const outcome = await defense.handleRuleHitAutoMitigation({
    schema_version: '2.0',
    hit_id: 'hit-test-1',
    timestamp: new Date().toISOString(),
    rule_id: 'L7-SQLI-001',
    rule_name: 'SQL Injection Signature',
    attack_category: 'SQL_INJECTION',
    defense_layer: 'L3_APP',
    osi_layer: 7,
    severity: 'CRITICAL',
    src_ip: '192.168.88.99',
    dst_ip: '192.168.88.20',
    observed_value: "admin' --",
    threshold_value: 1,
    mitigation_applied: 'NONE',
  });
  assert.equal(outcome.triggered, true);
  assert.equal(typeof outcome.reaction_latency_ms, 'number');
  assert.ok((outcome.reaction_latency_ms as number) >= 1);
  const metricsAfter = defense.getAutoMitigationState().metrics;
  assert.equal(metricsAfter.total_auto_actions, 1);
  assert.equal(metricsAfter.auto_blocked_count, 1);
  assert.equal(typeof metricsAfter.avg_reaction_ms, 'number');
});

test('Hub API: S2/S3 respect L1/L2 shields and /api/analytics/summary reports KPIs cleanly across attacks and reset', { timeout: 15000 }, async () => {
  const mockTarget = createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/api/system/reset') {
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
  mockTarget.listen(0, '127.0.0.1');
  await once(mockTarget, 'listening');
  const targetPort = (mockTarget.address() as { port: number }).port;

  process.env.PORT = '0';
  process.env.HOST = '127.0.0.1';
  process.env.LAN_CONFIG_PATH = 'none';
  process.env.TARGET_APP_URL = `http://127.0.0.1:${targetPort}`;
  process.env.TARGET_AGENT_URL = '';
  process.env.ATTACKER_URL = '';

  const { server, io } = await import('../src/server');
  if (!server.listening) await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

  after(async () => {
    await new Promise<void>((r) => io.close(() => r()));
    mockTarget.closeAllConnections();
    await new Promise<void>((r) => mockTarget.close(() => r()));
  });

  // Bật Khiên L1 và L2
  await fetch(`${base}/api/defense/toggle`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ layer: 'l1', enabled: true }),
  });
  await fetch(`${base}/api/defense/toggle`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ layer: 'l2', enabled: true }),
  });

  // Gửi S2 SYN Flood khi L1 đang BẬT -> syn_recv phải bị chặn <= 18 (không nhảy lên 95+)
  const s2Res = await fetch(`${base}/api/events/attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      schema_version: '1.0',
      event_id: 'evt-s2-shielded-1',
      run_id: 'run-s2-shielded',
      timestamp: new Date().toISOString(),
      source_node: 'ATTACKER',
      scenario: 'S2',
      event_type: 'RUN_STATE',
      execution_mode: 'real',
      source_ip: '192.168.1.102',
      target_ip: '192.168.1.101',
      payload: { state: 'RUNNING' },
    }),
  });
  assert.equal(s2Res.status, 200);

  const netRes = await fetch(`${base}/api/telemetry/network`);
  const netData = (await netRes.json()) as { metrics: { syn_recv: number } };
  assert.ok(netData.metrics.syn_recv <= 18, `Expected syn_recv <= 18 under L1 shield, got ${netData.metrics.syn_recv}`);

  // Gửi S3 FD Exhaustion khi L2 đang BẬT -> open_fds phải bị giới hạn <= 180 (không nhảy lên 920)
  const s3Res = await fetch(`${base}/api/events/attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      schema_version: '1.0',
      event_id: 'evt-s3-shielded-1',
      run_id: 'run-s3-shielded',
      timestamp: new Date().toISOString(),
      source_node: 'ATTACKER',
      scenario: 'S3',
      event_type: 'RUN_STATE',
      execution_mode: 'real',
      source_ip: '192.168.1.102',
      target_ip: '192.168.1.101',
      payload: { state: 'RUNNING' },
    }),
  });
  assert.equal(s3Res.status, 200);

  const osRes = await fetch(`${base}/api/telemetry/os`);
  const osData = (await osRes.json()) as { os_l7_state: { fd_metrics: { open_fds: number; max_fds: number } } };
  assert.ok(osData.os_l7_state.fd_metrics.open_fds <= 180);
  assert.equal(osData.os_l7_state.fd_metrics.max_fds, 512);

  // Kiểm tra /api/analytics/summary phản ánh tỷ lệ chặn 100% (vì cả L1 và L2 đều đang bật)
  const analyticsRes = await fetch(`${base}/api/analytics/summary`);
  assert.equal(analyticsRes.status, 200);
  const analyticsData = (await analyticsRes.json()) as {
    kpi: { total_attacks: number; block_rate_pct: number; by_layer: { L1_NETWORK: number; L2_OS: number } };
  };
  assert.ok(analyticsData.kpi.total_attacks >= 2);
  assert.equal(analyticsData.kpi.block_rate_pct, 100);
  assert.ok(analyticsData.kpi.by_layer.L1_NETWORK >= 1);
  assert.ok(analyticsData.kpi.by_layer.L2_OS >= 1);

  // Reset Lab -> KPI phải về 0 hoàn toàn
  const resetRes = await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  assert.equal(resetRes.status, 200);
  const analyticsAfter = (await (await fetch(`${base}/api/analytics/summary`)).json()) as {
    kpi: { total_attacks: number; active_blocked_ips: number; last_auto_reaction_ms: number | null };
  };
  assert.equal(analyticsAfter.kpi.total_attacks, 0);
  assert.equal(analyticsAfter.kpi.active_blocked_ips, 0);
  assert.equal(analyticsAfter.kpi.last_auto_reaction_ms, null);

  // Regression 1: Client host_agent telemetry must NOT overwrite Target Server pstree/FD/socket metrics,
  // while still merging Client ARP observations.
  await fetch(`${base}/api/telemetry/host`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      node: 'target-server',
      metrics: { tcp_established: 14, tcp_syn_recv: 28, tcp_time_wait: 5, open_fds: 131, max_fds: 1048576, process_count: 10 },
      pstree: [{ pid: 1, name: 'docker-init', cmd: 'docker-init', user: '0', children: [{ pid: 12, name: 'sshd', cmd: 'sshd', user: '0', children: [] }] }],
      arp_table: [{ ip: '172.30.44.10', mac: '02:42:ac:1e:2c:0a', iface: 'eth0', role: 'CLIENT', spoofed: false, updated_at: new Date().toISOString() }],
    }),
  });
  await fetch(`${base}/api/telemetry/host`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      node: 'client',
      metrics: { tcp_established: 1, tcp_syn_recv: 0, tcp_time_wait: 0, open_fds: 18, max_fds: 1048576, process_count: 3 },
      pstree: [{ pid: 1, name: 'docker-init', cmd: 'docker-init', user: '0', children: [{ pid: 7, name: 'node-MainThread', cmd: 'node-MainThread', user: '0', children: [] }] }],
      arp_table: [{ ip: '172.30.44.20', mac: '02:42:ac:1e:2c:14', iface: 'eth0', role: 'TARGET_SERVER', spoofed: false, updated_at: new Date().toISOString() }],
    }),
  });
  const osAfterClient = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
    os_l7_state: { pstree: Array<{ children?: Array<{ name: string }> }>; fd_metrics: { open_fds: number } };
    metrics: { syn_recv: number };
  };
  assert.equal(osAfterClient.os_l7_state.pstree[0].children?.[0]?.name, 'sshd');
  assert.equal(osAfterClient.os_l7_state.fd_metrics.open_fds, 131);
  assert.equal(osAfterClient.metrics.syn_recv, 28);
  const netAfterClient = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
    network_state: { arp_table: Array<{ ip: string }> };
  };
  assert.equal(netAfterClient.network_state.arp_table.some((e) => e.ip === '172.30.44.10'), true);
  assert.equal(netAfterClient.network_state.arp_table.some((e) => e.ip === '172.30.44.20'), true);

  // Regression 1b: When live host_agent is active, S3 progress/result/COMPLETED events must NOT overwrite
  // real /proc open_fds (preventing 26 -> 128 -> 131 -> 26 -> 128 -> 26 ghost spikes).
  await fetch(`${base}/api/telemetry/host`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      node: 'target-server',
      metrics: { tcp_established: 4, tcp_syn_recv: 0, tcp_time_wait: 0, open_fds: 26, max_fds: 512, process_count: 4 },
    }),
  });
  await fetch(`${base}/api/events/attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      schema_version: '1.0',
      event_id: 'evt-s3-live-progress-1',
      run_id: 'run-s3-live',
      timestamp: new Date().toISOString(),
      source_node: 'ATTACKER',
      scenario: 'S3',
      event_type: 'WORKER_EVENT',
      execution_mode: 'real',
      source_ip: '172.30.44.66',
      target_ip: '172.30.44.20',
      payload: {
        run_id: 'run-s3-live',
        type: 'progress',
        stage: 'TARGET_FD_START',
        measurements: { requested_fds: 128, hold_sec: 3 },
      },
    }),
  });
  const osAfterS3Progress = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
    os_l7_state: { fd_metrics: { open_fds: number; max_fds: number; suspicious_files: string[] } };
  };
  assert.equal(osAfterS3Progress.os_l7_state.fd_metrics.open_fds, 26);
  assert.equal(osAfterS3Progress.os_l7_state.fd_metrics.max_fds, 512);

  // host_agent observes real 131 FDs during hold, then drops cleanly back to 26 after remote_fd exits
  await fetch(`${base}/api/telemetry/host`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      node: 'target-server',
      metrics: { tcp_established: 4, tcp_syn_recv: 0, tcp_time_wait: 0, open_fds: 131, max_fds: 512, process_count: 6 },
    }),
  });
  const osDuringS3Hold = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
    os_l7_state: { fd_metrics: { open_fds: number; peak_fds: number } };
  };
  assert.equal(osDuringS3Hold.os_l7_state.fd_metrics.open_fds, 131);

  await fetch(`${base}/api/telemetry/host`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      node: 'target-server',
      metrics: { tcp_established: 4, tcp_syn_recv: 0, tcp_time_wait: 0, open_fds: 26, max_fds: 512, process_count: 4 },
    }),
  });
  // Delayed S3 result + COMPLETED arrive after host_agent already saw 26 -> open_fds must stay 26 (no ghost spike to 128)
  for (const [eventId, eventType, payload] of [
    [
      'evt-s3-live-result-1',
      'WORKER_EVENT',
      {
        run_id: 'run-s3-live',
        type: 'result',
        result: {
          outcome: 'OBSERVED',
          summary: 'Target FD probe completed',
          measurements: { opened_fds: 128, requested_fds: 128, soft_limit: 512, hit_emfile: false },
        },
      },
    ],
    [
      'evt-s3-live-completed-1',
      'RUN_STATE',
      {
        state: 'COMPLETED',
        result: {
          outcome: 'OBSERVED',
          summary: 'Target FD probe completed',
          measurements: { opened_fds: 128, requested_fds: 128, soft_limit: 512, hit_emfile: false },
        },
      },
    ],
  ] as const) {
    await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        schema_version: '1.0',
        event_id: eventId,
        run_id: 'run-s3-live',
        timestamp: new Date().toISOString(),
        source_node: 'ATTACKER',
        scenario: 'S3',
        event_type: eventType,
        execution_mode: 'real',
        source_ip: '172.30.44.66',
        target_ip: '172.30.44.20',
        payload,
      }),
    });
  }
  const osAfterS3Done = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
    os_l7_state: { fd_metrics: { open_fds: number; peak_fds: number; suspicious_files: string[] } };
  };
  assert.equal(osAfterS3Done.os_l7_state.fd_metrics.open_fds, 26);
  assert.ok(osAfterS3Done.os_l7_state.fd_metrics.peak_fds >= 131);
  assert.equal(osAfterS3Done.os_l7_state.fd_metrics.suspicious_files.some((f) => f.includes('128 FDs')), true);

  // Regression 2: Without live host_agent (fallback mode), S3 FD Exhaustion with L2 OFF uses real opened_fds
  // (does NOT inflate to 90% of 1048576) and does NOT trigger S1 reverse_shell
  await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  await fetch(`${base}/api/events/attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      schema_version: '1.0',
      event_id: 'evt-s3-unshielded-real-1',
      run_id: 'run-s3-unshielded',
      timestamp: new Date().toISOString(),
      source_node: 'ATTACKER',
      scenario: 'S3',
      event_type: 'WORKER_EVENT',
      execution_mode: 'real',
      source_ip: '172.30.44.66',
      target_ip: '172.30.44.20',
      payload: {
        run_id: 'run-s3-unshielded',
        type: 'result',
        result: {
          outcome: 'OBSERVED',
          summary: 'Target FD probe completed',
          measurements: { opened_fds: 64, requested_fds: 64, soft_limit: 1048576, hit_emfile: false },
        },
      },
    }),
  });
  const osAfterS3 = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
    os_l7_state: {
      reverse_shell: { active: boolean };
      fd_metrics: { open_fds: number; peak_fds: number; status: string; suspicious_files: string[] };
    };
  };
  assert.equal(osAfterS3.os_l7_state.reverse_shell.active, false);
  assert.equal(osAfterS3.os_l7_state.fd_metrics.open_fds, 64);
  assert.ok(osAfterS3.os_l7_state.fd_metrics.peak_fds < 1000, `peak_fds should not inflate to 943718, got ${osAfterS3.os_l7_state.fd_metrics.peak_fds}`);
  assert.equal(osAfterS3.os_l7_state.fd_metrics.status, 'WARNING');
  assert.equal(osAfterS3.os_l7_state.fd_metrics.suspicious_files.some((f) => f.includes('/dev/null')), true);
  assert.equal(osAfterS3.os_l7_state.fd_metrics.suspicious_files.some((f) => f.includes('/tmp/pbl4_fd_exhaust_')), false);

  // Regression 3: S1 (L1-SSH-001) aligns with L2_OS shield -> L2 ON (L1 OFF) yields SHIELD_BLOCKED
  await fetch(`${base}/api/defense/toggle`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ layer: 'l1', enabled: false }),
  });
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
      event_id: 'evt-s1-l2-only-1',
      run_id: 'run-s1-l2-only',
      timestamp: new Date().toISOString(),
      source_node: 'ATTACKER',
      scenario: 'S1',
      event_type: 'RUN_STATE',
      execution_mode: 'real',
      source_ip: '172.30.44.66',
      target_ip: '172.30.44.20',
      payload: { state: 'RUNNING' },
    }),
  });
  const s1BlockedData = (await s1BlockedRes.json()) as {
    rule_hit: { rule_id: string; defense_layer: string; mitigation_applied: string } | null;
  };
  assert.equal(s1BlockedData.rule_hit?.rule_id, 'L1-SSH-001');
  assert.equal(s1BlockedData.rule_hit?.defense_layer, 'L2_OS');
  assert.equal(s1BlockedData.rule_hit?.mitigation_applied, 'SHIELD_BLOCKED');

  // Regression 3b: S1 sets ssh_chain active while RUNNING/progress and clears it automatically on STOPPED/COMPLETED
  await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  await fetch(`${base}/api/events/attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      schema_version: '1.0',
      event_id: 'evt-s1-lifecycle-progress',
      run_id: 'run-s1-lifecycle',
      timestamp: new Date().toISOString(),
      source_node: 'ATTACKER',
      scenario: 'S1',
      event_type: 'WORKER_EVENT',
      execution_mode: 'real',
      source_ip: '172.30.44.66',
      target_ip: '172.30.44.20',
      payload: { run_id: 'run-s1-lifecycle', type: 'progress', stage: '4_RECONNECT', measurements: { hold_sec: 5 } },
    }),
  });
  const osDuringS1 = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
    os_l7_state: { reverse_shell: { active: boolean; kind?: string } };
  };
  assert.equal(osDuringS1.os_l7_state.reverse_shell.active, true);
  assert.equal(osDuringS1.os_l7_state.reverse_shell.kind, 'ssh_chain');

  await fetch(`${base}/api/events/attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      schema_version: '1.0',
      event_id: 'evt-s1-lifecycle-stopped',
      run_id: 'run-s1-lifecycle',
      timestamp: new Date().toISOString(),
      source_node: 'ATTACKER',
      scenario: 'S1',
      event_type: 'RUN_STATE',
      execution_mode: 'real',
      source_ip: '172.30.44.66',
      target_ip: '172.30.44.20',
      payload: { state: 'STOPPED' },
    }),
  });
  const osAfterS1Stop = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
    os_l7_state: { reverse_shell: { active: boolean }; suspicious_processes: string[] };
  };
  assert.equal(osAfterS1Stop.os_l7_state.reverse_shell.active, false);
  assert.deepEqual(osAfterS1Stop.os_l7_state.suspicious_processes, []);

  // Regression 4: Single HTTP 401 login failure does NOT falsely log a BRUTE_FORCE alert
  await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  await fetch(`${base}/api/telemetry`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      endpoint: '/api/auth/login',
      status_code: 401,
      method: 'POST',
      response_time: 8,
      client_ip: '172.30.44.10',
      attack_tag: 'NORMAL',
      is_suspicious: false,
      payload_summary: { body_preview: { username: 'engineer_user' } },
    }),
  });
  const osAfterOne401 = (await (await fetch(`${base}/api/telemetry/os`)).json()) as {
    os_l7_state: { l7_counters: { brute_force_count: number }; l7_alerts: unknown[] };
  };
  assert.equal(osAfterOne401.os_l7_state.l7_counters.brute_force_count, 0);
  assert.equal(osAfterOne401.os_l7_state.l7_alerts.length, 0);

  // Regression 5: S2 events must NOT fabricate hardcoded 95/130 syn_recv; real SYN/s comes from /api/telemetry/packets
  await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  for (const [idx, payload] of [
    { state: 'STARTING' },
    { state: 'RUNNING' },
    { run_id: 'run-s2-no-hardcode', type: 'progress', stage: 'SYN_SEND', measurements: { send_calls_succeeded: 50 } },
  ].entries()) {
    const res = await fetch(`${base}/api/events/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        schema_version: '1.0',
        event_id: `evt-s2-no-hardcode-${idx}`,
        run_id: 'run-s2-no-hardcode',
        timestamp: new Date().toISOString(),
        source_node: 'ATTACKER',
        scenario: 'S2',
        event_type: idx < 2 ? 'RUN_STATE' : 'WORKER_EVENT',
        execution_mode: 'real',
        source_ip: '172.30.44.66',
        target_ip: '172.30.44.20',
        payload,
      }),
    });
    assert.equal(res.status, 200);
  }
  const netAfterS2Events = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
    metrics: { syn_recv: number };
    network_state: { syn_history: number[]; syn_pps: number; syn_pps_history: number[] };
  };
  assert.equal(netAfterS2Events.metrics.syn_recv, 0);
  assert.equal(netAfterS2Events.network_state.syn_history.every((v) => v === 0), true);

  // Send 25 real TCP SYN packets + 2 TCP SYN-ACK packets via /api/telemetry/packets
  const realPackets = [
    ...Array.from({ length: 25 }, (_, i) => ({
      protocol: 'TCP',
      osi_layer: 4,
      src_ip: '172.30.44.66',
      src_port: 40000 + i,
      dst_ip: '172.30.44.20',
      dst_port: 18000,
      tcp_flags: ['SYN'],
      length_bytes: 60,
    })),
    {
      protocol: 'TCP',
      osi_layer: 4,
      src_ip: '172.30.44.20',
      src_port: 18000,
      dst_ip: '172.30.44.66',
      dst_port: 40001,
      tcp_flags: ['SYN', 'ACK'],
      length_bytes: 60,
    },
  ];
  const pktRes = await fetch(`${base}/api/telemetry/packets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packets: realPackets }),
  });
  assert.equal(pktRes.status, 200);

  const netAfterPcap = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
    network_state: { syn_pps: number; syn_pps_history: number[]; syn_dropped_total: number };
  };
  assert.equal(netAfterPcap.network_state.syn_pps, 25);
  assert.equal(
    netAfterPcap.network_state.syn_pps_history[netAfterPcap.network_state.syn_pps_history.length - 1],
    25,
  );

  // With L1 ON, host_agent tcp_syn_recv is stored verbatim (no fake clamp to 18) and dropped SYN packets are counted
  await fetch(`${base}/api/defense/toggle`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ layer: 'l1', enabled: true }),
  });
  await fetch(`${base}/api/telemetry/host`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      node: 'target-server',
      metrics: { tcp_established: 10, tcp_syn_recv: 27, tcp_time_wait: 2, open_fds: 50, max_fds: 1024, process_count: 4 },
    }),
  });
  const netAfterHostL1 = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
    metrics: { syn_recv: number };
  };
  assert.equal(netAfterHostL1.metrics.syn_recv, 27);

  // Reset clears syn_pps and syn_pps_history
  await fetch(`${base}/api/lab/reset`, { method: 'POST' });
  const netAfterReset = (await (await fetch(`${base}/api/telemetry/network`)).json()) as {
    network_state: { syn_pps: number; syn_pps_history: number[]; syn_dropped_total: number };
  };
  assert.equal(netAfterReset.network_state.syn_pps, 0);
  assert.equal(netAfterReset.network_state.syn_dropped_total, 0);
  assert.equal(netAfterReset.network_state.syn_pps_history.every((v) => v === 0), true);
});
