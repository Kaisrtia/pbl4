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
});
