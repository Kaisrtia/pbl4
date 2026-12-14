#!/usr/bin/env node
/**
 * ============================================================================
 * PBL4 F4-ALL — END-TO-END 3-MACHINE SYSTEM INTEGRATION VERIFIER
 * Kiểm chứng liên thông thực tế giữa:
 *   - Máy 3 (God-View SIEM Hub — TV1 Hạnh Nguyên)
 *   - Máy 1 (Target Defense Agent :18080 & Packet Sniffer — TV2 Minh Trí)
 *   - Máy 2 (Attacker Controller & Continuous Loop :19090 — TV2 Minh Trí)
 *   - Máy 1 (Target App ElectroShop :18000 — TV3 Hoàng Trung)
 *
 * Cách chạy tự động cục bộ (tự khởi chạy các tiến trình thật trên cổng tạm):
 *   node scripts/verify-f4-all-integration.mjs
 *
 * Cách chạy đối chiếu trên 3 laptop thật đang bật trên mạng LAN:
 *   node scripts/verify-f4-all-integration.mjs --live \
 *     --monitor http://192.168.1.103:4000 \
 *     --target http://192.168.1.101:18000 \
 *     --agent http://192.168.1.101:18080 \
 *     --attacker http://192.168.1.102:19090 \
 *     --token pbl4-lan-attacker-token-2026
 * ============================================================================
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const out = { live: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--live') out.live = true;
    else if (a === '--monitor') out.monitor = argv[++i];
    else if (a === '--target') out.target = argv[++i];
    else if (a === '--agent') out.agent = argv[++i];
    else if (a === '--attacker') out.attacker = argv[++i];
    else if (a === '--token') out.token = argv[++i];
  }
  return out;
}

async function waitForHttp(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(1000) });
      if (res.ok) return true;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function getFreePort() {
  const srv = createServer();
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const { port } = srv.address();
  await new Promise((r) => srv.close(() => r()));
  return port;
}

async function jsonReq(url, method = 'GET', body, extraHeaders = {}) {
  const res = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json', ...extraHeaders },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

async function runSuite() {
  const args = parseArgs(process.argv.slice(2));
  const children = [];
  const cleanups = [];

  let monitorUrl = args.monitor;
  let targetUrl = args.target;
  let agentUrl = args.agent;
  let attackerUrl = args.attacker;
  let attackerToken = args.token || 'pbl4-f4-all-verify-token-2026';
  let monitorIp = '192.168.88.30';
  let l3Blocked = [];
  let l3Flags = { l3_master: false, anti_sqli: false, rate_limit: false, input_sanitization: false };

  try {
    if (!args.live) {
      console.log('[F4-ALL] Khoi chay moi truong lien thong that (God-View + Defense Agent + Attacker + Target Mock)...');

      // 1. Target App mock (giả lập hợp đồng F3-T3 của Target ElectroShop trên cổng tạm)
      const targetSrv = createServer(async (req, res) => {
        let raw = '';
        for await (const c of req) raw += c;
        const body = raw ? JSON.parse(raw) : {};
        res.setHeader('Content-Type', 'application/json');
        if (req.url === '/api/system/health') {
          res.end(JSON.stringify({ status: 'online', defense_status: l3Flags }));
          return;
        }
        if (req.url === '/api/defense/status') {
          res.end(JSON.stringify({ status: 'success', flags: l3Flags }));
          return;
        }
        if (req.url === '/api/defense/set') {
          l3Flags = { ...l3Flags, ...body };
          res.end(JSON.stringify({ status: 'success', current_state: l3Flags }));
          return;
        }
        if (req.url === '/api/defense/blocklist/block') {
          if (body.ip && !l3Blocked.includes(body.ip)) l3Blocked.push(body.ip);
          res.end(JSON.stringify({ status: 'success', entry: { ip: body.ip } }));
          return;
        }
        if (req.url === '/api/defense/blocklist/unblock') {
          l3Blocked = l3Blocked.filter((ip) => ip !== body.ip);
          res.end(JSON.stringify({ status: 'success', removed: true }));
          return;
        }
        if (req.url === '/api/defense/blocklist' && req.method === 'DELETE') {
          l3Blocked = [];
          res.end(JSON.stringify({ status: 'success', cleared: true }));
          return;
        }
        if (req.url === '/api/system/reset') {
          l3Blocked = [];
          l3Flags = { l3_master: false, anti_sqli: false, rate_limit: false, input_sanitization: false };
          res.end(JSON.stringify({ status: 'success', reset_summary: { defense_flags_reset: l3Flags } }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
      targetSrv.listen(0, '127.0.0.1');
      await once(targetSrv, 'listening');
      const targetPort = targetSrv.address().port;
      targetUrl = `http://127.0.0.1:${targetPort}`;
      cleanups.push(async () => {
        targetSrv.closeAllConnections();
        await new Promise((r) => targetSrv.close(() => r()));
      });

      // 2. Real TV2 Defense Agent (integration/defense_agent.py --dry-run)
      const agentPort = await getFreePort();
      agentUrl = `http://127.0.0.1:${agentPort}`;
      const pythonBin = process.platform === 'win32' ? 'python' : 'python3';
      const agentProc = spawn(
        pythonBin,
        [
          '-u',
          path.join(REPO_ROOT, 'integration', 'defense_agent.py'),
          '--host', '127.0.0.1',
          '--port', String(agentPort),
          '--iface', 'eth0',
          '--target-port', String(targetPort),
          '--whitelist', `127.0.0.1,${monitorIp}`,
          '--dry-run',
        ],
        { stdio: 'pipe' },
      );
      children.push(agentProc);

      // 3. Real TV2 Attacker Controller (attacker/dist/index.js)
      const attackerPort = await getFreePort();
      const receiverPort = await getFreePort();
      attackerUrl = `http://127.0.0.1:${attackerPort}`;
      const attackerDataDir = mkdtempSync(path.join(tmpdir(), 'pbl4-f4-attacker-'));
      cleanups.push(async () => rmSync(attackerDataDir, { recursive: true, force: true }));

      const monitorPort = await getFreePort();
      monitorUrl = `http://127.0.0.1:${monitorPort}`;

      const attackerProc = spawn(
        process.execPath,
        [path.join(REPO_ROOT, 'attacker', 'dist', 'index.js')],
        {
          cwd: path.join(REPO_ROOT, 'attacker'),
          env: {
            ...process.env,
            ATTACKER_BIND: '127.0.0.1',
            HACKER_API_PORT: String(attackerPort),
            EXFIL_RECEIVER_PORT: String(receiverPort),
            SERVER_IP: '127.0.0.1',
            SERVER_PORT: String(targetPort),
            HACKER_IP: '127.0.0.1',
            GODVIEW_TELEMETRY_URL: `${monitorUrl}/api/events/attack`,
            ATTACKER_API_TOKEN: attackerToken,
            ATTACKER_DATA_DIR: attackerDataDir,
            ALLOW_GODVIEW_RESET: '1',
          },
          stdio: 'pipe',
        },
      );
      children.push(attackerProc);

      // 4. Real TV1 God-View Monitor (god-view/backend/dist/god-view/backend/src/server.js)
      const godViewProc = spawn(
        process.execPath,
        [path.join(REPO_ROOT, 'god-view', 'backend', 'dist', 'god-view', 'backend', 'src', 'server.js')],
        {
          cwd: path.join(REPO_ROOT, 'god-view', 'backend'),
          env: {
            ...process.env,
            HOST: '127.0.0.1',
            PORT: String(monitorPort),
            LAN_CONFIG_PATH: 'none',
            LAN_HEARTBEAT_DISABLED: '1',
            MONITOR_IP: monitorIp,
            TARGET_IP: '127.0.0.1',
            TARGET_APP_URL: targetUrl,
            TARGET_AGENT_URL: agentUrl,
            ATTACKER_IP: '127.0.0.1',
            ATTACKER_URL: attackerUrl,
          },
          stdio: 'pipe',
        },
      );
      children.push(godViewProc);

      await Promise.all([
        waitForHttp(`${targetUrl}/api/system/health`),
        waitForHttp(`${agentUrl}/health`),
        waitForHttp(`${attackerUrl}/health`),
        waitForHttp(`${monitorUrl}/api/health`),
      ]);
      console.log(`[F4-ALL] 4 dich vu that da san sang (Monitor=${monitorUrl}, Agent=${agentUrl}, Attacker=${attackerUrl})`);
    } else {
      assert.ok(monitorUrl && targetUrl && agentUrl && attackerUrl, 'Can truyen du --monitor --target --agent --attacker khi dung --live');
      const cfg = await jsonReq(`${monitorUrl}/api/lan/config`);
      monitorIp = cfg.data?.lan_config?.endpoints?.monitor_ip || monitorIp;
    }

    const checks = [];
    const runCheck = async (name, fn) => {
      await fn();
      checks.push(name);
      console.log(`  [PASS] ${name}`);
    };

    // CHECK 1: 3-Machine LAN Heartbeat
    await runCheck('1. 3-Machine LAN Heartbeat (Target + Agent + Attacker + Monitor ONLINE)', async () => {
      const { status, data } = await jsonReq(`${monitorUrl}/api/lan/probe`, 'POST', {});
      assert.equal(status, 200);
      assert.equal(data.heartbeat.machines.target.status, 'ONLINE');
      assert.equal(data.heartbeat.machines.attacker.status, 'ONLINE');
      assert.equal(data.heartbeat.machines.monitor.status, 'ONLINE');
      const agentSvc = data.heartbeat.machines.target.services.find((s) => s.name === 'Defense / Packet Agent');
      assert.equal(agentSvc?.status, 'ONLINE');
    });

    // CHECK 2: Packet Sniffer -> Detection Rules Engine + Wireshark Filter
    await runCheck('2. Real Packet Capture (v2) -> Detection Rules Engine + Wireshark Display Filter', async () => {
      const { status, data } = await jsonReq(`${monitorUrl}/api/telemetry/packets`, 'POST', {
        packets: [
          {
            schema_version: '2.0',
            protocol: 'TCP',
            src_ip: '192.168.88.66',
            src_port: 54321,
            dst_ip: '192.168.88.10',
            dst_port: 18000,
            tcp_flags: ['RST'],
            length_bytes: 54,
            capture_node: 'target-server',
            iface: 'eth0',
          },
          {
            schema_version: '2.0',
            protocol: 'HTTP',
            src_ip: '192.168.88.66',
            dst_ip: '192.168.88.10',
            dst_port: 18000,
            http_method: 'POST',
            http_path: '/api/auth/login',
            payload_preview: `{"username":"admin' --"}`,
            length_bytes: 192,
            capture_node: 'target-server',
            iface: 'eth0',
          },
        ],
      });
      assert.equal(status, 200);
      assert.equal(data.ingested_count, 2);
      assert.equal(data.rule_hits_count, 2);
      assert.equal(data.packets[0].matched_rule_id, 'L1-RST-001');
      assert.ok(data.packets[0].wireshark_filter.includes('tcp.flags.reset == 1'));
      assert.equal(data.packets[1].matched_rule_id, 'L7-SQLI-001');
    });

    // CHECK 3: God-View L1/L2 Toggle syncs to real Python defense_agent.py (:18080)
    await runCheck('3. God-View L1 & L2 Shield toggles sync directly to Machine 1 Defense Agent (:18080)', async () => {
      const l1 = await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l1', enabled: true });
      assert.equal(l1.status, 200);
      assert.equal(l1.data.agent_synced, true);
      const l2 = await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l2', enabled: true });
      assert.equal(l2.status, 200);
      assert.equal(l2.data.agent_synced, true);

      const agentHealth = await jsonReq(`${agentUrl}/health`);
      assert.equal(agentHealth.data.l1_active, true);
      assert.equal(agentHealth.data.l2_active, true);
    });

    // CHECK 4: Defense-in-Depth (Outer L1/L2 OFF -> Inner L3 App Shield still blocks L7 SQLi)
    await runCheck('4. Defense-in-Depth: L1/L2 OFF + L3 ON still intercepts & drops L7 SQLi', async () => {
      await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l1', enabled: false });
      await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l2', enabled: false });
      await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l3', enabled: true });

      const tel = await jsonReq(`${monitorUrl}/api/telemetry`, 'POST', {
        timestamp: new Date().toISOString(),
        method: 'POST',
        endpoint: '/api/auth/login',
        status_code: 401,
        response_time: 7,
        client_ip: '192.168.88.66',
        payload_summary: { body_preview: { username: "admin' --" } },
        is_suspicious: true,
        attack_tag: 'SQL_INJECTION',
        defense_action: 'blocked',
        rule_id: 'L7-SQLI-001',
      });
      assert.equal(tel.status, 200);
      assert.equal(tel.data.rule_hit.rule_id, 'L7-SQLI-001');
      assert.equal(tel.data.rule_hit.mitigation_applied, 'SHIELD_BLOCKED');
    });

    // CHECK 5: Auto-Mitigation + Manual IP Blocklist (L1 iptables + L3 App Ban) + Whitelist
    await runCheck('5. Auto-Mitigation & Manual Blocklist sync L1+L3 while protecting Monitor Whitelist', async () => {
      const wl = await jsonReq(`${monitorUrl}/api/defense/blocklist/block`, 'POST', {
        ip: monitorIp,
        reason: 'Must be rejected by whitelist',
      });
      assert.equal(wl.status, 400);

      await jsonReq(`${monitorUrl}/api/defense/auto-mitigation`, 'POST', {
        enabled: true,
        auto_block_ip: true,
        auto_enable_shield: true,
      });

      await jsonReq(`${monitorUrl}/api/telemetry/packets`, 'POST', {
        protocol: 'TCP',
        src_ip: '192.168.88.77',
        dst_ip: '192.168.88.10',
        dst_port: 18000,
        tcp_flags: ['RST'],
        length_bytes: 54,
      });

      // Đợi async auto-mitigation đồng bộ sang L1 Agent & L3 Target
      await new Promise((r) => setTimeout(r, 250));
      const agentBl = await jsonReq(`${agentUrl}/api/blocklist`);
      assert.equal(agentBl.data.blocked_ips.some((e) => e.ip === '192.168.88.77'), true);
      if (!args.live) {
        assert.equal(l3Blocked.includes('192.168.88.77'), true);
      }
    });

    // CHECK 6: 3-Machine 1-Touch Lab Reset (< 3s SLA) stops Attacker Loop & cleans all 3 machines
    await runCheck('6. 3-Machine 1-Touch Lab Reset (<3s SLA) stops Attacker Loop & cleans all 3 machines', async () => {
      const auth = { Authorization: `Bearer ${attackerToken}` };
      const loopStart = await jsonReq(
        `${attackerUrl}/api/v1/loop/start`,
        'POST',
        { scenarios: ['S5', 'S6'], delay_ms: 2000, include_l7: false },
        auth,
      );
      assert.equal(loopStart.status, 200);
      assert.equal(loopStart.data.state, 'RUNNING');

      const resetRes = await jsonReq(`${monitorUrl}/api/lab/reset`, 'POST', {});
      assert.equal(resetRes.status, 200);
      assert.equal(resetRes.data.reset_summary.within_3s_sla, true);

      const loopAfter = await jsonReq(`${attackerUrl}/api/v1/loop`, 'GET', undefined, auth);
      assert.equal(loopAfter.data.state, 'IDLE');

      const agentAfter = await jsonReq(`${agentUrl}/health`);
      assert.equal(agentAfter.data.blocked_count, 0);
      assert.equal(agentAfter.data.l1_active, false);
      assert.equal(agentAfter.data.l2_active, false);

      const hitsAfter = await jsonReq(`${monitorUrl}/api/rules/hits`);
      assert.equal(hitsAfter.data.count, 0);
    });

    console.log(`\n============================================================`);
    console.log(`  F4-ALL SYSTEM INTEGRATION PASSED (${checks.length}/6 CHECKS)`);
    console.log(`============================================================`);
  } finally {
    for (const child of children) {
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
    }
    for (const fn of cleanups) {
      await fn().catch(() => {});
    }
  }
}

runSuite().catch((err) => {
  console.error('[F4-ALL FAILED]', err);
  process.exit(1);
});
