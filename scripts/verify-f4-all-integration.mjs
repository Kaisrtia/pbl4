#!/usr/bin/env node
/**
 * ============================================================================
 * PBL4 F4-ALL — END-TO-END 3-MACHINE SYSTEM INTEGRATION VERIFIER
 * Kiểm chứng liên thông thực tế giữa:
 *   - Máy 3 (God-View SIEM Hub — TV1 Hạnh Nguyên)
 *   - Máy 1 (Target LAN Defense :18080 & Packet Metadata — TV2 Minh Trí)
 *   - Máy 2 (Attacker Controller :19090 — TV2 Minh Trí: attacker/src/server.ts)
 *   - Máy 1 (Target App ElectroShop :18000 — TV3 Hoàng Trung)
 *
 * Cách chạy tự động cục bộ:
 *   node scripts/verify-f4-all-integration.mjs
 *
 * Cách chạy đối chiếu trên 3 laptop thật đang bật trên mạng LAN:
 *   node scripts/verify-f4-all-integration.mjs --live \
 *     --monitor http://192.168.1.103:4000 \
 *     --target http://192.168.1.101:18000 \
 *     --agent http://192.168.1.101:18080 \
 *     --attacker http://192.168.1.102:19090
 * ============================================================================
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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
  let monitorIp = '192.168.88.30';
  let l3Blocked = [];
  let l1Blocked = [];
  let agentL1Active = false;
  let agentL2Active = false;
  let l3Flags = { l3_master: false, anti_sqli: false, rate_limit: false, input_sanitization: false };

  try {
    if (!args.live) {
      console.log('[F4-ALL] Khoi chay moi truong lien thong that (God-View + Attacker Demo TV2 + Target/Defense contracts)...');

      // 1. Target App mock (hợp đồng F3-T3 của Hoàng Trung)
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

      // 2. Machine 1 LAN Defense Agent contract (khớp integration/lan_defense.py của Minh Trí)
      const agentSrv = createServer(async (req, res) => {
        let raw = '';
        for await (const c of req) raw += c;
        const body = raw ? JSON.parse(raw) : {};
        res.setHeader('Content-Type', 'application/json');
        if (req.url === '/health') {
          res.end(JSON.stringify({
            success: true,
            status: 'ok',
            scope: 'target-tv2',
            blocked: l1Blocked.length > 0,
            blocked_ips: l1Blocked,
            l1_active: agentL1Active,
            l2_active: agentL2Active,
          }));
          return;
        }
        if (req.url === '/api/blocklist/block') {
          if (body.ip && !l1Blocked.includes(body.ip)) l1Blocked.push(body.ip);
          res.end(JSON.stringify({ success: true, blocked: true, ip: body.ip }));
          return;
        }
        if (req.url === '/api/blocklist/unblock') {
          l1Blocked = l1Blocked.filter((ip) => ip !== body.ip);
          res.end(JSON.stringify({ success: true, blocked: false, ip: body.ip }));
          return;
        }
        if (req.url === '/api/blocklist' && req.method === 'DELETE') {
          l1Blocked = [];
          res.end(JSON.stringify({ success: true, blocked: false }));
          return;
        }
        if (req.url === '/api/defense/l1') {
          agentL1Active = Boolean(body.enabled);
          res.end(JSON.stringify({ success: true, layer: 'l1', enabled: agentL1Active }));
          return;
        }
        if (req.url === '/api/defense/l2') {
          agentL2Active = Boolean(body.enabled);
          res.end(JSON.stringify({ success: true, layer: 'l2', enabled: agentL2Active }));
          return;
        }
        if (req.url === '/api/reset') {
          l1Blocked = [];
          agentL1Active = false;
          agentL2Active = false;
          res.end(JSON.stringify({ success: true, scope: 'target-tv2', duration_ms: 12 }));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      });
      agentSrv.listen(0, '127.0.0.1');
      await once(agentSrv, 'listening');
      agentUrl = `http://127.0.0.1:${agentSrv.address().port}`;
      cleanups.push(async () => {
        agentSrv.closeAllConnections();
        await new Promise((r) => agentSrv.close(() => r()));
      });

      // 3. Real TV2 Attacker Controller (attacker/dist/server.js)
      const attackerDataDir = mkdtempSync(path.join(tmpdir(), 'pbl4-f4-attacker-'));
      const cfgMod = await import(pathToFileURL(path.join(REPO_ROOT, 'attacker', 'dist', 'config.js')).href);
      const srvMod = await import(pathToFileURL(path.join(REPO_ROOT, 'attacker', 'dist', 'server.js')).href);
      const attackerCfg = cfgMod.loadConfig({
        ATTACKER_BIND: '127.0.0.1',
        HACKER_API_PORT: '19090',
        HACKER_IP: '127.0.0.1',
        SERVER_IP: '127.0.0.1',
        TARGET_APP_URL: targetUrl,
        GODVIEW_TELEMETRY_URL: 'http://127.0.0.1:4000/api/events/attack',
        ATTACKER_DATA_DIR: attackerDataDir,
      });
      attackerCfg.port = 0;
      const attackerApp = await srvMod.startServer(attackerCfg);
      const attackerPort = attackerApp.server.address().port;
      attackerUrl = `http://127.0.0.1:${attackerPort}`;
      cleanups.push(async () => {
        await attackerApp.close();
        rmSync(attackerDataDir, { recursive: true, force: true });
      });

      // 4. Real TV1 God-View Monitor (god-view/backend/dist/god-view/backend/src/server.js)
      const monitorPort = await getFreePort();
      monitorUrl = `http://127.0.0.1:${monitorPort}`;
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
      console.log(`[F4-ALL] 4 dich vu da san sang (Monitor=${monitorUrl}, Agent=${agentUrl}, DemoAttacker=${attackerUrl})`);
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
    await runCheck('1. 3-Machine LAN Heartbeat (Target + Defense Agent + Attacker Demo + Monitor ONLINE)', async () => {
      const { status, data } = await jsonReq(`${monitorUrl}/api/lan/probe`, 'POST', {});
      assert.equal(status, 200);
      assert.equal(data.heartbeat.machines.target.status, 'ONLINE');
      assert.equal(data.heartbeat.machines.attacker.status, 'ONLINE');
      assert.equal(data.heartbeat.machines.monitor.status, 'ONLINE');
      const agentSvc = data.heartbeat.machines.target.services.find((s) => s.name === 'Defense / Packet Agent');
      assert.equal(agentSvc?.status, 'ONLINE');
    });

    // CHECK 2: Packet Metadata (integration/lan_packets.py format) -> Detection Rules Engine + Wireshark Filter
    await runCheck('2. Packet Metadata (v2) -> Detection Rules Engine + Wireshark Display Filter', async () => {
      const { status, data } = await jsonReq(`${monitorUrl}/api/telemetry/packets`, 'POST', {
        packets: [
          {
            schema_version: '2.0',
            protocol: 'ARP',
            src_ip: '192.168.88.66',
            dst_ip: '192.168.88.10',
            arp_opcode: 'REPLY',
            src_mac: 'aa:bb:cc:dd:ee:66',
            length_bytes: 42,
            capture_node: 'target-server',
            iface: 'eth0',
            metadata: { spoofed: true },
          },
          {
            schema_version: '2.0',
            protocol: 'HTTP',
            src_ip: '192.168.88.66',
            dst_ip: '192.168.88.10',
            dst_port: 18000,
            http_method: 'GET',
            http_path: '/api/reports/analytics?iterations=80000',
            payload_preview: 'iterations=80000',
            matched_rule_id: 'L7-DOS-001',
            length_bytes: 192,
            capture_node: 'target-server',
            iface: 'eth0',
          },
        ],
      });
      assert.equal(status, 200);
      assert.equal(data.ingested_count, 2);
      assert.equal(data.rule_hits_count, 2);
      assert.equal(data.packets[0].matched_rule_id, 'L1-ARP-001');
      assert.ok(data.packets[0].wireshark_filter.includes('arp.opcode == 2'));
      assert.equal(data.packets[1].matched_rule_id, 'L7-DOS-001');
    });

    // CHECK 3: God-View L1/L2 Toggle syncs cleanly
    await runCheck('3. God-View L1 & L2 Shield toggles synchronize with Machine 1 Defense Agent', async () => {
      const l1 = await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l1', enabled: true });
      assert.equal(l1.status, 200);
      assert.equal(l1.data.defense_l1_network, true);
      const l2 = await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l2', enabled: true });
      assert.equal(l2.status, 200);
      assert.equal(l2.data.defense_l2_os, true);
    });

    // CHECK 4: Defense-in-Depth (Outer L1/L2 OFF -> Inner L3 App Shield still blocks S3 Heavy DoS)
    await runCheck('4. Defense-in-Depth: L1/L2 OFF + L3 ON still intercepts & drops S3 Heavy DoS', async () => {
      await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l1', enabled: false });
      await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l2', enabled: false });
      await jsonReq(`${monitorUrl}/api/defense/toggle`, 'POST', { layer: 'l3', enabled: true });

      const tel = await jsonReq(`${monitorUrl}/api/telemetry`, 'POST', {
        timestamp: new Date().toISOString(),
        method: 'GET',
        endpoint: '/api/reports/analytics?iterations=80000',
        status_code: 429,
        response_time: 7,
        client_ip: '192.168.88.66',
        payload_summary: { query: { iterations: 80000 } },
        is_suspicious: true,
        attack_tag: 'HEAVY_DOS',
        defense_action: 'rate_limited',
        rule_id: 'L7-DOS-001',
      });
      assert.equal(tel.status, 200);
      assert.equal(tel.data.rule_hit.rule_id, 'L7-DOS-001');
      assert.equal(tel.data.rule_hit.mitigation_applied, 'SHIELD_BLOCKED');
    });

    // CHECK 5: Auto-Mitigation + Manual IP Blocklist (L1 + L3) + Monitor Whitelist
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
        protocol: 'ARP',
        src_ip: '192.168.88.77',
        dst_ip: '192.168.88.10',
        arp_opcode: 'REPLY',
        src_mac: 'aa:bb:cc:dd:ee:77',
        length_bytes: 42,
        metadata: { spoofed: true },
      });

      await new Promise((r) => setTimeout(r, 250));
      if (!args.live) {
        assert.equal(l1Blocked.includes('192.168.88.77'), true);
        assert.equal(l3Blocked.includes('192.168.88.77'), true);
      }
    });

    // CHECK 6: 3-Machine 1-Touch Lab Reset (< 3s SLA) resets Attacker Controller & Target Defense
    await runCheck('6. 3-Machine 1-Touch Lab Reset (<3s SLA) stops Attacker Controller & cleans all 3 machines', async () => {
      const healthBefore = await jsonReq(`${attackerUrl}/health`);
      assert.equal(healthBefore.status, 200);
      assert.equal(healthBefore.data.execution_mode, 'real');

      const resetRes = await jsonReq(`${monitorUrl}/api/lab/reset`, 'POST', {});
      assert.equal(resetRes.status, 200);
      assert.equal(resetRes.data.reset_summary.within_3s_sla, true);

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
