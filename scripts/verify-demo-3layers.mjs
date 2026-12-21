#!/usr/bin/env node
/**
 * ============================================================================
 * PBL4 - 3-Layer Demo End-to-End Smoke Test (Plan 18/12/2026 — TV3 B.2)
 * Phụ trách: Hoàng Trung (TV3)
 * ============================================================================
 *
 * Kiểm chứng nhanh toàn trình kịch bản demo 3 lớp trên Docker Lab (hoặc LAN):
 *   Stage 0: Readiness (God-View, Target + Streamlined FE, Attacker Preflight)
 *   Stage 1: L1 Network Shield   — S2 · TCP SYN Flood (real Attacker run + God-View event)
 *   Stage 2: L2 OS/Kernel Shield — S3 · FD Exhaustion (real Attacker run + God-View event)
 *   Stage 3: L3 App Primary      — SQL Injection (admin' --) OFF (200) vs ON (401)
 *   Stage 4: L3 App Backup       — Heavy CPU DoS (15x 50k) OFF (200) vs ON (429 Token Bucket)
 *   Stage 5: Auto-Blocklist Sync — Auto-Ban 403 sync Target <-> God-View + Legit Client 200
 *   Stage 6: Reset Lab < 3s SLA  — 1-Touch Reset clears Target & God-View cleanly
 *
 * Cách dùng:
 *   node scripts/verify-demo-3layers.mjs
 *   node scripts/verify-demo-3layers.mjs --godview http://127.0.0.1:14000 --target http://127.0.0.1:18000 --attacker http://127.0.0.1:19090 --token <TOKEN>
 *   node scripts/verify-demo-3layers.mjs --json
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
};

function loadEnvFile(filePath) {
  const out = {};
  if (!fs.existsSync(filePath)) return out;
  const content = fs.readFileSync(filePath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    out[key] = val;
  }
  return out;
}

function parseArgs(argv) {
  const args = argv.slice(2);
  const envLocal = loadEnvFile(path.join(REPO_ROOT, 'integration', '.env.local'));
  const getEnv = (key, fallback) => process.env[key] || envLocal[key] || fallback;
  const getFlag = (flag, fallback) => {
    const idx = args.indexOf(flag);
    return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
  };

  const host = getEnv('LAB_BIND_IP', '127.0.0.1');
  const godviewPort = getEnv('LAB_GODVIEW_PORT', '14000');
  const targetPort = getEnv('LAB_TARGET_PORT', '18000');
  const attackerPort = getEnv('LAB_ATTACKER_PORT', '19090');

  return {
    help: args.includes('--help') || args.includes('-h'),
    json: args.includes('--json'),
    godview: getFlag('--godview', `http://${host}:${godviewPort}`).replace(/\/+$/, ''),
    target: getFlag('--target', `http://${host}:${targetPort}`).replace(/\/+$/, ''),
    attacker: getFlag('--attacker', `http://${host}:${attackerPort}`).replace(/\/+$/, ''),
    token: getFlag('--token', getEnv('LAB_ATTACKER_TOKEN', '')),
  };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function httpReq(baseUrl, reqPath, options = {}) {
  const url = `${baseUrl}${reqPath}`;
  const start = performance.now();
  try {
    const res = await fetch(url, {
      ...options,
      headers: {
        Accept: 'application/json, text/plain, */*',
        'User-Agent': 'PBL4-Demo-3Layers-SmokeTest/1.0',
        ...(options.headers || {}),
      },
      signal: AbortSignal.timeout(options.timeout || 15000),
    });
    const latencyMs = Math.round((performance.now() - start) * 10) / 10;
    const ct = res.headers.get('content-type') || '';
    const rawText = await res.text();
    let body = rawText;
    if (ct.includes('application/json')) {
      try {
        body = JSON.parse(rawText);
      } catch {
        body = rawText;
      }
    }
    return {
      ok: res.ok,
      status: res.status,
      headers: res.headers,
      body,
      rawText,
      latencyMs,
      error: null,
    };
  } catch (err) {
    const latencyMs = Math.round((performance.now() - start) * 10) / 10;
    return {
      ok: false,
      status: 0,
      headers: new Headers(),
      body: null,
      rawText: '',
      latencyMs,
      error: err?.message || String(err),
    };
  }
}

async function waitForCondition(checkFn, timeoutMs = 15000, intervalMs = 250) {
  const deadline = Date.now() + timeoutMs;
  let lastResult = null;
  while (Date.now() < deadline) {
    lastResult = await checkFn();
    if (lastResult) return lastResult;
    await sleep(intervalMs);
  }
  return lastResult;
}

function pad(str, len) {
  const s = String(str);
  return s.length > len ? s.slice(0, len - 1) + '…' : s + ' '.repeat(len - s.length);
}

function printSummaryTable(results, totalDurationMs) {
  const passed = results.filter((r) => r.passed).length;
  const failed = results.length - passed;

  console.log(`\n${C.bold}══════════════════════════════════════════════════════════════════════════════════════════════════${C.reset}`);
  console.log(`${C.bold}                           PBL4 — BẢNG TỔNG KẾT DEMO SMOKE TEST 3 LỚP                             ${C.reset}`);
  console.log(`══════════════════════════════════════════════════════════════════════════════════════════════════`);
  console.log(`${C.bold} ${pad('STAGE', 12)} | ${pad('CHECK', 46)} | ${pad('STATUS', 6)} | ${pad('TIME', 8)} | DETAIL${C.reset}`);
  console.log(`──────────────┼────────────────────────────────────────────────┼────────┼──────────┼───────────────`);
  for (const r of results) {
    const statusLabel = r.passed ? `${C.green}PASS  ${C.reset}` : `${C.red}FAIL  ${C.reset}`;
    console.log(
      ` ${pad(r.stage, 12)} | ${pad(r.name, 46)} | ${statusLabel} | ${pad(`${r.durationMs}ms`, 8)} | ${C.dim}${r.detail}${C.reset}`,
    );
  }
  console.log(`══════════════════════════════════════════════════════════════════════════════════════════════════`);
  const overallColor = failed === 0 ? C.green : C.red;
  console.log(
    `${overallColor}${C.bold} TỔNG KẾT: ${passed}/${results.length} PASS (${failed} FAIL) — Tổng thời gian: ${totalDurationMs}ms${C.reset}\n`,
  );
}

async function runAttackerScenario(opts, scenario, parameters) {
  const authHeaders = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${opts.token}`,
  };
  const startRes = await httpReq(opts.attacker, '/api/v1/runs', {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({ scenario, parameters }),
  });
  if (startRes.status !== 202 || !startRes.body?.run_id) {
    return {
      ok: false,
      runId: null,
      detail: `Start failed: HTTP ${startRes.status} ${startRes.error || startRes.rawText.slice(0, 120)}`,
    };
  }
  const runId = startRes.body.run_id;
  let finalRun = null;
  await waitForCondition(async () => {
    const poll = await httpReq(opts.attacker, `/api/v1/runs/${runId}`, {
      headers: authHeaders,
    });
    if (poll.ok && ['COMPLETED', 'FAILED', 'STOPPED'].includes(poll.body?.state)) {
      finalRun = poll.body;
      return true;
    }
    return false;
  }, 20000, 250);

  if (!finalRun) {
    return { ok: false, runId, detail: `Run ${runId} timed out waiting for COMPLETED` };
  }

  // Verify God-View received attack COMPLETED event
  const eventDelivered = await waitForCondition(async () => {
    const ev = await httpReq(opts.godview, `/api/events/attack?run_id=${encodeURIComponent(runId)}`);
    return (
      ev.ok &&
      Array.isArray(ev.body?.events) &&
      ev.body.events.some((item) => item?.payload?.state === 'COMPLETED')
    );
  }, 8000, 250);

  return {
    ok:
      finalRun.state === 'COMPLETED' &&
      finalRun.cleanup_pending === false &&
      Boolean(eventDelivered),
    runId,
    run: finalRun,
    eventDelivered: Boolean(eventDelivered),
  };
}

async function main() {
  const opts = parseArgs(process.argv);
  if (opts.help) {
    console.log(`
PBL4 — 3-Layer Demo E2E Smoke Test (scripts/verify-demo-3layers.mjs)

Cách chạy:
  node scripts/verify-demo-3layers.mjs
  node scripts/verify-demo-3layers.mjs --godview http://127.0.0.1:14000 --target http://127.0.0.1:18000 --attacker http://127.0.0.1:19090 --token <LAB_ATTACKER_TOKEN>
  node scripts/verify-demo-3layers.mjs --json
`);
    return;
  }

  const suiteStart = performance.now();
  const results = [];

  const check = async (stage, name, fn) => {
    const t0 = performance.now();
    try {
      const { passed, detail } = await fn();
      const durationMs = Math.round(performance.now() - t0);
      results.push({ stage, name, passed: Boolean(passed), durationMs, detail });
      if (!opts.json) {
        const badge = passed ? `${C.green}PASS${C.reset}` : `${C.red}FAIL${C.reset}`;
        console.log(`  [${badge}] [${stage}] ${name} (${durationMs}ms) — ${C.dim}${detail}${C.reset}`);
      }
    } catch (err) {
      const durationMs = Math.round(performance.now() - t0);
      const detail = err?.message || String(err);
      results.push({ stage, name, passed: false, durationMs, detail });
      if (!opts.json) {
        console.log(`  [${C.red}FAIL${C.reset}] [${stage}] ${name} (${durationMs}ms) — ${C.red}${detail}${C.reset}`);
      }
    }
  };

  if (!opts.json) {
    console.log(`\n${C.cyan}${C.bold}=== PBL4 3-LAYER DEMO E2E SMOKE TEST ===${C.reset}`);
    console.log(`  God-View: ${opts.godview}`);
    console.log(`  Target:   ${opts.target}`);
    console.log(`  Attacker: ${opts.attacker}\n`);
  }

  // --------------------------------------------------------------------------
  // STAGE 0: Service Readiness & Streamlined ElectroShop FE
  // --------------------------------------------------------------------------
  await check('S0 · READY', 'God-View, Target, Attacker health & preflight', async () => {
    const [gv, tg, att] = await Promise.all([
      httpReq(opts.godview, '/api/health'),
      httpReq(opts.target, '/api/system/health'),
      httpReq(opts.attacker, '/api/v1/preflight', {
        headers: { Authorization: `Bearer ${opts.token}` },
      }),
    ]);
    const preflightOk =
      att.ok &&
      att.body?.target_ssh_reachable === true &&
      att.body?.target_http_reachable === true &&
      att.body?.credential_present === true;
    return {
      passed: gv.ok && tg.ok && tg.body?.status === 'online' && preflightOk,
      detail: `godview=${gv.status}, target=${tg.status}, attacker_preflight=${att.status} (ssh=${att.body?.target_ssh_reachable}, http=${att.body?.target_http_reachable})`,
    };
  });

  await check('S0 · READY', 'ElectroShop FE streamlined (SQLi + Heavy DoS)', async () => {
    const [htmlRes, cssRes] = await Promise.all([
      httpReq(opts.target, '/'),
      httpReq(opts.target, '/assets/ui.css'),
    ]);
    const html = htmlRes.rawText || '';
    const hasPrimaryAndBackup =
      html.includes('SQL Injection') && html.includes('Heavy CPU DoS');
    const noRedundantButtons =
      !html.includes("runAttackScenario('path_traversal')") &&
      !html.includes("runAttackScenario('blueprint')");
    return {
      passed:
        htmlRes.status === 200 &&
        cssRes.status === 200 &&
        cssRes.rawText.length > 1000 &&
        hasPrimaryAndBackup &&
        noRedundantButtons,
      detail: `html=${htmlRes.status}, ui.css=${cssRes.rawText.length}B, clean_drawer=${noRedundantButtons}`,
    };
  });

  // Start from clean lab state (disable Auto-Mitigation first so repeated runs stay deterministic)
  await httpReq(opts.godview, '/api/defense/auto-mitigation', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      enabled: false,
      auto_block_ip: true,
      auto_enable_shield: false,
    }),
  });
  await httpReq(opts.godview, '/api/lab/reset', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  await httpReq(opts.target, '/api/defense/set', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ auto_block: false }),
  });

  // --------------------------------------------------------------------------
  // STAGE 1: Layer 1 Network Shield — S2 TCP SYN Flood
  // --------------------------------------------------------------------------
  await check('S1 · L1 S2', 'L1 S2 TCP SYN Flood run + God-View event', async () => {
    const res = await runAttackerScenario(opts, 'S2', { pps: 10, duration_sec: 1 });
    const sent = res.run?.result?.measurements?.send_calls_succeeded ?? 0;
    return {
      passed: res.ok && sent > 0,
      detail: res.run
        ? `run=${res.runId}, outcome=${res.run.result?.outcome}, sent=${sent}, cleanup_pending=${res.run.cleanup_pending}, gv_event=${res.eventDelivered}`
        : res.detail,
    };
  });

  // --------------------------------------------------------------------------
  // STAGE 2: Layer 2 OS & Kernel Shield — S3 FD Exhaustion (lsof)
  // --------------------------------------------------------------------------
  await check('S2 · L2 S3', 'L2 S3 FD Exhaustion (lsof) + God-View event', async () => {
    const res = await runAttackerScenario(opts, 'S3', { max_fds: 32, hold_sec: 1 });
    const openedFds = res.run?.result?.measurements?.opened_fds ?? 0;
    return {
      passed: res.ok && openedFds >= 32,
      detail: res.run
        ? `run=${res.runId}, outcome=${res.run.result?.outcome}, opened_fds=${openedFds}, cleanup_pending=${res.run.cleanup_pending}, gv_event=${res.eventDelivered}`
        : res.detail,
    };
  });

  // --------------------------------------------------------------------------
  // STAGE 3: Layer 3 Primary — SQL Injection (OFF -> 200 Bypass, ON -> 401 Blocked)
  // --------------------------------------------------------------------------
  await check('S3 · L3 SQLi', 'L3 SQLi (OFF: 200 bypass -> ON: 401 blocked)', async () => {
    await httpReq(opts.godview, '/api/defense/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l3', enabled: false }),
    });
    const offRes = await httpReq(opts.target, '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: "admin' --", password: 'smoke_test_any' }),
    });

    await httpReq(opts.godview, '/api/defense/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l3', enabled: true }),
    });
    const onRes = await httpReq(opts.target, '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: "admin' --", password: 'smoke_test_any' }),
    });

    const gvObserved = await waitForCondition(async () => {
      const hist = await httpReq(opts.godview, '/api/telemetry/history');
      return (
        hist.ok &&
        Array.isArray(hist.body?.history) &&
        hist.body.history.some((log) => log?.rule_id === 'L7-SQLI-001' || log?.attack_tag === 'SQL_INJECTION')
      );
    }, 5000, 200);

    return {
      passed:
        offRes.status === 200 &&
        offRes.body?.sqli_bypassed === true &&
        offRes.headers.get('x-l7-rule-id') === 'L7-SQLI-001' &&
        onRes.status === 401 &&
        Boolean(gvObserved),
      detail: `OFF=${offRes.status} (rule=${offRes.headers.get('x-l7-rule-id')}), ON=${onRes.status}, gv_telemetry=${Boolean(gvObserved)}`,
    };
  });

  // --------------------------------------------------------------------------
  // STAGE 4: Layer 3 Backup — Heavy CPU DoS (OFF -> 200 spike, ON -> 429 Token Bucket)
  // --------------------------------------------------------------------------
  await check('S4 · L3 DoS', 'L3 Backup Heavy DoS (OFF: 200 -> ON: 429)', async () => {
    const dosIp = '192.168.77.55';
    await httpReq(opts.godview, '/api/defense/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l3', enabled: false }),
    });

    const offBurst = await Promise.all(
      Array.from({ length: 15 }, () =>
        httpReq(opts.target, '/api/reports/analytics?iterations=50000', {
          headers: { 'X-Forwarded-For': dosIp },
        }),
      ),
    );
    const offOk = offBurst.filter((r) => r.status === 200).length;
    const offMaxMs = Math.round(Math.max(...offBurst.map((r) => r.latencyMs)));

    await httpReq(opts.godview, '/api/defense/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l3', enabled: true }),
    });

    const onBurst = await Promise.all(
      Array.from({ length: 15 }, () =>
        httpReq(opts.target, '/api/reports/analytics?iterations=50000', {
          headers: { 'X-Forwarded-For': dosIp },
        }),
      ),
    );
    const on429 = onBurst.filter((r) => r.status === 429).length;
    const onOk = onBurst.filter((r) => r.status === 200).length;
    const sample429 = onBurst.find((r) => r.status === 429);

    return {
      passed:
        offOk === 15 &&
        on429 > 0 &&
        sample429?.body?.shield === 'L3_RATE_LIMIT_ACTIVE' &&
        sample429?.headers.get('x-l7-rule-id') === 'L7-DOS-001',
      detail: `OFF=200:${offOk}/15 (max=${offMaxMs}ms), ON=200:${onOk}/429:${on429} (rule=${sample429?.headers.get('x-l7-rule-id')})`,
    };
  });

  // --------------------------------------------------------------------------
  // STAGE 5: Auto-Blocklist Sync (Target <-> God-View) + Legitimate Client Isolation
  // --------------------------------------------------------------------------
  await check('S5 · BAN', 'Auto-Blocklist sync (403 AUTO) + Client 200', async () => {
    const attackerIp = '192.168.77.66';
    const legitClientIp = '192.168.77.10';

    await httpReq(opts.godview, '/api/defense/auto-mitigation', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enabled: true,
        auto_block_ip: true,
        auto_enable_shield: false,
      }),
    });

    // Ensure target auto_block is active and send 3 SQLi hits from attackerIp
    await httpReq(opts.target, '/api/defense/set', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ auto_block: true }),
    });

    for (let i = 0; i < 3; i += 1) {
      await httpReq(opts.target, '/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-For': attackerIp,
        },
        body: JSON.stringify({ username: "admin' --", password: 'x' }),
      });
    }

    const [bannedReq, legitReq, targetBl, gvBl] = await Promise.all([
      httpReq(opts.target, '/api/products', { headers: { 'X-Forwarded-For': attackerIp } }),
      httpReq(opts.target, '/api/products', { headers: { 'X-Forwarded-For': legitClientIp } }),
      httpReq(opts.target, '/api/defense/blocklist'),
      httpReq(opts.godview, '/api/defense/blocklist'),
    ]);

    const inTargetBl = Array.isArray(targetBl.body?.blocked_ips)
      ? targetBl.body.blocked_ips.some((item) => item.ip === attackerIp)
      : false;
    const inGvBl = Array.isArray(gvBl.body?.blocklist)
      ? gvBl.body.blocklist.some((item) => item.ip === attackerIp)
      : false;

    return {
      passed:
        bannedReq.status === 403 &&
        bannedReq.body?.shield === 'L3_IP_BLOCKLIST_ACTIVE' &&
        bannedReq.headers.get('x-l7-blocked-by') === 'L7_IP_BAN_AUTO' &&
        legitReq.status === 200 &&
        inTargetBl &&
        inGvBl,
      detail: `attacker=${bannedReq.status} (${bannedReq.headers.get('x-l7-blocked-by')}), client=${legitReq.status}, target_bl=${inTargetBl}, gv_bl=${inGvBl}`,
    };
  });

  // --------------------------------------------------------------------------
  // STAGE 6: 1-Touch Reset Lab (< 3s SLA)
  // --------------------------------------------------------------------------
  await check('S6 · RESET', '1-Touch Reset Lab (< 3s SLA) restores clean', async () => {
    await httpReq(opts.godview, '/api/defense/auto-mitigation', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enabled: false,
        auto_block_ip: true,
        auto_enable_shield: false,
      }),
    });

    const t0 = performance.now();
    const resetRes = await httpReq(opts.godview, '/api/lab/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    const resetMs = Math.round(performance.now() - t0);

    const [targetBl, gvBl, unbannedReq, defStatus] = await Promise.all([
      httpReq(opts.target, '/api/defense/blocklist'),
      httpReq(opts.godview, '/api/defense/blocklist'),
      httpReq(opts.target, '/api/products', { headers: { 'X-Forwarded-For': '192.168.77.66' } }),
      httpReq(opts.target, '/api/defense/status'),
    ]);

    return {
      passed:
        resetRes.ok &&
        resetMs < 3000 &&
        resetRes.body?.reset_summary?.within_3s_sla === true &&
        targetBl.body?.total_blocked === 0 &&
        gvBl.body?.count === 0 &&
        unbannedReq.status === 200 &&
        defStatus.body?.flags?.l3_master === false,
      detail: `elapsed=${resetMs}ms (<3000ms), target_bl=${targetBl.body?.total_blocked}, gv_bl=${gvBl.body?.count}, post_reset_http=${unbannedReq.status}, l3=${defStatus.body?.flags?.l3_master}`,
    };
  });

  const totalDurationMs = Math.round(performance.now() - suiteStart);
  const allPassed = results.every((r) => r.passed);

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          ok: allPassed,
          passed: results.filter((r) => r.passed).length,
          total: results.length,
          duration_ms: totalDurationMs,
          endpoints: {
            godview: opts.godview,
            target: opts.target,
            attacker: opts.attacker,
          },
          results,
          timestamp: new Date().toISOString(),
        },
        null,
        2,
      ),
    );
  } else {
    printSummaryTable(results, totalDurationMs);
  }

  process.exit(allPassed ? 0 : 1);
}

main().catch((err) => {
  console.error(`${C.red}✖ Lỗi thực thi Demo Smoke Test 3 lớp:${C.reset}`, err);
  process.exit(1);
});
