#!/usr/bin/env node
/**
 * ============================================================================
 * PBL4 - Automated L3 Defense-in-Depth & LAN Reset Verification (Task F4-T3)
 * Phụ trách: Hoàng Trung (TV3) - Target App & Tấn công L7
 * ============================================================================
 *
 * Kiểm chứng độc lập trên Máy 1 (Target Server qua mạng LAN thật):
 *  - Phase 0: Dịch vụ thật ElectroShop + SQLite WAL + LAN binding + 6 L7 Rules.
 *  - Phase 1: Baseline misconfiguration (L1/L2 TẮT, L3 TẮT) — xác nhận lỗ hổng khai thác được.
 *  - Phase 2: Phòng thủ L3 độc lập khi L1/L2 đang TẮT (giả lập lọt qua lớp ngoài).
 *  - Phase 3: L7 Auto-Block độc lập chặn IP attacker nhưng giữ traffic hợp lệ bình thường.
 *  - Phase 4: Đồng bộ Reset 1-Chạm (< 3s SLA) với Máy 3 (nếu truyền --godview) & xác minh sạch.
 */

const DEFAULT_TARGET = process.env.TARGET_APP_URL || 'http://127.0.0.1:18000';
const DEFAULT_GODVIEW = process.env.GODVIEW_URL || '';

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
};

function parseArgs(argv) {
  const args = argv.slice(2);
  const getVal = (flag, fallback) => {
    const idx = args.indexOf(flag);
    return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
  };
  return {
    help: args.includes('--help') || args.includes('-h'),
    json: args.includes('--json'),
    target: getVal('--target', DEFAULT_TARGET).replace(/\/+$/, ''),
    godview: getVal('--godview', DEFAULT_GODVIEW).replace(/\/+$/, ''),
  };
}

async function httpReq(baseUrl, reqPath, options = {}) {
  const url = `${baseUrl}${reqPath}`;
  const start = performance.now();
  const res = await fetch(url, {
    ...options,
    headers: {
      'User-Agent': 'PBL4-F4-T3-Verifier/1.0',
      Accept: 'application/json, text/plain, */*',
      ...(options.headers || {}),
    },
    signal: AbortSignal.timeout(options.timeout || 10000),
  });
  const latencyMs = Math.round((performance.now() - start) * 10) / 10;
  const contentType = res.headers.get('content-type') || '';
  const text = await res.text();
  let body = text;
  if (contentType.includes('application/json')) {
    try {
      body = JSON.parse(text);
    } catch {
      body = text;
    }
  }
  return { ok: res.ok, status: res.status, headers: res.headers, body, rawText: text, latencyMs };
}

async function setTargetDefense(target, flags) {
  const res = await httpReq(target, '/api/defense/set', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(flags),
  });
  if (!res.ok) throw new Error(`POST /api/defense/set failed: HTTP ${res.status}`);
  return res.body.current_state;
}

async function main() {
  const opts = parseArgs(process.argv);
  if (opts.help) {
    console.log(`
Cách dùng:
  node scripts/verify-l3-defense-lan.mjs [--target http://<IP_MAY_1>:18000] [--godview http://<IP_MAY_3>:14000] [--json]
`);
    return;
  }

  const results = [];
  const record = (phase, name, passed, detail) => {
    results.push({ phase, name, passed, detail });
    if (!opts.json) {
      const badge = passed ? `${C.green}PASS${C.reset}` : `${C.red}FAIL${C.reset}`;
      console.log(`  [${badge}] (${phase}) ${name} — ${C.dim}${detail}${C.reset}`);
    }
  };

  if (!opts.json) {
    console.log(`\n${C.cyan}${C.bold}=== PBL4 F4-T3: L3 DEFENSE-IN-DEPTH & LAN RESET VERIFICATION ===${C.reset}`);
    console.log(`  Target:   ${opts.target}`);
    console.log(`  God-View: ${opts.godview || '(standalone target verification)'}\n`);
  }

  // --------------------------------------------------------------------------
  // PHASE 0: Target Service Readiness, SQLite & LAN Binding
  // --------------------------------------------------------------------------
  const [frontRes, healthRes, prodRes, rulesRes] = await Promise.all([
    httpReq(opts.target, '/'),
    httpReq(opts.target, '/api/system/health'),
    httpReq(opts.target, '/api/products'),
    httpReq(opts.target, '/api/defense/rules'),
  ]);

  record(
    'P0',
    'ElectroShop Storefront HTML reachable',
    frontRes.status === 200 && frontRes.rawText.includes('ElectroShop'),
    `HTTP ${frontRes.status} (${frontRes.latencyMs}ms)`,
  );
  record(
    'P0',
    'Target Health + LAN network metadata',
    healthRes.status === 200 &&
      healthRes.body?.status === 'online' &&
      Boolean(healthRes.body?.network?.host) &&
      Array.isArray(healthRes.body?.network?.lan_ips),
    `host=${healthRes.body?.network?.host}, lan_ip=${healthRes.body?.network?.primary_lan_ip}`,
  );
  record(
    'P0',
    'SQLite WAL products seeded',
    prodRes.status === 200 && (prodRes.body?.data?.length || 0) >= 6,
    `products=${prodRes.body?.data?.length || 0}`,
  );
  record(
    'P0',
    'Standardized L7 Rule Catalog (6 rules)',
    rulesRes.status === 200 && rulesRes.body?.total_rules === 6,
    `total_rules=${rulesRes.body?.total_rules}`,
  );

  // Đảm bảo L1/L2 trên God-View đang TẮT (giả lập lớp ngoài bị lọt qua) nếu có --godview
  if (opts.godview) {
    for (const layer of ['l1', 'l2']) {
      await httpReq(opts.godview, `/api/defense/layer/${layer}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: false }),
      }).catch(() => null);
    }
  }

  // --------------------------------------------------------------------------
  // PHASE 1: Baseline Vulnerable Misconfiguration (L1/L2 OFF, L3 OFF)
  // --------------------------------------------------------------------------
  await httpReq(opts.target, '/api/system/reset', { method: 'POST', body: '{}' });
  await setTargetDefense(opts.target, {
    l3_master: false,
    anti_sqli: false,
    rate_limit: false,
    input_sanitization: false,
    auto_block: false,
  });

  const vulnSqli = await httpReq(opts.target, '/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: "admin' --", password: 'wrong' }),
  });
  record(
    'P1-OFF',
    'SQLi exploits raw SQL misconfiguration + emits L7-SQLI-001',
    vulnSqli.status === 200 &&
      Boolean(vulnSqli.body?.access_token) &&
      vulnSqli.headers.get('x-l7-rule-id') === 'L7-SQLI-001',
    `HTTP ${vulnSqli.status}, rule=${vulnSqli.headers.get('x-l7-rule-id')}`,
  );

  const vulnCmd = await httpReq(
    opts.target,
    `/api/system/network-ping?host=${encodeURIComponent('127.0.0.1; id')}`,
  );
  record(
    'P1-OFF',
    'OS Command Injection executes shell + emits L7-CMDI-001',
    vulnCmd.status === 200 &&
      vulnCmd.body?.command_injection_bypassed === true &&
      vulnCmd.headers.get('x-l7-rule-id') === 'L7-CMDI-001',
    `HTTP ${vulnCmd.status}, rule=${vulnCmd.headers.get('x-l7-rule-id')}`,
  );

  const vulnTrav = await httpReq(
    opts.target,
    `/api/files/download?name=${encodeURIComponent('../../package.json')}`,
  );
  record(
    'P1-OFF',
    'Path Traversal reads server package.json + emits L7-TRAV-001',
    vulnTrav.status === 200 &&
      vulnTrav.rawText.includes('"name"') &&
      vulnTrav.headers.get('x-l7-rule-id') === 'L7-TRAV-001',
    `HTTP ${vulnTrav.status}, bytes=${vulnTrav.rawText.length}, rule=${vulnTrav.headers.get('x-l7-rule-id')}`,
  );

  const vulnExfil = await httpReq(opts.target, '/api/documents/5/download');
  record(
    'P1-OFF',
    'Confidential R&D blueprint leaks FLAG + emits L7-EXFIL-001',
    vulnExfil.status === 200 &&
      vulnExfil.rawText.includes('FLAG{') &&
      vulnExfil.headers.get('x-l7-rule-id') === 'L7-EXFIL-001',
    `HTTP ${vulnExfil.status}, rule=${vulnExfil.headers.get('x-l7-rule-id')}`,
  );

  // --------------------------------------------------------------------------
  // PHASE 2: Independent L3 Shield ON while L1/L2 OFF (Outer Layers Bypassed)
  // --------------------------------------------------------------------------
  await setTargetDefense(opts.target, {
    l3_master: true,
    anti_sqli: true,
    rate_limit: true,
    input_sanitization: true,
    auto_block: false,
  });

  const defSqli = await httpReq(opts.target, '/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: "admin' --", password: 'wrong' }),
  });
  record(
    'P2-L3',
    'L3 Anti-SQLi blocks SQLi independently (L1/L2 OFF)',
    defSqli.status === 401,
    `HTTP ${defSqli.status}`,
  );

  const defCmd = await httpReq(
    opts.target,
    `/api/system/network-ping?host=${encodeURIComponent('127.0.0.1; id')}`,
  );
  record(
    'P2-L3',
    'L3 Sanitization blocks OS Command Injection independently',
    defCmd.status === 400 && defCmd.body?.shield === 'L3_COMMAND_INJECTION_BLOCKED',
    `HTTP ${defCmd.status}, shield=${defCmd.body?.shield}`,
  );

  const defTrav = await httpReq(
    opts.target,
    `/api/files/download?name=${encodeURIComponent('../../package.json')}`,
  );
  record(
    'P2-L3',
    'L3 Sanitization blocks Path Traversal independently',
    defTrav.status === 400 && defTrav.body?.shield === 'L3_INPUT_SANITIZATION_ACTIVE',
    `HTTP ${defTrav.status}, shield=${defTrav.body?.shield}`,
  );

  const defExfil = await httpReq(opts.target, '/api/documents/5/download');
  record(
    'P2-L3',
    'L3 Policy blocks Confidential R&D Exfiltration independently',
    defExfil.status === 403 && defExfil.body?.shield === 'L3_CONFIDENTIAL_POLICY_ACTIVE',
    `HTTP ${defExfil.status}, shield=${defExfil.body?.shield}`,
  );

  let dosBlocked = 0;
  for (let i = 0; i < 12; i++) {
    const r = await httpReq(opts.target, '/api/reports/analytics?iterations=60000', {
      headers: { 'X-Forwarded-For': '192.168.99.88' },
    });
    if (r.status === 429) dosBlocked += 1;
  }
  record(
    'P2-L3',
    'L3 Dynamic Rate Limit throttles Heavy CPU DoS burst (429)',
    dosBlocked > 0,
    `blocked_429=${dosBlocked}/12`,
  );

  const legitCheck = await httpReq(opts.target, '/api/products', {
    headers: { 'X-Forwarded-For': '192.168.99.10' },
  });
  record(
    'P2-L3',
    'Legitimate Client traffic still served 200 OK while L3 Shield active',
    legitCheck.status === 200,
    `HTTP ${legitCheck.status}`,
  );

  // --------------------------------------------------------------------------
  // PHASE 3: Independent L7 Auto-Block IP Ban (Outer L1/L2 & Core L3 Flags OFF)
  // --------------------------------------------------------------------------
  const attackerLanIp = '192.168.99.66';
  const clientLanIp = '192.168.99.10';
  await setTargetDefense(opts.target, {
    l3_master: false,
    anti_sqli: false,
    rate_limit: false,
    input_sanitization: false,
    auto_block: true,
  });

  for (let i = 0; i < 3; i++) {
    await httpReq(opts.target, '/api/auth/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': attackerLanIp,
      },
      body: JSON.stringify({ username: "admin' --", password: 'x' }),
    });
  }

  const autoBannedAttacker = await httpReq(opts.target, '/api/products', {
    headers: { 'X-Forwarded-For': attackerLanIp },
  });
  const unbannedClient = await httpReq(opts.target, '/api/products', {
    headers: { 'X-Forwarded-For': clientLanIp },
  });
  record(
    'P3-AUTO',
    'L7 Auto-Block bans attacker IP (403 AUTO) without blocking legitimate Client IP',
    autoBannedAttacker.status === 403 &&
      autoBannedAttacker.body?.shield === 'L3_IP_BLOCKLIST_ACTIVE' &&
      autoBannedAttacker.body?.block_mode === 'AUTO' &&
      unbannedClient.status === 200,
    `attacker=${autoBannedAttacker.status}/${autoBannedAttacker.body?.block_mode}, client=${unbannedClient.status}`,
  );

  // --------------------------------------------------------------------------
  // PHASE 4: Synchronized 1-Touch LAN Reset (< 3s SLA)
  // --------------------------------------------------------------------------
  const resetStart = performance.now();
  let resetOk = false;
  let resetSource = 'target-direct';
  if (opts.godview) {
    const gvReset = await httpReq(opts.godview, '/api/lab/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    if (gvReset.ok && gvReset.body?.reset_summary?.target_app_reset) {
      resetOk = true;
      resetSource = 'godview-1-touch-sync';
    }
  }
  if (!resetOk) {
    const directReset = await httpReq(opts.target, '/api/system/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    resetOk = directReset.ok && directReset.body?.reset_summary?.l7_blocklist_cleared === true;
  }
  const resetElapsedMs = Math.round(performance.now() - resetStart);

  const [postBlocklist, postAttacker, postCart] = await Promise.all([
    httpReq(opts.target, '/api/defense/blocklist'),
    httpReq(opts.target, '/api/products', { headers: { 'X-Forwarded-For': attackerLanIp } }),
    httpReq(opts.target, '/api/cart'),
  ]);

  record(
    'P4-RESET',
    '1-Touch LAN Reset completes within 3s SLA and restores clean state',
    resetOk &&
      resetElapsedMs < 3000 &&
      postBlocklist.body?.total_blocked === 0 &&
      postAttacker.status === 200 &&
      postCart.body?.data?.total_items === 2,
    `source=${resetSource}, elapsed=${resetElapsedMs}ms, blocked_ips=${postBlocklist.body?.total_blocked}, cart=${postCart.body?.data?.total_items}`,
  );

  const passedCount = results.filter((r) => r.passed).length;
  const totalCount = results.length;
  const allPassed = passedCount === totalCount;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          ok: allPassed,
          passed: passedCount,
          total: totalCount,
          target: opts.target,
          godview: opts.godview || null,
          results,
          timestamp: new Date().toISOString(),
        },
        null,
        2,
      ),
    );
  } else {
    console.log(
      `\n${allPassed ? C.green : C.red}${C.bold}KẾT QUẢ KIỂM CHỨNG F4-T3: ${passedCount}/${totalCount} PASSED${C.reset}\n`,
    );
  }

  process.exit(allPassed ? 0 : 1);
}

main().catch((err) => {
  console.error(`${C.red}✖ Lỗi thực thi kiểm chứng F4-T3:${C.reset}`, err);
  process.exit(1);
});
