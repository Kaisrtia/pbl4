#!/usr/bin/env node
/**
 * PBL4 - S3 Application-Layer DDoS CLI
 * Bắn đồng thời nhiều luồng HTTP nặng vào /api/reports/analytics để kiểm chứng
 * Khiên L3 (Rate Limit) & L7 IP Blocklist trên ElectroShop Target Server.
 */

const DEFAULT_TARGET = process.env.TARGET_APP_URL || 'http://localhost:18000';

function printUsage() {
  console.log(`
S3 APPLICATION-LAYER DDoS CLI
  node scripts/attack-l7.mjs [options]

Options:
  --target <url>       Target Server URL (default: ${DEFAULT_TARGET})
  --concurrency <N>    Parallel worker loops (default: 6, max: 20)
  --duration <sec>     Attack duration in seconds (default: 8)
  --interval <ms>      Delay between requests per worker (default: 200)
  --iterations <N>     CPU hash iterations per request (default: 80000)
  --status             Check L3 shield status
  --enable             Enable L3 Rate Limit shield
  --disable            Disable L3 Rate Limit shield
  --blocklist          Show L7 IP blocklist
  --block-ip <ip>      Manually block an IP at L7
  --unblock-ip <ip>    Unblock an IP at L7
`);
}

function argVal(args, name, fallback) {
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

async function sendReq(target, path, opts = {}) {
  const url = `${target.replace(/\/+$/, '')}${path}`;
  const t0 = performance.now();
  try {
    const res = await fetch(url, {
      ...opts,
      headers: {
        'User-Agent': 'PBL4-S3-App-DDoS-CLI/1.0',
        Accept: 'application/json',
        ...(opts.headers || {}),
      },
      signal: AbortSignal.timeout(opts.timeout || 8000),
    });
    const latency = Math.round(performance.now() - t0);
    const ct = res.headers.get('content-type') || '';
    const body = ct.includes('application/json') ? await res.json().catch(() => null) : await res.text();
    return { ok: res.ok, status: res.status, latency, body };
  } catch (err) {
    return { ok: false, status: 0, latency: Math.round(performance.now() - t0), error: err.message };
  }
}

async function runDdos(target, { concurrency, durationSec, intervalMs, iterations }) {
  console.log(`\n▶ [S3] App-Layer DDoS -> ${target}/api/reports/analytics?iterations=${iterations}`);
  console.log(`  Workers: ${concurrency} | Duration: ${durationSec}s | Interval: ${intervalMs}ms\n`);
  const deadline = Date.now() + durationSec * 1000;
  const stats = { sent: 0, ok200: 0, limited429: 0, shed503: 0, banned403: 0, errors: 0 };

  const worker = async () => {
    while (Date.now() < deadline) {
      const r = await sendReq(target, `/api/reports/analytics?iterations=${iterations}`);
      stats.sent += 1;
      if (r.status === 200) stats.ok200 += 1;
      else if (r.status === 429) stats.limited429 += 1;
      else if (r.status === 503) stats.shed503 += 1;
      else if (r.status === 403) stats.banned403 += 1;
      else stats.errors += 1;
      if (intervalMs > 0 && Date.now() < deadline) {
        await new Promise((res) => setTimeout(res, intervalMs));
      }
    }
  };

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  console.log('Summary:', JSON.stringify(stats, null, 2));
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) return printUsage();

  const target = argVal(args, '--target', DEFAULT_TARGET);
  if (args.includes('--status')) {
    console.log(JSON.stringify((await sendReq(target, '/api/defense/status')).body, null, 2));
    return;
  }
  if (args.includes('--enable') || args.includes('--disable')) {
    const enabled = args.includes('--enable');
    const res = await sendReq(target, '/api/defense/set', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ l3_master: enabled, rate_limit: enabled }),
    });
    console.log(JSON.stringify(res.body, null, 2));
    return;
  }
  if (args.includes('--blocklist')) {
    console.log(JSON.stringify((await sendReq(target, '/api/defense/blocklist')).body, null, 2));
    return;
  }
  if (args.includes('--block-ip')) {
    const ip = argVal(args, '--block-ip', '');
    const res = await sendReq(target, '/api/defense/blocklist/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, reason: 'Blocked via S3 CLI' }),
    });
    console.log(JSON.stringify(res.body, null, 2));
    return;
  }
  if (args.includes('--unblock-ip')) {
    const ip = argVal(args, '--unblock-ip', '');
    const res = await sendReq(target, '/api/defense/blocklist/unblock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    });
    console.log(JSON.stringify(res.body, null, 2));
    return;
  }

  await runDdos(target, {
    concurrency: Math.max(1, Math.min(20, Number(argVal(args, '--concurrency', 6)))),
    durationSec: Math.max(1, Math.min(60, Number(argVal(args, '--duration', 8)))),
    intervalMs: Math.max(50, Math.min(5000, Number(argVal(args, '--interval', 200)))),
    iterations: Math.max(10000, Math.min(200000, Number(argVal(args, '--iterations', 80000)))),
  });
}

void main();
