import { createServer, type IncomingMessage } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { timingSafeEqual } from 'node:crypto';
import { createConnection } from 'node:net';
import { attackerRoot, InputError, type Config } from './config.js';
import { executionMode, mixCatalog, scenarios } from './attacks/catalog.js';
import { ConflictError, Runs, type Launch } from './services/runs.js';
import { MixOrchestrator, type L7Runner } from './services/mix.js';
import { Telemetry } from './services/telemetry.js';

async function jsonBody(req: IncomingMessage) {
  if (!req.headers['content-type']?.startsWith('application/json')) throw new InputError('Content-Type must be application/json');
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (Buffer.byteLength(body) > 8192) throw new InputError('Request body too large');
  }
  try { return JSON.parse(body || '{}') as unknown; } catch { throw new InputError('Invalid JSON'); }
}
async function reachable(host: string, port: number) {
  return new Promise<boolean>(resolve => {
    const socket = createConnection({ host, port });
    const finish = (result: boolean) => { socket.destroy(); resolve(result); };
    socket.setTimeout(1500, () => finish(false));
    socket.once('connect', () => finish(true)); socket.once('error', () => finish(false));
  });
}
function normalizeRemoteIp(ip: string | undefined): string {
  if (!ip) return '';
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}
function extractBearerToken(header: string | undefined): string {
  if (!header || !header.startsWith('Bearer ')) return '';
  return header.slice('Bearer '.length).trim();
}
export interface ServerOptions {
  launch?: Launch;
  l7Runner?: L7Runner;
  graceMs?: number;
  watchdogMs?: number;
}
export async function startServer(config: Config, options: ServerOptions = {}) {
  if (!['127.0.0.1', '::1', 'localhost'].includes(config.host) && config.apiToken.length < 16)
    throw new Error('A non-loopback controller requires ATTACKER_API_TOKEN (at least 16 characters)');
  const telemetry = new Telemetry(config);
  const runs = new Runs(config, telemetry, options.launch, options.graceMs, options.watchdogMs);
  const mix = new MixOrchestrator(config, runs, telemetry, { l7Runner: options.l7Runner, graceMs: options.graceMs });
  const monitorHost = new URL(config.telemetryUrl).hostname;
  const godviewOrigin = new URL(config.telemetryUrl).origin;

  const server = createServer(async (req, res) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      if (url.pathname === '/' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(readFileSync(join(attackerRoot, 'public/index.html'))); return;
      }
      if (url.pathname === '/app.js' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(readFileSync(join(attackerRoot, 'public/app.js'))); return;
      }
      if (url.pathname === '/style.css' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(readFileSync(join(attackerRoot, 'public/style.css'))); return;
      }
      if (url.pathname === '/vendor/agentation-toolbar.js' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' }); res.end(readFileSync(join(attackerRoot, 'public/vendor/agentation-toolbar.js'))); return;
      }
      if (url.pathname === '/style.css' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' }); res.end(readFileSync(join(attackerRoot, 'public/style.css'))); return;
      }
      if (url.pathname === '/vendor/agentation-toolbar.js' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' }); res.end(readFileSync(join(attackerRoot, 'public/vendor/agentation-toolbar.js'))); return;
      }
      if (url.pathname === '/health' && req.method === 'GET') { send(200, { status: 'ok', service: 'attacker', mix_active: mix.isActive() }); return; }

      const supplied = extractBearerToken(typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined);
      const tokenValid = !config.apiToken || (
        Buffer.byteLength(supplied) === Buffer.byteLength(config.apiToken) &&
        timingSafeEqual(Buffer.from(supplied), Buffer.from(config.apiToken))
      );
      const isTrustedMonitorReset =
        url.pathname === '/api/runs/stop-all' &&
        req.method === 'POST' &&
        !req.headers.origin &&
        normalizeRemoteIp(req.socket.remoteAddress) === monitorHost;

      if (!tokenValid && !isTrustedMonitorReset) { send(401, { error: 'Invalid API token' }); return; }
      if (req.headers.origin && req.headers.origin !== `http://${req.headers.host}` && req.headers.origin !== `https://${req.headers.host}`) {
        send(403, { error: 'Cross-origin browser control is disabled; use the God-View backend' }); return;
      }

      if (url.pathname === '/api/runs/stop-all' && req.method === 'POST') {
        const stoppedSingle = runs.activeSingleRunId();
        const stoppedCampaign = mix.activeCampaignId();
        if (stoppedCampaign) mix.stop();
        const stoppedRunIds = runs.stopAll();
        send(200, {
          success: true,
          stopped_run_id: stoppedSingle,
          stopped_campaign_id: stoppedCampaign,
          stopped_run_ids: stoppedRunIds,
          mix_status: mix.status(),
        });
        return;
      }

      if (url.pathname === '/api/v1/scenarios' && req.method === 'GET') { send(200, scenarios.map(({ script: _, ...s }) => ({ ...s, execution_mode: executionMode(s.id) }))); return; }
      if (url.pathname === '/api/v1/edge-cases' && req.method === 'GET') {
        try {
          const upstream = await fetch(`${godviewOrigin}/api/edge-cases`, { signal: AbortSignal.timeout(5000) });
          const data = await upstream.json();
          send(upstream.status, data);
        } catch (err) {
          send(502, { error: err instanceof Error ? `God-View edge-cases unreachable: ${err.message}` : 'God-View edge-cases unreachable' });
        }
        return;
      }
      if (url.pathname === '/api/v1/edge-cases/run' && req.method === 'POST') {
        const body = await jsonBody(req);
        try {
          const upstream = await fetch(`${godviewOrigin}/api/edge-cases/run`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(25000),
          });
          const data = await upstream.json();
          send(upstream.status, data);
        } catch (err) {
          send(502, { error: err instanceof Error ? `God-View edge-case runner failed: ${err.message}` : 'God-View edge-case runner failed' });
        }
        return;
      }
      if (url.pathname === '/api/v1/mix/scenarios' && req.method === 'GET') { send(200, mixCatalog()); return; }
      if (url.pathname === '/api/v1/mix/status' && req.method === 'GET') { send(200, mix.status()); return; }
      if (url.pathname === '/api/v1/mix/campaigns' && req.method === 'GET') { send(200, mix.listCampaigns()); return; }
      if (url.pathname === '/api/v1/mix/start' && req.method === 'POST') { send(202, mix.start(await jsonBody(req))); return; }
      if (url.pathname === '/api/v1/mix/stop' && req.method === 'POST') {
        const wasActive = mix.isActive();
        const snapshot = mix.stop();
        send(wasActive ? 202 : 200, snapshot);
        return;
      }

      if (url.pathname === '/api/v1/config' && req.method === 'GET') {
        send(200, { target_ip: config.targetIp, ssh_port: config.sshPort, http_port: config.httpPort,
          target_app_url: config.targetAppUrl,
          attacker_ip: config.attackerIp, limits: config.limits,
          telemetry: telemetry.status(), journal_error: runs.journalError, corrupted_run_files: runs.corruptedFiles,
          execution_mode: 'mixed', execution_modes: ['real', 'simulated'] }); return;
      }
      if (url.pathname === '/api/v1/preflight' && req.method === 'GET') {
        const [ssh, http] = await Promise.all([reachable(config.targetIp, config.sshPort), reachable(config.targetIp, config.httpPort)]);
        send(200, { target_ssh_reachable: ssh, target_http_reachable: http,
          known_hosts_present: existsSync(config.ssh.known_hosts),
          credential_present: existsSync(config.ssh.password_file || config.ssh.key_file),
          note: 'TCP reachability does not prove SSH authentication or OS-level permissions.' }); return;
      }
      if (url.pathname === '/api/v1/events' && req.method === 'GET') { send(200, telemetry.events(url.searchParams.get('run_id') || undefined)); return; }
      if (url.pathname === '/api/v1/runs' && req.method === 'GET') { send(200, runs.list()); return; }
      if (url.pathname === '/api/v1/runs' && req.method === 'POST') { send(202, runs.start(await jsonBody(req))); return; }
      const match = url.pathname.match(/^\/api\/v1\/runs\/([0-9a-f-]{36})(\/stop)?$/);
      if (match && ((req.method === 'GET' && !match[2]) || (req.method === 'POST' && match[2]))) {
        const run = match[2] ? runs.stop(match[1]!) : runs.get(match[1]!);
        send(run ? (match[2] && run.state === 'STOPPING' ? 202 : 200) : 404, run || { error: 'Unknown run' }); return;
      }
      send(404, { error: 'Unknown endpoint' });
    } catch (error) {
      send(error instanceof InputError ? 400 : error instanceof ConflictError ? 409 : 500,
        { error: error instanceof InputError || error instanceof ConflictError ? error.message : 'Controller operation failed; inspect local logs' });
    }
  });
  server.requestTimeout = 10000;
  try {
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(config.port, config.host, resolve); });
  } catch (e) { telemetry.close(); throw e; }
  return { server, runs, mix, telemetry, async close() {
    server.close(); await mix.close(); await runs.close(); telemetry.close(); server.closeAllConnections();
  } };
}
