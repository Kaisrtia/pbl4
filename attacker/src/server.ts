import { createServer, type IncomingMessage } from 'node:http';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { timingSafeEqual } from 'node:crypto';
import { createConnection } from 'node:net';
import { attackerRoot, InputError, type Config } from './config.js';
import { scenarioCatalog } from './attacks/catalog.js';
import { ConflictError, Runs, type Launch } from './services/runs.js';
import type { L7Runner } from './services/l7.js';
import { Telemetry } from './services/telemetry.js';

const STATIC_MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
};

function resolveStaticFile(webDir: string, pathname: string): string | null {
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const full = resolve(webDir, rel);
  if (full !== webDir && !full.startsWith(webDir + sep)) return null;
  if (!existsSync(full) || !statSync(full).isFile()) return null;
  return full;
}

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
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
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
  const runs = new Runs(config, telemetry, options.launch, options.graceMs, options.watchdogMs, options.l7Runner);
  const monitorHost = new URL(config.telemetryUrl).hostname;

  const webDir = resolve(process.env.ATTACKER_WEB_DIR || join(attackerRoot, 'web/dist'));

  const server = createServer(async (req, res) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      if (req.method === 'GET' && !url.pathname.startsWith('/api/') && url.pathname !== '/health') {
        const staticFile = resolveStaticFile(webDir, url.pathname);
        if (staticFile) {
          const mime = STATIC_MIME_TYPES[extname(staticFile).toLowerCase()] || 'application/octet-stream';
          const cache = url.pathname.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-store';
          res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': cache });
          res.end(readFileSync(staticFile));
          return;
        }
      }
      if (url.pathname === '/health' && req.method === 'GET') {
        send(200, { status: 'ok', service: 'attacker', execution_mode: 'real' }); return;
      }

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
        const stoppedRunId = runs.activeRunId();
        const stoppedRunIds = runs.stopAll();
        send(200, { success: true, stopped_run_id: stoppedRunId, stopped_run_ids: stoppedRunIds });
        return;
      }

      if (url.pathname === '/api/v1/scenarios' && req.method === 'GET') { send(200, scenarioCatalog()); return; }

      if (url.pathname === '/api/v1/config' && req.method === 'GET') {
        send(200, {
          target_ip: config.targetIp, ssh_port: config.sshPort, http_port: config.httpPort,
          target_app_url: config.targetAppUrl, attacker_ip: config.attackerIp, limits: config.limits,
          telemetry: telemetry.status(), journal_error: runs.journalError, corrupted_run_files: runs.corruptedFiles,
          arp: config.arp, execution_mode: 'real',
        }); return;
      }
      if (url.pathname === '/api/v1/preflight' && req.method === 'GET') {
        const [ssh, http] = await Promise.all([reachable(config.targetIp, config.sshPort), reachable(config.targetIp, config.httpPort)]);
        send(200, {
          target_ssh_reachable: ssh, target_http_reachable: http,
          known_hosts_present: !config.ssh.known_hosts || existsSync(config.ssh.known_hosts),
          credential_present: existsSync(config.ssh.password_file || config.ssh.key_file),
          note: 'TCP reachability does not prove SSH authentication or OS-level permissions.',
        }); return;
      }
      if (url.pathname === '/api/v1/events' && req.method === 'GET') { send(200, telemetry.events(url.searchParams.get('run_id') || undefined)); return; }
      if (url.pathname === '/api/v1/runs' && req.method === 'GET') { send(200, runs.list()); return; }
      if (url.pathname === '/api/v1/runs' && req.method === 'DELETE') { send(200, runs.clearHistory()); return; }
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
  return { server, runs, telemetry, async close() {
    server.close(); await runs.close(); telemetry.close(); server.closeAllConnections();
  } };
}
