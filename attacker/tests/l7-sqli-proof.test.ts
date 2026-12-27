import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { loadConfig } from '../src/config.js';
import { ALLOWED_MIX_SCENARIOS, l7MixScenarios, validateScenarioParameters } from '../src/attacks/catalog.js';
import {
  createDefaultL7Runner,
  SQLI_VERIFICATION_PROBES,
  type SqliProofResult,
} from '../src/services/l7.js';

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  let raw = '';
  for await (const chunk of req) raw += chunk;
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

function sendJson(res: ServerResponse, status: number, body: Record<string, unknown>, headers: Record<string, string> = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

async function withMockServer(
  handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
  fn: (baseUrl: string) => Promise<void>,
) {
  const server = createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch(err => {
      sendJson(res, 500, { error: String(err) });
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

test('catalog validation for L7_SQLI defaults and bounds vs L7_DOS', () => {
  assert.deepEqual([...ALLOWED_MIX_SCENARIOS], ['S1', 'S2', 'S3', 'S5', 'L7_SQLI', 'L7_DOS']);

  const sqliDef = l7MixScenarios.find(s => s.id === 'L7_SQLI');
  assert.ok(sqliDef);
  assert.deepEqual(sqliDef.defaults, { duration_sec: 0, interval_ms: 400 });

  assert.deepEqual(validateScenarioParameters('L7_SQLI', {}), { duration_sec: 0, interval_ms: 400 });
  assert.deepEqual(validateScenarioParameters('L7_SQLI', { duration_sec: 0, interval_ms: 100 }), {
    duration_sec: 0,
    interval_ms: 100,
  });
  assert.deepEqual(validateScenarioParameters('L7_SQLI', { duration_sec: 30, interval_ms: 5000 }), {
    duration_sec: 30,
    interval_ms: 5000,
  });
  assert.throws(() => validateScenarioParameters('L7_SQLI', { duration_sec: -1 }));
  assert.throws(() => validateScenarioParameters('L7_SQLI', { duration_sec: 31 }));

  assert.deepEqual(validateScenarioParameters('L7_DOS', {}), { duration_sec: 8, interval_ms: 500 });
  assert.throws(() => validateScenarioParameters('L7_DOS', { duration_sec: 0 }));

  assert.equal(SQLI_VERIFICATION_PROBES.length, 5);
  assert.deepEqual(
    SQLI_VERIFICATION_PROBES.map(p => p.label),
    ['numeric_or', 'dquote_hash', 'squote_hash', 'union_3col', 'sqlite_dash_comment'],
  );
});

test('L3 OFF 7-step chain proves admin bypass, profile, and vault access', async () => {
  const seenLogins: string[] = [];
  await withMockServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/api/admin/vault') {
      const auth = req.headers.authorization;
      if (!auth) {
        return sendJson(res, 401, { message: 'Authentication required' });
      }
      assert.equal(auth, 'Bearer mock-admin-jwt');
      return sendJson(res, 200, {
        status: 'success',
        verified_session: { username: 'admin', role: 'admin', token_fingerprint: 'fp-abc123' },
        database: { tables: ['users', 'documents', 'audit_logs'], users_preview: [{ username: 'admin', role: 'admin', password_masked: 'a***' }] },
        mock_db_env: { raw_preview: 'DB_HOST=127.0.0.1\nDB_PASS=masked' },
      });
    }
    if (req.method === 'POST' && req.url === '/api/auth/login') {
      const body = await readJsonBody(req);
      const username = String(body.username || '');
      seenLogins.push(username);
      if (username === '1 OR 1=1' || username === 'admin" #') {
        return sendJson(res, 401, { message: 'Invalid credentials' });
      }
      if (username === "admin' #" || username === "' UNION SELECT 1,2,3 --") {
        return sendJson(res, 401, { message: 'SQLite lỗi cú pháp near token' });
      }
      if (username === "admin' --") {
        return sendJson(res, 200, { access_token: 'mock-admin-jwt', user: { username: 'admin', role: 'admin' } });
      }
    }
    if (req.method === 'GET' && req.url === '/api/admin/vault/env-file') {
      assert.equal(req.headers.authorization, 'Bearer mock-admin-jwt');
      const envContent = 'DB_HOST=127.0.0.1\nDB_PASS=masked\nLAB_VERIFICATION_TOKEN=PBL4-ADMIN-VAULT-VERIFIED-2026\n';
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Disposition': 'attachment; filename="lab-db-mock.env"',
      });
      res.end(envContent);
      return;
    }
    if (req.method === 'GET' && req.url === '/api/auth/profile') {
      assert.equal(req.headers.authorization, 'Bearer mock-admin-jwt');
      return sendJson(res, 200, { user: { username: 'admin', role: 'admin' } });
    }
    return sendJson(res, 404, { message: 'Not found' });
  }, async baseUrl => {
    const runner = createDefaultL7Runner(loadConfig({}));
    const ac = new AbortController();
    const res = await runner({
      scenario: 'L7_SQLI',
      targetAppUrl: baseUrl,
      durationMs: 0,
      parameters: { duration_sec: 0, interval_ms: 100 },
      signal: ac.signal,
    });

    assert.equal(res.outcome, 'OBSERVED');
    const proof = res.measurements.sqli_proof as SqliProofResult;
    assert.ok(proof);
    assert.equal(proof.verdict, 'PROVEN_ADMIN_BYPASS');
    assert.equal(proof.baseline_locked_401, true);
    assert.equal(proof.baseline_status, 401);
    assert.deepEqual(proof.probes.map(p => p.verdict), ['MISS', 'MISS', 'SQL_ERR', 'SQL_ERR', 'BYPASSED']);
    assert.equal(proof.profile_verified, true);
    assert.equal(proof.vault_accessed, true);
    assert.equal(proof.token_fingerprint, 'fp-abc123');
    assert.ok(proof.downloaded_file);
    assert.equal(proof.downloaded_file.filename, 'lab-db-mock.env');
    assert.ok(proof.downloaded_file.bytes > 0);
    assert.equal(seenLogins.length, 5);
    assert.equal(res.measurements.sent, 5);
  });
});

test('L3 ON clean 401 on all 5 probes yields BLOCKED_BY_SHIELD with zero SQL_ERR', async () => {
  await withMockServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/api/admin/vault') {
      return sendJson(res, 401, { message: 'Unauthorized' });
    }
    if (req.method === 'POST' && req.url === '/api/auth/login') {
      await readJsonBody(req);
      return sendJson(res, 401, { message: 'Sai tên đăng nhập hoặc mật khẩu' }, { 'x-l7-rule-id': 'L7-SQLI-001' });
    }
    return sendJson(res, 404, { message: 'Not found' });
  }, async baseUrl => {
    const runner = createDefaultL7Runner(loadConfig({}));
    const res = await runner({
      scenario: 'L7_SQLI',
      targetAppUrl: baseUrl,
      durationMs: 0,
      parameters: { duration_sec: 0, interval_ms: 100 },
      signal: new AbortController().signal,
    });

    assert.equal(res.outcome, 'BLOCKED');
    const proof = res.measurements.sqli_proof as SqliProofResult;
    assert.equal(proof.verdict, 'BLOCKED_BY_SHIELD');
    assert.equal(proof.baseline_locked_401, true);
    assert.equal(proof.vault_accessed, false);
    assert.equal(proof.probes.length, 5);
    assert.equal(proof.probes.filter(p => p.verdict === 'SQL_ERR').length, 0);
    assert.deepEqual(proof.probes.map(p => p.verdict), ['MISS', 'MISS', 'BLOCKED', 'BLOCKED', 'BLOCKED']);
  });
});

test('Auto-Block on probe 4 stops before probe 5 and yields IP_BANNED', async () => {
  let loginCalls = 0;
  await withMockServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/api/admin/vault') {
      return sendJson(res, 401, { message: 'Unauthorized' });
    }
    if (req.method === 'POST' && req.url === '/api/auth/login') {
      loginCalls += 1;
      await readJsonBody(req);
      if (loginCalls === 4) {
        return sendJson(
          res,
          403,
          { shield: 'L3_IP_BLOCKLIST_ACTIVE', reason: 'Repeated SQLi probes', rule_id: 'L7-IP-BAN' },
          { 'x-l7-blocked-by': 'L3_IP_BLOCKLIST_ACTIVE' },
        );
      }
      return sendJson(res, 401, { message: 'Unauthorized' });
    }
    return sendJson(res, 404, { message: 'Not found' });
  }, async baseUrl => {
    const runner = createDefaultL7Runner(loadConfig({}));
    const res = await runner({
      scenario: 'L7_SQLI',
      targetAppUrl: baseUrl,
      durationMs: 0,
      parameters: { duration_sec: 0, interval_ms: 100 },
      signal: new AbortController().signal,
    });

    assert.equal(res.outcome, 'BLOCKED');
    assert.equal(loginCalls, 4);
    const proof = res.measurements.sqli_proof as SqliProofResult;
    assert.equal(proof.verdict, 'IP_BANNED');
    assert.equal(proof.probes.length, 4);
    assert.equal(proof.probes[3]?.verdict, 'IP_BANNED');
  });
});

test('Mix mode sends X-PBL4 headers on every request and continues beyond 5 probes when durationMs > 0', async () => {
  const capturedHeaders: Array<Record<string, string | string[] | undefined>> = [];
  await withMockServer(async (req, res) => {
    capturedHeaders.push({
      campaign: req.headers['x-pbl4-campaign-id'],
      mode: req.headers['x-pbl4-mix-mode'],
      scenario: req.headers['x-pbl4-scenario'],
      phase: req.headers['x-pbl4-phase-index'],
    });
    if (req.method === 'GET' && req.url === '/api/admin/vault') {
      return sendJson(res, 401, { message: 'Unauthorized' });
    }
    if (req.method === 'POST' && req.url === '/api/auth/login') {
      await readJsonBody(req);
      return sendJson(res, 401, { message: 'Blocked' });
    }
    return sendJson(res, 404, { message: 'Not found' });
  }, async baseUrl => {
    const runner = createDefaultL7Runner(loadConfig({}));
    const res = await runner({
      scenario: 'L7_SQLI',
      targetAppUrl: baseUrl,
      durationMs: 600,
      parameters: { interval_ms: 100 },
      campaignId: 'camp-123',
      mixMode: 'concurrent',
      phaseIndex: 2,
      signal: new AbortController().signal,
    });

    const sent = Number(res.measurements.sent);
    assert.ok(sent > 5, `expected sent > 5 during mix continuation, got ${sent}`);
    assert.ok(capturedHeaders.length >= sent + 1);
    for (const h of capturedHeaders) {
      assert.equal(h.campaign, 'camp-123');
      assert.equal(h.mode, 'concurrent');
      assert.equal(h.scenario, 'L7_SQLI');
      assert.equal(h.phase, '2');
    }
  });
});
