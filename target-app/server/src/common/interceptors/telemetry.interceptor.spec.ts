import http from 'http';
import { of } from 'rxjs';
import {
  extractClientIp,
  getTelemetryDeliveryStats,
  TelemetryInterceptor,
} from './telemetry.interceptor';

describe('TelemetryInterceptor (F1-T3 LAN Delivery)', () => {
  describe('extractClientIp', () => {
    it('should extract first IPv4 from x-forwarded-for chain and strip ::ffff:', () => {
      const ip = extractClientIp({
        headers: { 'x-forwarded-for': '::ffff:192.168.1.55, 10.0.0.1' },
        socket: { remoteAddress: '127.0.0.1' },
      });
      expect(ip).toBe('192.168.1.55');
    });

    it('should normalize IPv6 loopback ::1 to 127.0.0.1', () => {
      const ip = extractClientIp({
        headers: {},
        socket: { remoteAddress: '::1' },
      });
      expect(ip).toBe('127.0.0.1');
    });

    it('should strip ::ffff: prefix from socket remoteAddress on LAN', () => {
      const ip = extractClientIp({
        headers: {},
        socket: { remoteAddress: '::ffff:192.168.1.66' },
      });
      expect(ip).toBe('192.168.1.66');
    });

    it('should handle empty/unknown X-Forwarded-For entries, array headers, ports, and Docker NAT IPs', () => {
      expect(
        extractClientIp({
          headers: { 'x-forwarded-for': ' , unknown, ::FFFF:172.30.44.1:54321' },
          socket: { remoteAddress: '127.0.0.1' },
        }),
      ).toBe('172.30.44.1');

      expect(
        extractClientIp({
          headers: { 'x-forwarded-for': ['172.30.44.66, 172.30.44.1'] },
          socket: { remoteAddress: '172.30.44.1' },
        }),
      ).toBe('172.30.44.66');

      expect(
        extractClientIp({
          headers: { 'x-forwarded-for': '   ', 'x-real-ip': '[::1]:8080' },
          socket: { remoteAddress: '172.30.44.1' },
        }),
      ).toBe('127.0.0.1');
    });
  });

  it('should push L7 telemetry payload with server_ip to God-View over HTTP and update delivery stats', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const address = mockHub.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const prevUrl = process.env.GODVIEW_TELEMETRY_URL;
    const prevLanIp = process.env.TARGET_LAN_IP;
    process.env.GODVIEW_TELEMETRY_URL = `http://127.0.0.1:${port}/api/telemetry`;
    process.env.TARGET_LAN_IP = '192.168.1.20';

    try {
      const beforeStats = getTelemetryDeliveryStats();
      const interceptor = new TelemetryInterceptor();
      const mockContext: any = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'GET',
            originalUrl: '/api/products',
            headers: { 'user-agent': 'Vitest-LAN-Client/1.0' },
            socket: { remoteAddress: '::ffff:192.168.1.66' },
            query: {},
            body: {},
          }),
          getResponse: () => ({ statusCode: 200 }),
        }),
      };

      await new Promise<void>((resolve, reject) => {
        interceptor
          .intercept(mockContext, { handle: () => of({ items: [] }) })
          .subscribe({ next: () => {}, error: reject, complete: resolve });
      });

      // Chờ HTTP POST bất đồng bộ hoàn tất
      await new Promise((r) => setTimeout(r, 150));

      expect(received).toHaveLength(1);
      expect(received[0].client_ip).toBe('192.168.1.66');
      expect(received[0].server_ip).toBe('192.168.1.20');
      expect(received[0].endpoint).toBe('/api/products');

      const afterStats = getTelemetryDeliveryStats();
      expect(afterStats.sent_count).toBeGreaterThan(beforeStats.sent_count);
      expect(afterStats.last_sent_at).not.toBeNull();
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      if (prevLanIp === undefined) delete process.env.TARGET_LAN_IP;
      else process.env.TARGET_LAN_IP = prevLanIp;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });

  it('should attach standardized rule_id, rule_match, and X-L7-Rule-Id header on SQLi alerts (F2-T3)', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const address = mockHub.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const prevUrl = process.env.GODVIEW_TELEMETRY_URL;
    process.env.GODVIEW_TELEMETRY_URL = `http://127.0.0.1:${port}/api/telemetry`;

    try {
      const setHeader = vi.fn();
      const interceptor = new TelemetryInterceptor();
      const mockContext: any = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'POST',
            originalUrl: '/api/auth/login',
            headers: { 'user-agent': 'PBL4-L7-Attack-CLI/1.0' },
            socket: { remoteAddress: '::ffff:192.168.1.66' },
            query: {},
            body: { username: "admin' --", password: 'bypass' },
          }),
          getResponse: () => ({
            statusCode: 200,
            headersSent: false,
            setHeader,
            getHeaders: () => ({}),
          }),
        }),
      };

      await new Promise<void>((resolve, reject) => {
        interceptor
          .intercept(mockContext, { handle: () => of({ access_token: 'jwt' }) })
          .subscribe({ next: () => {}, error: reject, complete: resolve });
      });

      await new Promise((r) => setTimeout(r, 150));

      expect(setHeader).toHaveBeenCalledWith('X-L7-Rule-Id', 'L7-SQLI-001');
      expect(received).toHaveLength(1);
      expect(received[0].rule_id).toBe('L7-SQLI-001');
      expect(received[0].rule_match.client_ip).toBe('192.168.1.66');
      expect(received[0].rule_match.offending_payload).toContain("admin' --");
      expect(received[0].payload_summary.rule_id).toBe('L7-SQLI-001');
      expect(received[0].payload_summary.detected_patterns).toContain(
        'sql_quote_comment',
      );
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });

  it('EC-07: forwards Mix Campaign headers (X-PBL4-Campaign-Id, X-PBL4-Mix-Mode, X-PBL4-Phase-Index) to God-View', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const address = mockHub.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const prevUrl = process.env.GODVIEW_TELEMETRY_URL;
    process.env.GODVIEW_TELEMETRY_URL = `http://127.0.0.1:${port}/api/telemetry`;

    try {
      const interceptor = new TelemetryInterceptor();
      const mockContext: any = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'POST',
            originalUrl: '/api/auth/login',
            headers: {
              'user-agent': 'PBL4-L7-Attack-CLI/1.0',
              'x-pbl4-campaign-id': 'camp-22-12',
              'x-pbl4-mix-mode': 'rotation',
              'x-pbl4-phase-index': '3',
              'x-pbl4-scenario': 'L7_SQLI',
            },
            socket: { remoteAddress: '::ffff:192.168.1.66' },
            query: {},
            body: { username: "admin' --", password: 'x' },
          }),
          getResponse: () => ({
            statusCode: 401,
            headersSent: false,
            setHeader: vi.fn(),
            getHeaders: () => ({}),
          }),
        }),
      };

      await new Promise<void>((resolve, reject) => {
        interceptor
          .intercept(mockContext, { handle: () => of({ ok: false }) })
          .subscribe({ next: () => {}, error: reject, complete: resolve });
      });

      await new Promise((r) => setTimeout(r, 150));

      expect(received).toHaveLength(1);
      expect(received[0].metadata).toMatchObject({
        campaign_id: 'camp-22-12',
        mix_mode: 'rotation',
        phase_index: 3,
        scenario: 'L7_SQLI',
      });
      expect(received[0].payload_summary).toMatchObject({
        campaign_id: 'camp-22-12',
        mix_mode: 'rotation',
      });
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });

  it('flags SQLI_BYPASS access to /api/admin/vault as ADMIN_VAULT_EXFILTRATED', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const address = mockHub.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const prevUrl = process.env.GODVIEW_TELEMETRY_URL;
    process.env.GODVIEW_TELEMETRY_URL = `http://127.0.0.1:${port}/api/telemetry`;

    try {
      const interceptor = new TelemetryInterceptor();
      const mockContext: any = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'GET',
            originalUrl: '/api/admin/vault?view=full',
            headers: { 'user-agent': 'PBL4-L7-Attack-CLI/1.0' },
            socket: { remoteAddress: '::ffff:192.168.1.66' },
            query: { view: 'full' },
            body: {},
            user: {
              sub: 1,
              username: 'admin',
              role: 'admin',
              auth_method: 'SQLI_BYPASS',
            },
          }),
          getResponse: () => ({
            statusCode: 200,
            headersSent: false,
            setHeader: vi.fn(),
            getHeaders: () => ({}),
          }),
        }),
      };

      const mockVaultResponse = {
        status: 'success',
        verified_session: { username: 'admin', auth_method: 'SQLI_BYPASS' },
        database: { engine: 'SQLite3 (WAL)', tables: [] },
        mock_db_env: { source: 'sqlite:lab_db_env', entries: [] },
      };

      await new Promise<void>((resolve, reject) => {
        interceptor
          .intercept(mockContext, { handle: () => of(mockVaultResponse) })
          .subscribe({ next: () => {}, error: reject, complete: resolve });
      });

      await new Promise((r) => setTimeout(r, 150));

      expect(received).toHaveLength(1);
      expect(received[0].is_suspicious).toBe(true);
      expect(received[0].attack_tag).toBe('SQL_INJECTION');
      expect(received[0].defense_action).toBe('allowed');
      expect(received[0].payload_summary).toMatchObject({
        post_exploit: true,
        proof_stage: 'ADMIN_VAULT_EXFILTRATED',
        compromised_user: 'admin',
        compromised_role: 'admin',
        response_preview: {
          verified_session: mockVaultResponse.verified_session,
          database: mockVaultResponse.database,
          mock_db_env: mockVaultResponse.mock_db_env,
        },
      });
      expect(received[0].metadata).toMatchObject({
        post_exploit: true,
        proof_stage: 'ADMIN_VAULT_EXFILTRATED',
        compromised_user: 'admin',
        compromised_role: 'admin',
        response_preview: {
          verified_session: mockVaultResponse.verified_session,
          database: mockVaultResponse.database,
          mock_db_env: mockVaultResponse.mock_db_env,
        },
      });
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });

  it('flags SQLI_BYPASS access to /api/auth/profile as ADMIN_PROFILE_VERIFIED', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const address = mockHub.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const prevUrl = process.env.GODVIEW_TELEMETRY_URL;
    process.env.GODVIEW_TELEMETRY_URL = `http://127.0.0.1:${port}/api/telemetry`;

    try {
      const interceptor = new TelemetryInterceptor();
      const mockContext: any = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'GET',
            originalUrl: '/api/auth/profile',
            headers: { 'user-agent': 'PBL4-L7-Attack-CLI/1.0' },
            socket: { remoteAddress: '::ffff:192.168.1.66' },
            query: {},
            body: {},
            user: {
              sub: 1,
              username: 'admin',
              role: 'admin',
              auth_method: 'SQLI_BYPASS',
            },
          }),
          getResponse: () => ({
            statusCode: 200,
            headersSent: false,
            setHeader: vi.fn(),
            getHeaders: () => ({}),
          }),
        }),
      };

      await new Promise<void>((resolve, reject) => {
        interceptor
          .intercept(mockContext, { handle: () => of({ status: 'success' }) })
          .subscribe({ next: () => {}, error: reject, complete: resolve });
      });

      await new Promise((r) => setTimeout(r, 150));

      expect(received).toHaveLength(1);
      expect(received[0].is_suspicious).toBe(true);
      expect(received[0].attack_tag).toBe('SQL_INJECTION');
      expect(received[0].defense_action).toBe('allowed');
      expect(received[0].metadata).toMatchObject({
        post_exploit: true,
        proof_stage: 'ADMIN_PROFILE_VERIFIED',
        compromised_user: 'admin',
        compromised_role: 'admin',
      });
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });

  it('does not flag normal PASSWORD auth_method access to /api/admin/vault as suspicious', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const address = mockHub.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const prevUrl = process.env.GODVIEW_TELEMETRY_URL;
    process.env.GODVIEW_TELEMETRY_URL = `http://127.0.0.1:${port}/api/telemetry`;

    try {
      const interceptor = new TelemetryInterceptor();
      const mockContext: any = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'GET',
            originalUrl: '/api/admin/vault',
            headers: { 'user-agent': 'Vitest-Admin-Client/1.0' },
            socket: { remoteAddress: '::ffff:192.168.1.10' },
            query: {},
            body: {},
            user: {
              sub: 1,
              username: 'admin',
              role: 'admin',
              auth_method: 'PASSWORD',
            },
          }),
          getResponse: () => ({
            statusCode: 200,
            headersSent: false,
            setHeader: vi.fn(),
            getHeaders: () => ({}),
          }),
        }),
      };

      await new Promise<void>((resolve, reject) => {
        interceptor
          .intercept(mockContext, { handle: () => of({ status: 'success' }) })
          .subscribe({ next: () => {}, error: reject, complete: resolve });
      });

      await new Promise((r) => setTimeout(r, 150));

      expect(received).toHaveLength(1);
      expect(received[0].is_suspicious).toBe(false);
      expect(received[0].payload_summary.post_exploit).toBeUndefined();
      expect(received[0].metadata).toBeUndefined();
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });

  it('flags SQLI_BYPASS access to /api/admin/vault/env-file as ADMIN_VAULT_FILE_DOWNLOADED with response_preview', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const address = mockHub.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const prevUrl = process.env.GODVIEW_TELEMETRY_URL;
    process.env.GODVIEW_TELEMETRY_URL = `http://127.0.0.1:${port}/api/telemetry`;

    const envFileContent =
      '# SYNTHETIC LAB MOCK DB CONFIG (NO REAL SECRETS)\nLAB_VERIFICATION_TOKEN=PBL4-ADMIN-VAULT-VERIFIED-2026';

    try {
      const interceptor = new TelemetryInterceptor();
      const mockContext: any = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'GET',
            originalUrl: '/api/admin/vault/env-file',
            headers: { 'user-agent': 'PBL4-L7-Attack-CLI/1.0' },
            socket: { remoteAddress: '::ffff:192.168.1.66' },
            query: {},
            body: {},
            user: {
              sub: 1,
              username: 'admin',
              role: 'admin',
              auth_method: 'SQLI_BYPASS',
            },
          }),
          getResponse: () => ({
            statusCode: 200,
            headersSent: false,
            setHeader: vi.fn(),
            getHeaders: () => ({}),
          }),
        }),
      };

      await new Promise<void>((resolve, reject) => {
        interceptor
          .intercept(mockContext, { handle: () => of(envFileContent) })
          .subscribe({ next: () => {}, error: reject, complete: resolve });
      });

      await new Promise((r) => setTimeout(r, 150));

      expect(received).toHaveLength(1);
      expect(received[0].is_suspicious).toBe(true);
      expect(received[0].attack_tag).toBe('SQL_INJECTION');
      expect(received[0].defense_action).toBe('allowed');
      expect(received[0].payload_summary).toMatchObject({
        post_exploit: true,
        proof_stage: 'ADMIN_VAULT_FILE_DOWNLOADED',
        response_preview: {
          filename: 'lab-db-mock.env',
          bytes: Buffer.byteLength(envFileContent, 'utf8'),
          content: envFileContent,
        },
      });
      expect(received[0].metadata).toMatchObject({
        post_exploit: true,
        proof_stage: 'ADMIN_VAULT_FILE_DOWNLOADED',
        response_preview: {
          filename: 'lab-db-mock.env',
          bytes: Buffer.byteLength(envFileContent, 'utf8'),
          content: envFileContent,
        },
      });
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });
});
