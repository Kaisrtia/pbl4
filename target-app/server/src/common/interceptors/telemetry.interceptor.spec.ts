import http from 'http';
import { of } from 'rxjs';
import {
  extractClientIp,
  getTelemetryDeliveryStats,
  TelemetryInterceptor,
} from './telemetry.interceptor';

describe('TelemetryInterceptor (LAN Delivery & S3 DDoS)', () => {
  describe('extractClientIp', () => {
    it('extracts first IPv4 from x-forwarded-for and strips ::ffff:', () => {
      expect(
        extractClientIp({
          headers: { 'x-forwarded-for': '::ffff:192.168.1.55, 10.0.0.1' },
          socket: { remoteAddress: '127.0.0.1' },
        }),
      ).toBe('192.168.1.55');
    });

    it('normalizes IPv6 loopback ::1 to 127.0.0.1', () => {
      expect(
        extractClientIp({
          headers: {},
          socket: { remoteAddress: '::1' },
        }),
      ).toBe('127.0.0.1');
    });
  });

  it('pushes telemetry payload with server_ip to God-View over HTTP', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const port = (mockHub.address() as any).port;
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
      await new Promise((r) => setTimeout(r, 150));

      expect(received).toHaveLength(1);
      expect(received[0].client_ip).toBe('192.168.1.66');
      expect(received[0].server_ip).toBe('192.168.1.20');
      expect(getTelemetryDeliveryStats().sent_count).toBeGreaterThan(beforeStats.sent_count);
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      if (prevLanIp === undefined) delete process.env.TARGET_LAN_IP;
      else process.env.TARGET_LAN_IP = prevLanIp;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });

  it('attaches L7-DOS-001 rule_id and X-L7-Rule-Id header on S3 DDoS alerts', async () => {
    const received: any[] = [];
    const mockHub = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => mockHub.listen(0, '127.0.0.1', resolve));
    const port = (mockHub.address() as any).port;
    const prevUrl = process.env.GODVIEW_TELEMETRY_URL;
    process.env.GODVIEW_TELEMETRY_URL = `http://127.0.0.1:${port}/api/telemetry`;

    try {
      const setHeader = vi.fn();
      const interceptor = new TelemetryInterceptor();
      const mockContext: any = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'GET',
            originalUrl: '/api/reports/analytics?iterations=80000',
            headers: { 'user-agent': 'PBL4-Attacker-S3-DDoS/1.0' },
            socket: { remoteAddress: '::ffff:192.168.1.66' },
            query: { iterations: '80000' },
            body: {},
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
          .intercept(mockContext, { handle: () => of({ server_load: 'HIGH' }) })
          .subscribe({ next: () => {}, error: reject, complete: resolve });
      });
      await new Promise((r) => setTimeout(r, 150));

      expect(setHeader).toHaveBeenCalledWith('X-L7-Rule-Id', 'L7-DOS-001');
      expect(received).toHaveLength(1);
      expect(received[0].rule_id).toBe('L7-DOS-001');
      expect(received[0].attack_tag).toBe('HEAVY_DOS');
    } finally {
      if (prevUrl === undefined) delete process.env.GODVIEW_TELEMETRY_URL;
      else process.env.GODVIEW_TELEMETRY_URL = prevUrl;
      await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    }
  });
});
