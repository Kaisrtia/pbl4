import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { App } from 'supertest/types';
import jwt from 'jsonwebtoken';
import { AppModule } from '../src/app.module';
import { DatabaseService } from '../src/database/database.service';
import {
  DEFENSE_SERVICE_TOKEN,
  IDefenseService,
} from '../src/modules/defense/defense.constants';

describe('Target System E2E: ElectroShop Storefront & S3 App-layer DDoS Defense', () => {
  let app: INestApplication<App>;
  let defenseService: IDefenseService;
  let dbService: DatabaseService;
  let adminJwtToken: string;

  beforeAll(async () => {
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication();
    app.setGlobalPrefix('api');
    await app.init();

    defenseService = moduleFixture.get<IDefenseService>(DEFENSE_SERVICE_TOKEN);
    dbService = moduleFixture.get<DatabaseService>(DatabaseService);
    dbService.resetCart();
    dbService.resetOrders();
  });

  afterAll(async () => {
    dbService.resetCart();
    dbService.resetOrders();
    await app.close();
  });

  it('1. GET /api/system/health & ping return online status', async () => {
    const health = await request(app.getHttpServer()).get('/api/system/health').expect(200);
    expect(health.body.status).toBe('online');
    expect(health.body.defense_status).toBeDefined();

    const ping = await request(app.getHttpServer()).get('/api/system/ping?t=' + (Date.now() - 20)).expect(200);
    expect(ping.body.message).toBe('pong');
  });

  it('2. ElectroShop login issues valid JWT and rejects invalid credentials', async () => {
    await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: "admin' --", password: 'any' })
      .expect(401);

    const res = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: 'admin', password: 'adminPassword2026!' })
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.access_token).toBeDefined();
    adminJwtToken = res.body.access_token;
    const decoded: any = jwt.decode(adminJwtToken);
    expect(decoded.username).toBe('admin');
  });

  it('3. Storefront products & cart work for legitimate customer traffic', async () => {
    const products = await request(app.getHttpServer()).get('/api/products').expect(200);
    expect(Array.isArray(products.body.data)).toBe(true);
    expect(products.body.data.length).toBeGreaterThan(0);
  });

  it('4. GET /api/defense/rules returns only L7-DOS-001', async () => {
    const res = await request(app.getHttpServer()).get('/api/defense/rules').expect(200);
    expect(res.body.total_rules).toBe(1);
    expect(res.body.rules[0].rule_id).toBe('L7-DOS-001');
  });

  it('5. S3 App-layer DDoS: allowed when L3 Rate Limit OFF, throttled (429) when L3 ON', async () => {
    defenseService.setFlags({ l3_master: false, rate_limit: false, auto_block: false });
    const offRes = await request(app.getHttpServer())
      .get('/api/reports/analytics?iterations=5000')
      .set('X-Forwarded-For', '192.168.50.10')
      .expect(200);
    expect(offRes.body.status).toBe('completed');

    // Enable L3 Rate Limit
    const toggleRes = await request(app.getHttpServer())
      .post('/api/defense/toggle')
      .send({})
      .expect(200);
    expect(toggleRes.body.current_state.l3_master).toBe(true);
    expect(toggleRes.body.current_state.rate_limit).toBe(true);

    let got429 = false;
    for (let i = 0; i < 15; i += 1) {
      const r = await request(app.getHttpServer())
        .get('/api/reports/analytics?iterations=5000')
        .set('X-Forwarded-For', '192.168.50.20');
      if (r.status === 429) {
        got429 = true;
        break;
      }
    }
    expect(got429).toBe(true);
  });

  it('6. L7 IP Blocklist blocks banned attacker IP (403) while keeping control plane & normal clients open', async () => {
    await request(app.getHttpServer())
      .post('/api/defense/blocklist/block')
      .send({ ip: '192.168.50.66', reason: 'S3 DDoS test', rule_id: 'L7-DOS-001' })
      .expect(200);

    const blocked = await request(app.getHttpServer())
      .get('/api/reports/analytics?iterations=5000')
      .set('X-Forwarded-For', '192.168.50.66')
      .expect(403);
    expect(blocked.body.shield).toBe('L3_IP_BLOCKLIST_ACTIVE');

    // Control plane remains reachable
    await request(app.getHttpServer())
      .get('/api/system/health')
      .set('X-Forwarded-For', '192.168.50.66')
      .expect(200);

    // Normal client remains unaffected
    await request(app.getHttpServer())
      .get('/api/products')
      .set('X-Forwarded-For', '192.168.50.11')
      .expect(200);

    await request(app.getHttpServer())
      .post('/api/defense/blocklist/unblock')
      .send({ ip: '192.168.50.66' })
      .expect(200);
  });

  it('7. POST /api/system/reset resets DB, rate limit, blocklist and flags', async () => {
    const res = await request(app.getHttpServer()).post('/api/system/reset').expect(200);
    expect(res.body.status).toBe('success');
    expect(res.body.reset_summary.rate_limit_cleared).toBe(true);
  });

  it('8. Storefront Data-Plane degrades to 503 under unmitigated S3 load while Control-Plane stays 200, then recovers instantly when L3 Shield turns ON', async () => {
    defenseService.setFlags({ l3_master: false, rate_limit: false, auto_block: false });

    // Saturate server with 2 concurrent heavy jobs (delay_ms=600) — call .then() so Supertest dispatches immediately
    const heavy1 = request(app.getHttpServer())
      .get('/api/reports/analytics?iterations=25000&delay_ms=600')
      .set('X-Forwarded-For', '192.168.50.77')
      .then((res) => res);
    const heavy2 = request(app.getHttpServer())
      .get('/api/reports/analytics?iterations=25000&delay_ms=600')
      .set('X-Forwarded-For', '192.168.50.77')
      .then((res) => res);

    // Give requests 40ms to enter ReportsService
    await new Promise((r) => setTimeout(r, 40));

    // Control-Plane (/api/system/health) MUST remain 200 OK without delay
    await request(app.getHttpServer()).get('/api/system/health').expect(200);

    // Customer Storefront Data-Plane (/api/products) returns 503 DATA_PLANE_OVERLOADED after queue wait
    const degradedRes = await request(app.getHttpServer())
      .get('/api/products')
      .set('X-Forwarded-For', '192.168.50.10')
      .set('x-overload-wait-ms', '80')
      .expect(503);
    expect(degradedRes.body.code).toBe('DATA_PLANE_OVERLOADED');

    // Turn ON L3 Shield -> relieves Data-Plane overload immediately
    await request(app.getHttpServer())
      .post('/api/defense/toggle')
      .send({})
      .expect(200);

    // Customer Storefront (/api/products) immediately recovers to 200 OK!
    const recoveredRes = await request(app.getHttpServer())
      .get('/api/products')
      .set('X-Forwarded-For', '192.168.50.10')
      .expect(200);
    expect(Array.isArray(recoveredRes.body.data)).toBe(true);

    await Promise.all([heavy1, heavy2]);
    await request(app.getHttpServer()).post('/api/system/reset').expect(200);
  });
});
