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

describe('Target System E2E: Defense Engine & Lab Scenarios', () => {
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

  it('1. GET /api/system/health - should return online status and initial defense flags', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/system/health')
      .expect(200);
    expect(res.body.status).toBe('online');
    expect(res.body.defense_status).toBeDefined();
  });

  it('2. GET /api/system/ping - should return pong and measure latency', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/system/ping?t=' + (Date.now() - 50))
      .expect(200);
    expect(res.body.message).toBe('pong');
    expect(res.body.latency_ms).toBeGreaterThanOrEqual(0);
  });

  it('3. POST /api/auth/login - SQL Injection BYPASS when L3 shield is OFF', async () => {
    defenseService.setFlags({ l3_master: false, anti_sqli: false });

    // Payload SQLi bypass login
    const res = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: "admin' --", password: 'any_dummy_password' })
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.user.username).toBe('admin');
    expect(res.body.sqli_bypassed).toBe(true);
    expect(res.body.defense_mode).toBe('VULNERABLE_RAW_SQL');
  });

  it('4. POST /api/defense/toggle - Toggle L3 Master Shield ON', async () => {
    const res = await request(app.getHttpServer())
      .post('/api/defense/toggle')
      .send({})
      .expect(200);
    expect(res.body.status).toBe('success');
    expect(res.body.current_state.l3_master).toBe(true);
    expect(res.body.current_state.anti_sqli).toBe(true);
  });

  it('5. POST /api/auth/login - SQL Injection BLOCKED when L3 shield is ON', async () => {
    defenseService.setFlags({ l3_master: true, anti_sqli: true });

    // Cùng payload đó nhưng phải bị chặn bằng mã 401
    await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: "admin' --", password: 'any_dummy_password' })
      .expect(401);
  });

  it('6. POST /api/auth/login - Standard login SUCCESS with valid credentials & 30-day JWT', async () => {
    const res = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: 'admin', password: 'adminPassword2026!' })
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.user.username).toBe('admin');
    expect(res.body.access_token).toBeDefined();

    adminJwtToken = res.body.access_token;

    // Giải mã JWT để kiểm tra thời hạn 30 ngày (30 * 24 * 3600 = 2,592,000 giây)
    const decoded: any = jwt.decode(adminJwtToken);
    expect(decoded).toBeDefined();
    expect(decoded.username).toBe('admin');
    expect(decoded.exp).toBeDefined();
    expect(decoded.iat).toBeDefined();

    const durationSeconds = decoded.exp - decoded.iat;
    const thirtyDaysInSeconds = 30 * 24 * 3600;
    expect(durationSeconds).toBe(thirtyDaysInSeconds);
  });

  it('7. GET /api/reports/analytics - Heavy CPU workload execution', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/reports/analytics?iterations=5000')
      .expect(200);

    expect(res.body.status).toBe('completed');
    expect(res.body.computation_time_ms).toBeGreaterThanOrEqual(0);
  });

  it('8. GET /api/files/download - Path Traversal BLOCKED when L3 shield is ON', async () => {
    defenseService.setFlags({ l3_master: true, input_sanitization: true });

    // Payload Path Traversal
    const res = await request(app.getHttpServer())
      .get('/api/files/download?name=../../etc/passwd')
      .expect(400);

    expect(res.body.shield).toBe('L3_INPUT_SANITIZATION_ACTIVE');
  });

  it('9. GET /api/products/categories - Return category pills with product counts (All: 6, MCU: 2, Sensor: 2, Power: 2)', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/products/categories')
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.data.total_products).toBe(6);
    expect(res.body.data.categories.length).toBe(3);

    const mcu = res.body.data.categories.find(
      (c: any) => c.slug === 'vi-dieu-khien',
    );
    expect(mcu).toBeDefined();
    expect(mcu.count).toBe(2);
  });

  it('10. GET /api/products - Return all 6 products with specs array', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/products')
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.total).toBe(6);
    expect(Array.isArray(res.body.data[0].specs)).toBe(true);
  });

  it('11. GET /api/products?category=vi-dieu-khien - Filter products by category slug', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/products?category=vi-dieu-khien')
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.total).toBe(2);
    expect(
      res.body.data.every((p: any) => p.category_slug === 'vi-dieu-khien'),
    ).toBe(true);
  });

  it('12. GET /api/products/sku/MCU-ARD-R4 - Get product details by SKU', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/products/sku/MCU-ARD-R4')
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.data.name).toBe('Arduino Uno R4 WiFi');
    expect(res.body.data.price).toBe(320000);
    expect(res.body.data.brand).toBe('Arduino SA Official');
    expect(res.body.data.specs).toContain('Cortex-M4');
  });

  it('13. GET /api/cart - Return initial seeded cart matching UI badge (2 items, 345,000 VND)', async () => {
    const res = await request(app.getHttpServer()).get('/api/cart').expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.data.total_items).toBe(2);
    expect(res.body.data.total_price).toBe(345000);
    expect(res.body.data.items.length).toBe(2);
    expect(res.body.data.items[0].name).toBe('Arduino Uno R4 WiFi');
  });

  it('14. POST /api/cart - Add a new product to cart and increase badge count', async () => {
    const res = await request(app.getHttpServer())
      .post('/api/cart')
      .send({ productId: 2, quantity: 1 })
      .expect(201);

    expect(res.body.status).toBe('success');
    expect(res.body.data.total_items).toBe(3);
    const esp32 = res.body.data.items.find((i: any) => i.product_id === 2);
    expect(esp32).toBeDefined();
    expect(esp32.name).toBe('ESP32-WROOM-32D DevBoard');
  });

  it('15. PATCH /api/cart/items/:id - Update cart item quantity', async () => {
    // Lấy id của món đầu tiên
    const currentCart = await request(app.getHttpServer()).get('/api/cart');
    const firstItem = currentCart.body.data.items[0];

    const res = await request(app.getHttpServer())
      .patch(`/api/cart/items/${firstItem.id}`)
      .send({ quantity: 3 })
      .expect(200);

    expect(res.body.status).toBe('success');
    const updatedItem = res.body.data.items.find(
      (i: any) => i.id === firstItem.id,
    );
    expect(updatedItem.quantity).toBe(3);
  });

  it('16. DELETE /api/cart/items/:id - Remove item from cart', async () => {
    const currentCart = await request(app.getHttpServer()).get('/api/cart');
    const esp32Item = currentCart.body.data.items.find(
      (i: any) => i.product_id === 2,
    );

    const res = await request(app.getHttpServer())
      .delete(`/api/cart/items/${esp32Item.id}`)
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.data.items.some((i: any) => i.product_id === 2)).toBe(
      false,
    );
  });

  it('17. GET /api/documents - Return public documents list (4 datasheets, confidential hidden)', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/documents')
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.total).toBe(4);
    expect(res.body.data.every((d: any) => d.is_confidential === false)).toBe(
      true,
    );
  });

  it('18. GET /api/documents?include_confidential=true - Return all documents including confidential', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/documents?include_confidential=true')
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.total).toBe(5);
    const confidentialDoc = res.body.data.find(
      (d: any) => d.is_confidential === true,
    );
    expect(confidentialDoc).toBeDefined();
    expect(confidentialDoc.file_name).toBe(
      'rd-confidential-hardware-blueprint.pdf',
    );
  });

  it('19. GET /api/documents/5/download - Confidential download BLOCKED when L3 shield is ON', async () => {
    defenseService.setFlags({ l3_master: true, input_sanitization: true });

    const res = await request(app.getHttpServer())
      .get('/api/documents/5/download')
      .expect(403);

    expect(res.body.shield).toBe('L3_CONFIDENTIAL_POLICY_ACTIVE');
  });

  it('20. GET /api/documents/5/download - Confidential download LEAKED when L3 shield is OFF', async () => {
    defenseService.setFlags({ l3_master: false, input_sanitization: false });

    const res = await request(app.getHttpServer())
      .get('/api/documents/5/download')
      .expect(200);

    expect(res.headers['x-security-warning']).toBe(
      'Confidential-Document-Exfiltrated-Shield-Off',
    );
    const fileContent =
      res.text || (res.body ? res.body.toString('utf-8') : '');
    expect(fileContent).toContain(
      'FLAG{PBL4_PATH_TRAVERSAL_AND_CONFIDENTIAL_DOC_LEAKED}',
    );
  });

  it('21. GET /api/auth/profile - 401 Unauthorized when missing JWT token', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/auth/profile')
      .expect(401);

    expect(res.body.message).toContain('Authorization');
  });

  it('22. GET /api/auth/profile - 200 OK with authenticated user profile when JWT provided', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/auth/profile')
      .set('Authorization', `Bearer ${adminJwtToken}`)
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.user).toBeDefined();
    expect(res.body.user.username).toBe('admin');
    expect(res.body.user.role).toBe('admin');
  });

  it('23. POST /api/cart/checkout - 401 Unauthorized when missing JWT token', async () => {
    const res = await request(app.getHttpServer())
      .post('/api/cart/checkout')
      .send({ shippingAddress: 'Test Address' })
      .expect(401);

    expect(res.body.message).toContain('Authorization');
  });

  it('24. POST /api/cart/checkout - 201 Created and empties cart when valid JWT provided', async () => {
    // Đảm bảo có ít nhất 1 sản phẩm trong giỏ trước khi thanh toán
    await request(app.getHttpServer())
      .post('/api/cart')
      .send({ productId: 1, quantity: 2 });

    const res = await request(app.getHttpServer())
      .post('/api/cart/checkout')
      .set('Authorization', `Bearer ${adminJwtToken}`)
      .send({ shippingAddress: '123 ĐH Bách Khoa, Đà Nẵng' })
      .expect(201);

    expect(res.body.status).toBe('success');
    expect(res.body.order).toBeDefined();
    expect(res.body.order.order_code).toMatch(/^ORD-/);
    expect(res.body.order.status).toBe('COMPLETED');
    expect(res.body.order.items.length).toBeGreaterThan(0);

    // Kiểm tra giỏ hàng đã được xóa sạch sau khi thanh toán thành công
    const cartRes = await request(app.getHttpServer())
      .get('/api/cart')
      .expect(200);
    expect(cartRes.body.data.total_items).toBe(0);
  });

  it('checkout only purchases the visible session cart and preserves another session of the same user', async () => {
    dbService.query('INSERT INTO cart_items (user_id, session_id, product_id, quantity) VALUES (?, ?, ?, ?)', [1, 'other-browser', 2, 3]);
    await request(app.getHttpServer()).post('/api/cart')
      .set('x-session-id', 'checkout-browser').send({ productId: 1, quantity: 1 }).expect(201);
    const result = await request(app.getHttpServer()).post('/api/cart/checkout')
      .set('x-session-id', 'checkout-browser').set('Authorization', `Bearer ${adminJwtToken}`)
      .send({ shippingAddress: 'Session isolation regression' }).expect(201);
    expect(result.body.order.total_items).toBe(1);
    expect(result.body.order.items).toHaveLength(1);
    expect(result.body.order.items[0].product_id).toBe(1);
    const other = await request(app.getHttpServer()).get('/api/cart').set('x-session-id', 'other-browser').expect(200);
    expect(other.body.data.total_items).toBe(3);
    const current = await request(app.getHttpServer()).get('/api/cart').set('x-session-id', 'checkout-browser').expect(200);
    expect(current.body.data.total_items).toBe(0);
  });

  it('25. GET /api/cart/orders - 200 OK returns order history for logged-in user', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/cart/orders')
      .set('Authorization', `Bearer ${adminJwtToken}`)
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.total).toBeGreaterThanOrEqual(1);
    expect(res.body.data[0].order_code).toMatch(/^ORD-/);
    expect(Array.isArray(res.body.data[0].items)).toBe(true);
  });

  it('26. POST /api/system/reset - 1-touch clean reset restores DB, clears rate limits, and resets defense flags', async () => {
    // 1. Thay đổi trạng thái khiên sang ON
    defenseService.setFlags({ l3_master: true, anti_sqli: true });
    expect(defenseService.getStatus().l3_master).toBe(true);

    // 2. Gọi endpoint reset
    const res = await request(app.getHttpServer())
      .post('/api/system/reset')
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.reset_summary.database.clearedTables).toBeDefined();
    expect(res.body.reset_summary.rate_limit_cleared).toBe(true);

    // 3. Kiểm tra flags đã được khôi phục về mặc định của file cấu hình
    expect(defenseService.getStatus().l3_master).toBe(
      res.body.reset_summary.defense_flags_reset.l3_master,
    );
    expect(defenseService.getStatus().anti_sqli).toBe(
      res.body.reset_summary.defense_flags_reset.anti_sqli,
    );

    // 4. Kiểm tra giỏ hàng đã được re-seed 2 sản phẩm mẫu
    const cartRes = await request(app.getHttpServer()).get('/api/cart').expect(200);
    expect(cartRes.body.data.total_items).toBe(2);

    // 5. Kiểm tra bảng orders đã được dọn sạch
    const ordersRes = await request(app.getHttpServer())
      .get('/api/cart/orders')
      .set('Authorization', `Bearer ${adminJwtToken}`)
      .expect(200);
    expect(ordersRes.body.total).toBe(0);
  });

  it('27. GET /api/defense/rules - returns standardized L7 detection rule catalog (Task F2-T3)', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/defense/rules')
      .expect(200);

    expect(res.body.status).toBe('success');
    expect(res.body.layer).toBe('L7_APPLICATION');
    expect(res.body.total_rules).toBe(6);
    expect(res.body.rules.map((r: any) => r.rule_id)).toEqual(
      expect.arrayContaining([
        'L7-SQLI-001',
        'L7-CMDI-001',
        'L7-TRAV-001',
        'L7-EXFIL-001',
        'L7-DOS-001',
        'L7-BRUTE-001',
      ]),
    );
  });

  it('28. Manual L7 IP Blocklist API blocks attacker IP with 403 while keeping control-plane open (Task F3-T3)', async () => {
    const attackerIp = '192.168.50.66';

    // 1. Block IP thủ công tại tầng L7
    const blockRes = await request(app.getHttpServer())
      .post('/api/defense/blocklist/block')
      .send({ ip: attackerIp, reason: 'Manual E2E block' })
      .expect(200);
    expect(blockRes.body.entry.ip).toBe(attackerIp);
    expect(blockRes.body.entry.mode).toBe('MANUAL');

    // 2. Request từ IP bị chặn vào API nghiệp vụ phải bị trả về 403 L3_IP_BLOCKLIST_ACTIVE
    const blockedReq = await request(app.getHttpServer())
      .get('/api/products')
      .set('x-forwarded-for', attackerIp)
      .expect(403);
    expect(blockedReq.body.shield).toBe('L3_IP_BLOCKLIST_ACTIVE');
    expect(blockedReq.body.block_mode).toBe('MANUAL');

    // 3. Control-plane (/api/defense/blocklist, /api/system/health) vẫn luôn truy cập được
    const listRes = await request(app.getHttpServer())
      .get('/api/defense/blocklist')
      .set('x-forwarded-for', attackerIp)
      .expect(200);
    expect(listRes.body.total_blocked).toBe(1);

    // 4. Unblock IP -> truy cập lại bình thường 200 OK
    await request(app.getHttpServer())
      .post('/api/defense/blocklist/unblock')
      .send({ ip: attackerIp })
      .expect(200);

    await request(app.getHttpServer())
      .get('/api/products')
      .set('x-forwarded-for', attackerIp)
      .expect(200);
  });

  it('29. L7 Auto-Block automatically bans attacker IP after threshold violations and clears on 1-touch reset (Task F3-T3)', async () => {
    const attackerIp = '192.168.50.77';

    // Bật độc lập auto_block (giả lập lớp mạng L1 & các cờ L3 khác đang TẮT / bị lọt qua)
    await request(app.getHttpServer())
      .post('/api/defense/set')
      .send({
        l3_master: false,
        anti_sqli: false,
        rate_limit: false,
        input_sanitization: false,
        auto_block: true,
      })
      .expect(200);

    // 3 lần vi phạm luật L7 liên tiếp từ attackerIp (ngưỡng mặc định = 3)
    for (let i = 0; i < 3; i++) {
      await request(app.getHttpServer())
        .post('/api/auth/login')
        .set('x-forwarded-for', attackerIp)
        .send({ username: "admin' --", password: 'x' });
    }

    // Request thứ 4 từ attackerIp phải bị chặn đứng 403 bởi L7 Auto-Block
    const blocked = await request(app.getHttpServer())
      .get('/api/products')
      .set('x-forwarded-for', attackerIp)
      .expect(403);
    expect(blocked.body.shield).toBe('L3_IP_BLOCKLIST_ACTIVE');
    expect(blocked.body.block_mode).toBe('AUTO');

    // Reset 1-chạm phải dọn sạch L7 IP Blocklist
    const resetRes = await request(app.getHttpServer())
      .post('/api/system/reset')
      .expect(200);
    expect(resetRes.body.reset_summary.l7_blocklist_cleared).toBe(true);

    // Sau khi reset, attackerIp được gỡ ban và gọi /api/products thành công
    await request(app.getHttpServer())
      .get('/api/products')
      .set('x-forwarded-for', attackerIp)
      .expect(200);
  });

  it('30. Independent L3 Defense-in-Depth isolates attacker IP without disrupting legitimate client IP and resets within 3s SLA (Task F4-T3)', async () => {
    const attackerIp = '192.168.60.66';
    const legitClientIp = '192.168.60.10';

    // Bật Khiên L3 + L7 Auto-Block độc lập (giả lập lớp mạng L1/L2 đang TẮT)
    await request(app.getHttpServer())
      .post('/api/defense/set')
      .send({
        l3_master: true,
        anti_sqli: true,
        rate_limit: true,
        input_sanitization: true,
        auto_block: true,
      })
      .expect(200);

    // Kẻ tấn công bắn 3 đòn khác nhau đều bị Khiên L3 chặn và tích lũy vi phạm
    await request(app.getHttpServer())
      .post('/api/auth/login')
      .set('x-forwarded-for', attackerIp)
      .send({ username: "admin' --", password: 'x' })
      .expect(401);

    await request(app.getHttpServer())
      .get('/api/system/network-ping?host=127.0.0.1;%20id')
      .set('x-forwarded-for', attackerIp)
      .expect(400);

    await request(app.getHttpServer())
      .get('/api/files/download?name=../../package.json')
      .set('x-forwarded-for', attackerIp)
      .expect(400);

    // Sau 3 vi phạm, IP attacker bị ban tại L7 (403 AUTO), còn Client hợp lệ vẫn mua hàng 200 OK
    const blockedAttacker = await request(app.getHttpServer())
      .get('/api/products')
      .set('x-forwarded-for', attackerIp)
      .expect(403);
    expect(blockedAttacker.body.shield).toBe('L3_IP_BLOCKLIST_ACTIVE');
    expect(blockedAttacker.body.block_mode).toBe('AUTO');

    const legitRes = await request(app.getHttpServer())
      .get('/api/products')
      .set('x-forwarded-for', legitClientIp)
      .expect(200);
    expect(legitRes.body.data.length).toBeGreaterThanOrEqual(6);

    // Reset 1-chạm hoàn tất trong < 3s SLA và xóa sạch L7 blocklist
    const startMs = Date.now();
    const resetRes = await request(app.getHttpServer())
      .post('/api/system/reset')
      .expect(200);
    const elapsedMs = Date.now() - startMs;

    expect(elapsedMs).toBeLessThan(3000);
    expect(resetRes.body.reset_summary.l7_blocklist_cleared).toBe(true);
    expect(resetRes.body.reset_summary.l7_blocklist_reset.cleared_ips).toBe(1);
  });

  it('31. Concurrency: Toggle L3 and Reset Lab stay responsive (<1s) with no SQLite WAL lock during 15x Heavy CPU DoS burst', async () => {
    // Khởi chạy listener TCP thật trên cổng ngẫu nhiên để kiểm thử concurrency thực tế
    await app.listen(0, '127.0.0.1');
    const addr = app.getHttpServer().address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const baseUrl = `http://127.0.0.1:${port}`;

    await fetch(`${baseUrl}/api/defense/set`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        l3_master: false,
        anti_sqli: false,
        rate_limit: false,
        input_sanitization: false,
        auto_block: false,
      }),
    });

    // Bắn 15 request Heavy CPU DoS (iterations=50000) song song
    const dosBurst = Array.from({ length: 15 }, () =>
      fetch(`${baseUrl}/api/reports/analytics?iterations=50000`).then(
        async (res) => ({ status: res.status, body: await res.json() }),
      ),
    );

    // Đợi một nhịp ngắn để các job SHA-256 bắt đầu chạy trên event loop
    await new Promise((r) => setTimeout(r, 20));

    // Đồng thời gửi Toggle L3 + Reset Lab giống như điều khiển từ God-View
    const toggleStart = Date.now();
    const toggleHttp = await fetch(`${baseUrl}/api/defense/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    const toggleMs = Date.now() - toggleStart;
    const toggleBody: any = await toggleHttp.json();

    const resetStart = Date.now();
    const resetHttp = await fetch(`${baseUrl}/api/system/reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    const resetMs = Date.now() - resetStart;
    const resetBody: any = await resetHttp.json();

    expect(toggleHttp.status).toBe(200);
    expect(toggleBody.status).toBe('success');
    expect(toggleMs).toBeLessThan(1000);
    expect(resetHttp.status).toBe(200);
    expect(resetBody.status).toBe('success');
    expect(resetMs).toBeLessThan(1000);

    // Toàn bộ 15 request DoS đều kết thúc gọn (200 completed/aborted_by_reset hoặc 429 khi Toggle L3 bật kịp lúc), không treo socket
    const burstResponses = await Promise.all(dosBurst);
    expect(burstResponses).toHaveLength(15);
    for (const r of burstResponses) {
      expect([200, 429]).toContain(r.status);
      if (r.status === 200) {
        expect(['completed', 'aborted_by_reset']).toContain(r.body.status);
      } else {
        expect(r.body.shield).toBe('L3_RATE_LIMIT_ACTIVE');
      }
    }

    // Xác minh DB & cart sạch sẽ sau khi reset giữa đợt DoS
    const cartHttp = await fetch(`${baseUrl}/api/cart`);
    const cartBody: any = await cartHttp.json();
    expect(cartHttp.status).toBe(200);
    expect(cartBody.data.total_items).toBe(2);
  });

  it('28. EC-03 & EC-04: rejects malformed non-string login payload with 400 and detects password-field SQLi tautology', async () => {
    defenseService.setFlags({
      l3_master: false,
      anti_sqli: false,
      rate_limit: false,
      input_sanitization: false,
      auto_block: false,
    });

    // Malformed DTO must return 400 Bad Request, never 500 TypeError
    await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: null, password: 123 })
      .expect(400);

    await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({})
      .expect(400);

    // Password-field SQLi empty-string tautology bypass when L3 OFF must set sqli_bypassed=true & X-L7-Rule-Id
    const resOff = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: 'admin', password: "' OR ''='" })
      .expect(200);
    expect(resOff.body.sqli_bypassed).toBe(true);
    expect(resOff.headers['x-l7-rule-id']).toBe('L7-SQLI-001');

    // Same payload blocked with 401 when Anti-SQLi L3 is ON
    defenseService.setFlags({ l3_master: true, anti_sqli: true });
    const resOn = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: 'admin', password: "' OR ''='" })
      .expect(401);
    expect(resOn.headers['x-l7-rule-id']).toBe('L7-SQLI-001');
  });

  it('29. EC-01: normalizes malformed Heavy CPU DoS query params (NaN/trailing junk) without NaN response', async () => {
    defenseService.setFlags({
      l3_master: false,
      anti_sqli: false,
      rate_limit: false,
      input_sanitization: false,
      auto_block: false,
    });

    const resNan = await request(app.getHttpServer())
      .get('/api/reports/analytics?iterations=not_a_number&delay_ms=bad')
      .expect(200);
    expect(resNan.body.status).toBe('completed');
    expect(resNan.body.requested_iterations).toBe(100000);

    const resJunk = await request(app.getHttpServer())
      .get('/api/reports/analytics?iterations=2000000abc')
      .expect(200);
    expect(resJunk.body.status).toBe('completed');
    expect(resJunk.body.requested_iterations).toBe(100000);
  });

  it('30. L7 Concurrent Mix resilience: simultaneous SQLi + Heavy DoS under L3 ON preserves health & defense control plane', async () => {
    await request(app.getHttpServer()).post('/api/system/reset').send({}).expect(200);
    defenseService.setFlags({
      l3_master: true,
      anti_sqli: true,
      rate_limit: true,
      input_sanitization: true,
      auto_block: false,
    });

    const mixIp = '10.66.16.200';
    const sqliWave = Array.from({ length: 6 }, () =>
      request(app.getHttpServer())
        .post('/api/auth/login')
        .set('X-Forwarded-For', mixIp)
        .set('X-PBL4-Campaign-Id', 'e2e-concurrent-mix')
        .set('X-PBL4-Mix-Mode', 'concurrent')
        .send({ username: "admin' --", password: 'x' }),
    );
    const dosWave = Array.from({ length: 6 }, () =>
      request(app.getHttpServer())
        .get('/api/reports/analytics?iterations=60000')
        .set('X-Forwarded-For', mixIp)
        .set('X-PBL4-Campaign-Id', 'e2e-concurrent-mix')
        .set('X-PBL4-Mix-Mode', 'concurrent'),
    );
    const healthProbe = request(app.getHttpServer())
      .get('/api/system/health')
      .set('X-Forwarded-For', mixIp);

    const [sqliResults, dosResults, healthRes] = await Promise.all([
      Promise.all(sqliWave),
      Promise.all(dosWave),
      healthProbe,
    ]);

    expect(healthRes.status).toBe(200);
    expect(healthRes.body.status).toBe('online');
    expect(sqliResults.every((r) => r.status === 401 || r.status === 429)).toBe(true);
    expect(dosResults.some((r) => r.status === 429)).toBe(true);
  });

  it('31. GET /api/admin/vault - enforces RBAC (401 without token even L3 OFF, 403 for alice, 200 for admin) and survives /api/system/reset', async () => {
    defenseService.setFlags({
      l3_master: false,
      anti_sqli: false,
      rate_limit: false,
      input_sanitization: false,
      auto_block: false,
    });

    // 1. 401 when missing token even with L3 OFF
    await request(app.getHttpServer()).get('/api/admin/vault').expect(401);

    // 2. 403 when authenticated as non-admin user (alice)
    const aliceLogin = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: 'alice', password: 'aliceSecretPassword' })
      .expect(200);
    const aliceRes = await request(app.getHttpServer())
      .get('/api/admin/vault')
      .set('Authorization', `Bearer ${aliceLogin.body.access_token}`)
      .expect(403);
    expect(aliceRes.body.required_role).toBe('admin');
    expect(aliceRes.body.actual_role).toBe('user');

    // 3. 200 when authenticated as admin via SQLi bypass
    const sqliLogin = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: "admin' --", password: 'ignored' })
      .expect(200);
    const vaultRes = await request(app.getHttpServer())
      .get('/api/admin/vault')
      .set('Authorization', `Bearer ${sqliLogin.body.access_token}`)
      .expect(200);

    expect(vaultRes.headers['x-auth-method']).toBe('SQLI_BYPASS');
    expect(vaultRes.headers['x-privileged-access']).toBe('ADMIN_VAULT');
    expect(vaultRes.body.verified_session.auth_method).toBe('SQLI_BYPASS');
    expect(vaultRes.body.mock_db_env.entries).toHaveLength(5);
    expect(vaultRes.body.mock_db_env.raw_preview).toContain(
      'LAB_VERIFICATION_TOKEN=PBL4-ADMIN-VAULT-VERIFIED-2026',
    );
    const adminUser = vaultRes.body.database.users_masked.find(
      (u: any) => u.username === 'admin',
    );
    expect(adminUser.password_masked).toBe('adm***26!');

    // 4. Reset preserves 5 lab_db_env rows
    const resetRes = await request(app.getHttpServer())
      .post('/api/system/reset')
      .send({})
      .expect(200);
    expect(resetRes.body.reset_summary.database.lab_db_env).toBe(5);
    expect(resetRes.body.reset_summary.database.clearedTables).toContain(
      'lab_db_env',
    );
  });

  it('32. GET /api/admin/vault/env-file - enforces RBAC and downloads lab-db-mock.env text/plain for admin JWT', async () => {
    defenseService.setFlags({
      l3_master: false,
      anti_sqli: false,
      rate_limit: false,
      input_sanitization: false,
      auto_block: false,
    });

    // 401 without token
    await request(app.getHttpServer())
      .get('/api/admin/vault/env-file')
      .expect(401);

    // 403 for alice
    const aliceLogin = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: 'alice', password: 'aliceSecretPassword' })
      .expect(200);
    await request(app.getHttpServer())
      .get('/api/admin/vault/env-file')
      .set('Authorization', `Bearer ${aliceLogin.body.access_token}`)
      .expect(403);

    // 200 text/plain attachment for admin JWT
    const sqliLogin = await request(app.getHttpServer())
      .post('/api/auth/login')
      .send({ username: "admin' --", password: 'ignored' })
      .expect(200);
    const fileRes = await request(app.getHttpServer())
      .get('/api/admin/vault/env-file')
      .set('Authorization', `Bearer ${sqliLogin.body.access_token}`)
      .expect(200);

    expect(fileRes.headers['content-type']).toContain('text/plain');
    expect(fileRes.headers['content-disposition']).toBe(
      'attachment; filename="lab-db-mock.env"',
    );
    expect(fileRes.headers['x-auth-method']).toBe('SQLI_BYPASS');
    expect(fileRes.headers['x-privileged-access']).toBe('ADMIN_VAULT_FILE');
    expect(fileRes.text).toContain(
      'LAB_VERIFICATION_TOKEN=PBL4-ADMIN-VAULT-VERIFIED-2026',
    );
  });
});
