import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import fs from 'fs';
import path from 'path';
import { AppModule } from './app.module';
import { envConfig, getLanIpv4Addresses } from './config/env.config';

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  app.set('trust proxy', true);
  const configuredClientDir = path.resolve(
    process.cwd(),
    process.env.TARGET_CLIENT_DIR || '../client/dist',
  );
  const clientDistCandidate = path.join(configuredClientDir, 'dist');
  const staticClientDir = fs.existsSync(
    path.join(clientDistCandidate, 'index.html'),
  )
    ? clientDistCandidate
    : configuredClientDir;
  app.useStaticAssets(staticClientDir);

  // 1. Cấu hình CORS cho mạng LAN 3 máy thật (reflect origin khi CORS_ORIGIN='*' để tương thích credentials: true)
  const rawCors = envConfig.corsOrigin.trim();
  const corsOrigin =
    rawCors === '*'
      ? true
      : rawCors.includes(',')
        ? rawCors.split(',').map((item) => item.trim())
        : rawCors;

  app.enableCors({
    origin: corsOrigin,
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE,OPTIONS',
    credentials: true,
    exposedHeaders: ['X-Security-Warning', 'X-L7-Rule-Id', 'X-L7-Blocked-By'],
  });

  // 2. Định tuyến API theo chuẩn /api/...
  app.setGlobalPrefix('api');

  // 3. Khởi tạo tài liệu tương tác OpenAPI / Swagger UI
  const swaggerConfig = new DocumentBuilder()
    .setTitle('ElectroShop Target Server API & Defense Testbed')
    .setDescription(
      'Hệ sinh thái API Backend NestJS cho ứng dụng thương mại điện tử ElectroShop và môi trường thử nghiệm phòng thủ mạng L3 (PBL4).',
    )
    .setVersion('1.0.0')
    .addBearerAuth(
      {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'JWT',
        name: 'Authorization',
        description:
          'Nhập Access Token JWT (thời hạn 30 ngày) nhận được từ API đăng nhập',
        in: 'header',
      },
      'JWT-auth',
    )
    .addTag(
      'Authentication',
      'Xác thực tài khoản, khai thác/chặn SQL Injection và cấp phát JWT',
    )
    .addTag(
      'Products',
      'Quản lý linh kiện, danh mục và bộ lọc thông số kỹ thuật',
    )
    .addTag('Cart', 'Quản lý giỏ hàng và đồng bộ badge Navbar [2]')
    .addTag('Documents', 'Tài liệu kỹ thuật Datasheets và Blueprint tuyệt mật')
    .addTag(
      'Defense',
      'Điều khiển Khiên L3 (Master Toggle, Anti-SQLi, Rate Limit, Sanitization)',
    )
    .addTag('Reports', 'Tác vụ xử lý báo cáo CPU nặng (Kịch bản L7 DoS)')
    .addTag('Files', 'Tải tài liệu và kiểm thử lỗ hổng Path Traversal')
    .addTag('System', 'Kiểm tra trạng thái máy chủ (health, ping latency)')
    .build();

  const document = SwaggerModule.createDocument(app, swaggerConfig);
  SwaggerModule.setup('api/docs', app, document, {
    customSiteTitle: 'ElectroShop API Docs - PBL4',
    swaggerOptions: {
      persistAuthorization: true,
    },
  });

  // 4. Tự động xuất file openapi.json sang thư mục docs/api/target-server/
  try {
    const docsApiDir = path.resolve(
      process.cwd(),
      '../../docs/api/target-server',
    );
    if (fs.existsSync(docsApiDir)) {
      fs.writeFileSync(
        path.join(docsApiDir, 'openapi.json'),
        JSON.stringify(document, null, 2),
      );
    }
  } catch {
    // Bỏ qua lỗi nếu không tìm thấy thư mục docs
  }

  // 5. Khởi động server lắng nghe trực tiếp trên giao diện mạng LAN (0.0.0.0:<PORT>)
  const host = envConfig.host;
  const port = envConfig.port;
  await app.listen(port, host);

  const lanIps = getLanIpv4Addresses();
  console.log(` Target Server listening on: http://${host}:${port}`);
  console.log(` Local Storefront / API:    http://127.0.0.1:${port}/api`);
  if (lanIps.length > 0) {
    for (const ip of lanIps) {
      console.log(` LAN Storefront / API:      http://${ip}:${port}  (API: /api, Docs: /api/docs)`);
    }
  }
  console.log(` God-View Telemetry Target: ${envConfig.godviewTelemetryUrl}`);
}
bootstrap();
