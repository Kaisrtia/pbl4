import dotenv from 'dotenv';
import os from 'os';
import path from 'path';

// Nạp file .env từ thư mục server nếu có
dotenv.config({ path: path.resolve(process.cwd(), '.env') });

export function getLanIpv4Addresses(): string[] {
  const interfaces = os.networkInterfaces();
  const ips: string[] = [];
  for (const entries of Object.values(interfaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === 'IPv4' && !entry.internal) {
        ips.push(entry.address);
      }
    }
  }
  return ips;
}

const detectedLanIps = getLanIpv4Addresses();

export const envConfig = {
  // 1. Mạng & Máy chủ (Native LAN 3 máy thật)
  host: process.env.HOST || '0.0.0.0',
  port: parseInt(process.env.PORT || '8000', 10),
  nodeEnv: process.env.NODE_ENV || 'development',
  corsOrigin: process.env.CORS_ORIGIN || '*',
  targetLanIp:
    process.env.TARGET_LAN_IP || detectedLanIps[0] || '127.0.0.1',
  lanIps: detectedLanIps,

  // 2. Xác thực JWT
  jwtSecret: process.env.JWT_SECRET || 'pbl4_devsec_super_secret_jwt_key_2026!',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '30d',

  // 3. Cơ sở dữ liệu & Tập tin
  databasePath: process.env.DATABASE_PATH || './data/devsec.sqlite',
  dbBusyTimeoutMs: parseInt(process.env.DB_BUSY_TIMEOUT_MS || '5000', 10),
  publicFilesDir: process.env.PUBLIC_FILES_DIR || './data/public',

  // 4. Khiên L3 (Trạng thái khởi tạo)
  initialDefense: {
    l3Master: process.env.DEFENSE_L3_ENABLED === 'true',
    antiSqli: process.env.DEFENSE_ANTI_SQLI === 'true',
    rateLimit: process.env.DEFENSE_RATE_LIMIT === 'true',
    inputSanitization: process.env.DEFENSE_INPUT_SANITIZATION === 'true',
    autoBlock: process.env.DEFENSE_AUTO_BLOCK === 'true',
  },

  // 5. Ngưỡng Rate Limiting
  rateLimit: {
    windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '5000', 10),
    maxRequests: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS || '10', 10),
  },

  // 6. Ngưỡng L7 Auto-Block / Dynamic IP Ban (Task F3-T3)
  autoBlock: {
    violationThreshold: parseInt(
      process.env.L7_AUTOBLOCK_THRESHOLD || '3',
      10,
    ),
    windowMs: parseInt(process.env.L7_AUTOBLOCK_WINDOW_MS || '30000', 10),
    banDurationMs: parseInt(
      process.env.L7_AUTOBLOCK_BAN_MS || '60000',
      10,
    ),
  },

  // 7. God-View Telemetry Hub (Máy 3 qua mạng LAN)
  godviewTelemetryUrl:
    process.env.GODVIEW_TELEMETRY_URL || 'http://localhost:4000/api/telemetry',
  godviewTimeoutMs: parseInt(process.env.GODVIEW_TIMEOUT_MS || '1500', 10),
  telemetryIncludeClientBot:
    process.env.TELEMETRY_INCLUDE_CLIENT_BOT === 'true',
};
