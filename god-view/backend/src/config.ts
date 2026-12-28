import fs from 'fs';
import path from 'path';
import dotenv from 'dotenv';
import { LanConfigManager } from './lan-config';

// Đọc file .env từ thư mục gốc hoặc local
const rootEnvPath = path.resolve(process.cwd(), '../../.env');
const localEnvPath = path.resolve(process.cwd(), '.env');

dotenv.config({ path: localEnvPath });
dotenv.config({ path: rootEnvPath });

const port = parseInt(process.env.PORT || process.env.GODVIEW_PORT || '4000', 10);

export const lanConfigManager = new LanConfigManager({ monitorPort: port });

export const config = {
  // Cổng server God-View (ưu tiên cổng 4000 theo yêu cầu)
  port,
  host: process.env.HOST || '0.0.0.0',
  nodeEnv: process.env.NODE_ENV || 'development',

  // URL kết nối động tới Target App trên Máy 1 (mặc định :18000 theo Fix-plan F1-T3)
  get targetAppUrl(): string {
    return lanConfigManager.getConfig().endpoints.target_app_url;
  },

  // URL kết nối động tới Defense Agent trên Máy 1 (TV2 L1/L2 & iptables)
  get targetAgentUrl(): string {
    return lanConfigManager.getConfig().endpoints.target_agent_url;
  },

  // URL kết nối động tới Attacker Controller trên Máy 2 (mặc định :19090 theo Fix-plan F3-T2)
  get attackerUrl(): string {
    return lanConfigManager.getConfig().endpoints.attacker_url;
  },

  // Kích thước tối đa của bộ đệm Ring Buffer trong RAM
  maxBufferSize: 300,

  // Đường dẫn tới thư mục frontend tĩnh (ưu tiên bản build Vite dist/)
  clientDir: (() => {
    const base = process.env.GODVIEW_FRONTEND_DIR || path.resolve(process.cwd(), '../frontend/dist');
    const distChild = path.join(base, 'dist');
    return fs.existsSync(path.join(distChild, 'index.html')) ? distChild : base;
  })(),
  attackSchema:
    process.env.ATTACK_EVENT_SCHEMA ||
    path.resolve(process.cwd(), '../../shared/schemas/attacker-event.schema.json'),

  // Địa chỉ IP động của các node trên mạng LAN 3 máy thật (không hardcode Docker IP)
  get nodes() {
    const ep = lanConfigManager.getConfig().endpoints;
    return {
      client: ep.client_ip,
      target: ep.target_ip,
      attacker: ep.attacker_ip,
      monitor: ep.monitor_ip,
    };
  },
};
