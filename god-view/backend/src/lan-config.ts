import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  LanDeploymentMode,
  LanNodeEndpoints,
  LanTopologyConfig,
} from '@shared/schemas';
import { isValidIpv4OrHost } from '../../../shared/schemas/lan-v2';

export interface LanConfigPatch {
  deployment_mode?: LanDeploymentMode;
  target_ip?: string;
  target_app_url?: string;
  target_agent_url?: string;
  attacker_ip?: string;
  attacker_url?: string;
  monitor_ip?: string;
  client_ip?: string;
  whitelist_ips?: string[];
}

/**
 * Tự động phát hiện các địa chỉ IPv4 LAN/Wi-Fi thật của Máy 3 (Windows / Linux / macOS)
 * Ưu tiên các dải mạng LAN thật (192.168.x.x, 10.x.x.x, 172.16-31.x.x), bỏ qua loopback & link-local 169.254.x.x
 */
export function detectLocalLanIps(): string[] {
  const interfaces = os.networkInterfaces();
  const preferred: string[] = [];
  const fallback: string[] = [];

  for (const [name, entries] of Object.entries(interfaces)) {
    if (!entries) continue;
    const lowerName = name.toLowerCase();
    const isVirtual =
      lowerName.includes('docker') ||
      lowerName.includes('vethernet') ||
      lowerName.includes('wsl') ||
      lowerName.includes('vmware') ||
      lowerName.includes('virtualbox') ||
      lowerName.includes('vbox') ||
      lowerName.includes('loopback');

    for (const entry of entries) {
      if (entry.family !== 'IPv4' || entry.internal) continue;
      if (entry.address.startsWith('169.254.')) continue;
      if (isVirtual) {
        fallback.push(entry.address);
      } else {
        preferred.push(entry.address);
      }
    }
  }

  const unique = [...new Set([...preferred, ...fallback])];
  return unique.length > 0 ? unique : ['127.0.0.1'];
}

function normalizeHttpUrl(raw: string, fallbackIp: string, fallbackPort: number): string {
  const trimmed = raw.trim();
  if (!trimmed) return `http://${fallbackIp}:${fallbackPort}`;
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  const withProto = hasScheme ? trimmed : `http://${trimmed}`;
  try {
    const parsed = new URL(withProto);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Only http/https URLs are allowed');
    }
    return parsed.origin;
  } catch {
    throw new Error(`URL không hợp lệ: "${raw}"`);
  }
}

function extractHostFromUrl(urlStr: string, fallback: string): string {
  try {
    return new URL(urlStr).hostname || fallback;
  } catch {
    return fallback;
  }
}

function buildWhitelist(monitorIp: string, extra?: string[]): string[] {
  const base = ['127.0.0.1', '::1', monitorIp, ...(extra || [])]
    .map((ip) => ip.trim())
    .filter((ip) => ip.length > 0);
  return [...new Set(base)];
}

export class LanConfigManager {
  private current: LanTopologyConfig;
  private readonly persistPath: string | null;
  private readonly listeners = new Set<(cfg: LanTopologyConfig) => void>();

  constructor(options?: {
    monitorPort?: number;
    persistPath?: string | null;
  }) {
    const detectedIps = detectLocalLanIps();
    const primaryMonitorIp = process.env.MONITOR_IP?.trim() || detectedIps[0] || '127.0.0.1';
    const monitorPort =
      options?.monitorPort ?? parseInt(process.env.PORT || process.env.GODVIEW_PORT || '4000', 10);

    // Xác định đường dẫn lưu cấu hình động (không load file cũ khi chạy unit/integration test với PORT=0)
    if (options && 'persistPath' in options) {
      this.persistPath = options.persistPath ?? null;
    } else if (process.env.LAN_CONFIG_PATH === 'none' || process.env.PORT === '0') {
      this.persistPath = null;
    } else {
      this.persistPath =
        process.env.LAN_CONFIG_PATH ||
        path.resolve(process.cwd(), '.data/lan-config.json');
    }

    const deploymentMode: LanDeploymentMode =
      process.env.LAB_DEPLOYMENT_MODE === 'docker-lab' ? 'docker-lab' : 'lan-3-machines';

    // Cổng chuẩn theo Fix-plan.xlsx: Target :18000, Defense Agent :18080, Attacker :19090, Monitor :4000
    const defaultTargetPort = parseInt(process.env.TARGET_PORT || process.env.SERVER_PORT || '18000', 10);
    const defaultAgentPort = parseInt(process.env.TARGET_AGENT_PORT || '18080', 10);
    const defaultAttackerPort = parseInt(process.env.ATTACKER_PORT || '19090', 10);

    const envTargetUrl = process.env.TARGET_APP_URL?.trim();
    const envTargetIp =
      process.env.TARGET_IP?.trim() ||
      process.env.SERVER_IP?.trim() ||
      (envTargetUrl ? extractHostFromUrl(envTargetUrl, '192.168.1.101') : '192.168.1.101');

    const targetAppUrl = envTargetUrl
      ? normalizeHttpUrl(envTargetUrl, envTargetIp, defaultTargetPort)
      : `http://${envTargetIp}:${defaultTargetPort}`;

    const envAgentUrl = process.env.TARGET_AGENT_URL?.trim();
    const targetAgentUrl = envAgentUrl
      ? normalizeHttpUrl(envAgentUrl, envTargetIp, defaultAgentPort)
      : `http://${envTargetIp}:${defaultAgentPort}`;

    const envAttackerUrl = process.env.ATTACKER_URL?.trim();
    const envAttackerIp =
      process.env.ATTACKER_IP?.trim() ||
      process.env.HACKER_IP?.trim() ||
      (envAttackerUrl ? extractHostFromUrl(envAttackerUrl, '192.168.1.102') : '192.168.1.102');

    const attackerUrl = envAttackerUrl
      ? normalizeHttpUrl(envAttackerUrl, envAttackerIp, defaultAttackerPort)
      : `http://${envAttackerIp}:${defaultAttackerPort}`;

    // Trên mô hình 3 máy thật, lưu lượng Client hợp lệ có thể đi từ Máy 3 (Monitor) nếu không cấu hình CLIENT_IP riêng
    const envClientIp = process.env.CLIENT_IP?.trim() || primaryMonitorIp;

    const extraWhitelist = (process.env.MONITOR_WHITELIST_IPS || '')
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);

    this.current = {
      schema_version: '2.0',
      deployment_mode: deploymentMode,
      endpoints: {
        target_ip: envTargetIp,
        target_app_url: targetAppUrl,
        target_agent_url: targetAgentUrl,
        attacker_ip: envAttackerIp,
        attacker_url: attackerUrl,
        monitor_ip: primaryMonitorIp,
        monitor_port: monitorPort,
        client_ip: envClientIp,
        whitelist_ips: buildWhitelist(primaryMonitorIp, extraWhitelist),
      },
      config_source: 'env',
      updated_at: new Date().toISOString(),
    };

    this.loadPersistedConfig();
  }

  private loadPersistedConfig() {
    if (!this.persistPath || !fs.existsSync(this.persistPath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.persistPath, 'utf8')) as Partial<LanTopologyConfig>;
      if (!raw || typeof raw !== 'object' || !raw.endpoints) return;
      const ep = raw.endpoints as Partial<LanNodeEndpoints>;
      const merged = this.applyPatchInternal(
        {
          deployment_mode: raw.deployment_mode,
          target_ip: ep.target_ip,
          target_app_url: ep.target_app_url,
          target_agent_url: ep.target_agent_url,
          attacker_ip: ep.attacker_ip,
          attacker_url: ep.attacker_url,
          monitor_ip: ep.monitor_ip,
          client_ip: ep.client_ip,
          whitelist_ips: ep.whitelist_ips,
        },
        'runtime_file',
        false,
      );
      this.current = merged;
    } catch {
      // Nếu file local bị hỏng thì giữ nguyên cấu hình từ .env
    }
  }

  private persistToDisk() {
    if (!this.persistPath) return;
    try {
      fs.mkdirSync(path.dirname(this.persistPath), { recursive: true });
      fs.writeFileSync(this.persistPath, JSON.stringify(this.current, null, 2), 'utf8');
    } catch {
      // Không làm sập server nếu môi trường chỉ đọc
    }
  }

  getConfig(): LanTopologyConfig {
    return {
      ...this.current,
      endpoints: {
        ...this.current.endpoints,
        whitelist_ips: [...this.current.endpoints.whitelist_ips],
      },
    };
  }

  getDetectedMonitorIps(): string[] {
    return detectLocalLanIps();
  }

  onChange(listener: (cfg: LanTopologyConfig) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  update(patch: LanConfigPatch): LanTopologyConfig {
    const updated = this.applyPatchInternal(patch, 'ui_override', true);
    this.current = updated;
    this.persistToDisk();
    for (const listener of this.listeners) {
      listener(this.getConfig());
    }
    return this.getConfig();
  }

  private applyPatchInternal(
    patch: LanConfigPatch,
    source: 'runtime_file' | 'ui_override',
    strict: boolean,
  ): LanTopologyConfig {
    const prev = this.current.endpoints;

    let deploymentMode = this.current.deployment_mode;
    if (patch.deployment_mode === 'lan-3-machines' || patch.deployment_mode === 'docker-lab') {
      deploymentMode = patch.deployment_mode;
    }

    let targetIp = prev.target_ip;
    if (typeof patch.target_ip === 'string' && patch.target_ip.trim()) {
      if (!isValidIpv4OrHost(patch.target_ip)) {
        if (strict) throw new Error(`target_ip không hợp lệ: "${patch.target_ip}"`);
      } else {
        targetIp = patch.target_ip.trim();
      }
    }

    let targetAppUrl = prev.target_app_url;
    if (typeof patch.target_app_url === 'string' && patch.target_app_url.trim()) {
      targetAppUrl = normalizeHttpUrl(patch.target_app_url, targetIp, 18000);
      if (!patch.target_ip) {
        targetIp = extractHostFromUrl(targetAppUrl, targetIp);
      }
    } else if (typeof patch.target_ip === 'string' && patch.target_ip.trim()) {
      // Tự động cập nhật host trong target_app_url giữ nguyên port cũ khi user chỉ đổi target_ip
      try {
        const parsed = new URL(prev.target_app_url);
        const port = parsed.port ? `:${parsed.port}` : '';
        targetAppUrl = `${parsed.protocol}//${targetIp}${port}`;
      } catch {
        targetAppUrl = `http://${targetIp}:18000`;
      }
    }

    let targetAgentUrl = prev.target_agent_url;
    if (typeof patch.target_agent_url === 'string' && patch.target_agent_url.trim()) {
      targetAgentUrl = normalizeHttpUrl(patch.target_agent_url, targetIp, 18080);
    } else if (typeof patch.target_ip === 'string' && patch.target_ip.trim()) {
      try {
        const parsed = new URL(prev.target_agent_url);
        const port = parsed.port ? `:${parsed.port}` : '';
        targetAgentUrl = `${parsed.protocol}//${targetIp}${port}`;
      } catch {
        targetAgentUrl = `http://${targetIp}:18080`;
      }
    }

    let attackerIp = prev.attacker_ip;
    if (typeof patch.attacker_ip === 'string' && patch.attacker_ip.trim()) {
      if (!isValidIpv4OrHost(patch.attacker_ip)) {
        if (strict) throw new Error(`attacker_ip không hợp lệ: "${patch.attacker_ip}"`);
      } else {
        attackerIp = patch.attacker_ip.trim();
      }
    }

    let attackerUrl = prev.attacker_url;
    if (typeof patch.attacker_url === 'string' && patch.attacker_url.trim()) {
      attackerUrl = normalizeHttpUrl(patch.attacker_url, attackerIp, 19090);
      if (!patch.attacker_ip) {
        attackerIp = extractHostFromUrl(attackerUrl, attackerIp);
      }
    } else if (typeof patch.attacker_ip === 'string' && patch.attacker_ip.trim()) {
      try {
        const parsed = new URL(prev.attacker_url);
        const port = parsed.port ? `:${parsed.port}` : '';
        attackerUrl = `${parsed.protocol}//${attackerIp}${port}`;
      } catch {
        attackerUrl = `http://${attackerIp}:19090`;
      }
    }

    let monitorIp = prev.monitor_ip;
    if (typeof patch.monitor_ip === 'string' && patch.monitor_ip.trim()) {
      if (!isValidIpv4OrHost(patch.monitor_ip)) {
        if (strict) throw new Error(`monitor_ip không hợp lệ: "${patch.monitor_ip}"`);
      } else {
        monitorIp = patch.monitor_ip.trim();
      }
    }

    let clientIp = prev.client_ip;
    if (typeof patch.client_ip === 'string' && patch.client_ip.trim()) {
      if (!isValidIpv4OrHost(patch.client_ip)) {
        if (strict) throw new Error(`client_ip không hợp lệ: "${patch.client_ip}"`);
      } else {
        clientIp = patch.client_ip.trim();
      }
    }

    const extraWhitelist = Array.isArray(patch.whitelist_ips)
      ? patch.whitelist_ips.filter((item): item is string => typeof item === 'string' && isValidIpv4OrHost(item))
      : prev.whitelist_ips;

    return {
      schema_version: '2.0',
      deployment_mode: deploymentMode,
      endpoints: {
        target_ip: targetIp,
        target_app_url: targetAppUrl,
        target_agent_url: targetAgentUrl,
        attacker_ip: attackerIp,
        attacker_url: attackerUrl,
        monitor_ip: monitorIp,
        monitor_port: prev.monitor_port,
        client_ip: clientIp,
        whitelist_ips: buildWhitelist(monitorIp, extraWhitelist),
      },
      config_source: source,
      updated_at: new Date().toISOString(),
    };
  }
}
