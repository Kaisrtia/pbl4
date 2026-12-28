import { isIP } from 'node:net';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';

export const attackerRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function resolveDefaultSshKey(env: NodeJS.ProcessEnv): string {
  const explicit = (env.LAB_SSH_KEY_FILE || '').trim();
  if (explicit) return explicit;
  const homes = [...(env.SUDO_USER ? [`/home/${env.SUDO_USER}`] : []), homedir()];
  const candidates = [
    '/run/lab-secrets/id_ed25519',
    ...homes.flatMap(h => [resolve(h, '.ssh/id_ed25519'), resolve(h, '.ssh/id_rsa')]),
  ];
  return candidates.find(existsSync) || '/run/lab-secrets/id_ed25519';
}
export class InputError extends Error {}
export function integer(value: unknown, name: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max)
    throw new InputError(`${name} must be an integer between ${min} and ${max}`);
  return value;
}
export function loadConfig(env: NodeJS.ProcessEnv = process.env) {
  const port = (name: string, fallback: number) => integer(Number(env[name] ?? fallback), name, 1, 65535);
  const ip = (name: string, fallback: string) => {
    const value = env[name] || fallback;
    if (isIP(value) !== 4) throw new Error(`${name} must be an IPv4 address`);
    return value;
  };
  const targetIp = ip('SERVER_IP', '172.20.0.20');
  const attackerIp = ip('HACKER_IP', '172.20.0.66');
  const telemetryUrl = env.GODVIEW_TELEMETRY_URL || `http://${env.GODVIEW_IP || '172.20.0.99'}:${env.GODVIEW_BACKEND_PORT || '8080'}/api/events/attack`;
  const url = new URL(telemetryUrl);
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Telemetry requires http(s)');
  const httpPort = port('SERVER_PORT', 8000);
  const targetAppUrl = env.TARGET_APP_URL || `http://${targetIp}:${httpPort}`;
  const appUrl = new URL(targetAppUrl);
  if (!['http:', 'https:'].includes(appUrl.protocol)) throw new Error('TARGET_APP_URL requires http(s)');
  const sandbox = env.LAB_SANDBOX || '/home/lab/pbl4-lab';
  if (!/^\/[a-zA-Z0-9_./-]+$/.test(sandbox) || sandbox.split('/').includes('..') || sandbox === '/')
    throw new Error('LAB_SANDBOX must be an absolute dedicated lab directory');
  const rawDocsDir = (env.TARGET_DOCS_DIR || '').trim();
  if (rawDocsDir && (!rawDocsDir.startsWith('/') || /[\x00-\x1f\x7f]/.test(rawDocsDir)))
    throw new Error('TARGET_DOCS_DIR must be a valid absolute path');
  return {
    host: env.ATTACKER_BIND || '127.0.0.1',
    port: port('HACKER_API_PORT', 9000),
    attackerIp, targetIp,
    arp: {
      client_ip: env.S2_CLIENT_IP || env.S5_CLIENT_IP || env.CLIENT_IP || env.GODVIEW_IP || '',
      interface: env.S2_INTERFACE || env.S5_INTERFACE || '',
      target_mac: env.S2_TARGET_MAC || env.S5_TARGET_MAC || '',
      client_mac: env.S2_CLIENT_MAC || env.S5_CLIENT_MAC || '',
    },
    httpPort, sshPort: port('TARGET_SSH_PORT', 22),
    targetAppUrl,
    telemetryUrl,
    apiToken: (env.ATTACKER_API_TOKEN || env.LAB_ATTACKER_TOKEN || '').trim(),
    python: env.PYTHON_BIN || 'python3',
    scriptsDir: resolve(attackerRoot, 'scripts'),
    dataDir: resolve(env.ATTACKER_DATA_DIR || resolve(attackerRoot, '.data')),
    ssh: {
      username: env.LAB_SSH_USER || 'lab',
      known_hosts: (env.LAB_KNOWN_HOSTS || '').trim() || (existsSync('/run/lab-secrets/known_hosts') ? '/run/lab-secrets/known_hosts' : ''),
      key_file: resolveDefaultSshKey(env),
      password_file: env.LAB_SSH_PASSWORD_FILE || '',
      sandbox,
      target_docs_dir: rawDocsDir,
    },
    limits: { concurrency: 20, duration_sec: 30, hold_sec: 30 },
  };
}
export type Config = ReturnType<typeof loadConfig>;
export function loadEnvFiles() {
  for (const path of [
    resolve(attackerRoot, '.env'),
    resolve(attackerRoot, '../.env'),
    resolve(attackerRoot, '../integration/.env.local'),
  ]) {
    if (existsSync(path)) process.loadEnvFile(path);
  }
}
