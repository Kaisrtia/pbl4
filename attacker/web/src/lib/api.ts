import type { RunEventRecord, RunRecord } from './logClassification';

export interface ScenarioDefinition {
  id: string;
  layer?: string;
  name: string;
  description: string;
  defaults: Record<string, string | number>;
}

export interface ControllerConfig {
  target_ip: string;
  ssh_port: number;
  http_port: number;
  target_app_url: string;
  attacker_ip: string;
  execution_mode: 'real';
  telemetry: {
    pending: number;
    delivery_error?: string | null;
  };
}

export const TARGET_FILE_SUGGESTIONS = [
  'rd-confidential-hardware-blueprint.pdf',
  'sample_report.txt',
  'arduino-uno-r4-datasheet.pdf',
  'esp32-technical-reference.pdf',
  'hc-sr04-ultrasonic-pinout.pdf',
  'lm2596-buck-schematic.pdf',
];

export const DEFAULT_SCENARIOS: ScenarioDefinition[] = [
  {
    id: 'S1',
    layer: 'L2',
    name: 'SSH tới máy server',
    description:
      'Kết nối SSH thật tới Target Server, đọc file theo tên hoặc đường dẫn tùy chọn qua SFTP và giữ phiên.',
    defaults: { hold_sec: 5, target_file: 'rd-confidential-hardware-blueprint.pdf' },
  },
  {
    id: 'S2',
    layer: 'L1',
    name: 'ARP Spoofing (L2 MitM)',
    description:
      'ARP hai chiều giữa Target và Client, khôi phục ánh xạ từng phía khi kết thúc hoặc dừng.',
    defaults: { duration_sec: 8, interval_sec: 2, observe: 1 },
  },
  {
    id: 'S3',
    layer: 'L3',
    name: 'DDoS tầng ứng dụng (L7)',
    description:
      'Bắn đồng thời nhiều luồng HTTP nặng (GET /api/reports/analytics) kiểm chứng Khiên L3 Rate Limit & Auto-Block.',
    defaults: { concurrency: 6, duration_sec: 8, interval_ms: 200, iterations: 80000 },
  },
];

export function normalizeApiToken(raw: string): string {
  let clean = raw.trim();
  clean = clean.replace(/^(?:LAB_ATTACKER_TOKEN|ATTACKER_API_TOKEN)\s*=\s*/i, '');
  clean = clean.replace(/^Bearer\s+/i, '');
  clean = clean.replace(/^['"]|['"]$/g, '').trim();
  return clean;
}

export async function attackerApi<T = unknown>(
  token: string,
  path: string,
  method = 'GET',
  body?: unknown,
  timeoutMs = 5000,
): Promise<T> {
  const fullPath = path.startsWith('/') ? path : `/api/v1/${path}`;
  const cleanToken = normalizeApiToken(token);
  const headers: Record<string, string> = {};
  if (cleanToken) {
    headers.Authorization = `Bearer ${cleanToken}`;
  }
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(fullPath, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const data = (await res.json()) as Record<string, unknown>;
  if (!res.ok) {
    throw new Error((typeof data.error === 'string' && data.error) || `HTTP ${res.status}`);
  }
  return data as T;
}

export const controllerApi = {
  getScenarios: (token: string) => attackerApi<ScenarioDefinition[]>(token, 'scenarios'),
  getConfig: (token: string) => attackerApi<ControllerConfig>(token, 'config'),
  getPreflight: (token: string) => attackerApi<Record<string, unknown>>(token, 'preflight'),
  getRuns: (token: string) => attackerApi<RunRecord[]>(token, 'runs'),
  clearRuns: (token: string) =>
    attackerApi<{ cleared: number; active_kept?: boolean }>(token, 'runs', 'DELETE'),
  startRun: (token: string, scenario: string, parameters: Record<string, string | number>) =>
    attackerApi<RunRecord>(token, 'runs', 'POST', { scenario, parameters }),
  stopRun: (token: string, runId: string) =>
    attackerApi<RunRecord>(token, `runs/${runId}/stop`, 'POST', {}),
  getEvents: (token: string, runId: string) =>
    attackerApi<RunEventRecord[]>(token, `events?run_id=${encodeURIComponent(runId)}`),
};
