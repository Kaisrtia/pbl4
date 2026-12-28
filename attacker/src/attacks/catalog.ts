import { InputError, integer } from '../config.js';
import type { DefenseLayer, HostScenario, L7Scenario, Scenario } from '../types.js';

export const DEFAULT_TARGET_FILE = 'rd-confidential-hardware-blueprint.pdf';
export const TARGET_APP_DEMO_FILES = [
  'rd-confidential-hardware-blueprint.pdf',
  'sample_report.txt',
  'arduino-uno-r4-datasheet.pdf',
  'esp32-technical-reference.pdf',
  'hc-sr04-ultrasonic-pinout.pdf',
  'lm2596-buck-schematic.pdf',
] as const;

function safeTargetFile(value: unknown, name: string): string {
  if (typeof value !== 'string') throw new InputError(`${name} must be a path string`);
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 512 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new InputError(`${name} must be a non-empty file path (max 512 chars, no control characters)`);
  }
  return trimmed;
}

export const hostScenarios = [
  {
    id: 'S1' as HostScenario,
    layer: 'L2' as DefenseLayer,
    name: 'SSH tới máy server',
    script: 'ssh_chain.py',
    description: 'Kết nối SSH thật tới Target Server, đọc file theo tên hoặc đường dẫn tùy chọn qua SFTP và giữ phiên.',
    defaults: { hold_sec: 5, target_file: DEFAULT_TARGET_FILE },
  },
  {
    id: 'S2' as HostScenario,
    layer: 'L1' as DefenseLayer,
    name: 'ARP Spoofing (L2 MitM)',
    script: 'arp_spoof.py',
    description: 'ARP hai chiều giữa Target và Client. Chuyển tiếp IPv4 trên Attacker, khôi phục ánh xạ từng phía khi kết thúc hoặc dừng.',
    defaults: { duration_sec: 8, interval_sec: 2, observe: 1 },
  },
] as const;

export const l7Scenarios = [
  {
    id: 'S3' as L7Scenario,
    layer: 'L3' as DefenseLayer,
    name: 'DDoS tầng ứng dụng (L7)',
    description: 'Bắn đồng thời nhiều luồng HTTP nặng (GET /api/reports/analytics) kiểm chứng Khiên L3 Rate Limit & Auto-Block.',
    defaults: { concurrency: 6, duration_sec: 8, interval_ms: 200, iterations: 80000 },
  },
] as const;

export const ALLOWED_SCENARIOS: readonly Scenario[] = ['S1', 'S2', 'S3'] as const;

export function isL7Scenario(scenario: Scenario): scenario is L7Scenario {
  return scenario === 'S3';
}

export function scenarioLayer(scenario: Scenario): DefenseLayer {
  const host = hostScenarios.find(s => s.id === scenario);
  if (host) return host.layer;
  return 'L3';
}

export function scenarioCatalog() {
  return [
    ...hostScenarios.map(({ script: _, ...s }) => ({ ...s, execution_mode: 'real' as const })),
    ...l7Scenarios.map(s => ({ ...s, execution_mode: 'real' as const })),
  ];
}

export function validateScenarioParameters(scenario: Scenario, raw: unknown): Record<string, number | string> {
  const parameters = raw ?? {};
  if (typeof parameters !== 'object' || !parameters || Array.isArray(parameters)) {
    throw new InputError(`parameters for ${scenario} must be an object`);
  }
  const p = parameters as Record<string, unknown>;
  if (scenario === 'S1') {
    const allowed = new Set(['hold_sec', 'target_file', 'plant_backdoor', 'backdoor_port']);
    if (Object.keys(p).some(k => !allowed.has(k))) throw new InputError('Unknown scenario parameter');
    const out: Record<string, number | string> = {
      hold_sec: integer(p.hold_sec ?? 5, 'hold_sec', 0, 30),
      target_file: safeTargetFile(p.target_file ?? DEFAULT_TARGET_FILE, 'target_file'),
    };
    if (p.plant_backdoor !== undefined) {
      out.plant_backdoor = integer(p.plant_backdoor, 'plant_backdoor', 0, 1);
    }
    if (p.backdoor_port !== undefined) {
      out.backdoor_port = integer(p.backdoor_port, 'backdoor_port', 1024, 65535);
    }
    return out;
  }
  if (scenario === 'S2') {
    const allowed = new Set(['duration_sec', 'interval_sec', 'observe']);
    if (Object.keys(p).some(k => !allowed.has(k))) throw new InputError('Unknown scenario parameter');
    return {
      duration_sec: integer(p.duration_sec ?? 8, 'duration_sec', 1, 15),
      interval_sec: integer(p.interval_sec ?? 2, 'interval_sec', 1, 5),
      observe: integer(p.observe ?? 1, 'observe', 0, 1),
    };
  }
  // S3: Application-layer DDoS
  const allowed = new Set(['concurrency', 'duration_sec', 'interval_ms', 'iterations']);
  if (Object.keys(p).some(k => !allowed.has(k))) throw new InputError('Unknown scenario parameter');
  return {
    concurrency: integer(p.concurrency ?? 6, 'concurrency', 1, 20),
    duration_sec: integer(p.duration_sec ?? 8, 'duration_sec', 1, 30),
    interval_ms: integer(p.interval_ms ?? 200, 'interval_ms', 50, 5000),
    iterations: integer(p.iterations ?? 80000, 'iterations', 10000, 200000),
  };
}

export function validateStart(body: unknown): { scenario: Scenario; parameters: Record<string, number | string> } {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new InputError('Expected a JSON object');
  const b = body as Record<string, unknown>;
  if (Object.keys(b).some(k => !['scenario', 'parameters'].includes(k))) throw new InputError('Unknown request field');
  const scenarioId = b.scenario;
  if (typeof scenarioId !== 'string' || !ALLOWED_SCENARIOS.includes(scenarioId as Scenario)) {
    throw new InputError(`scenario must be one of ${ALLOWED_SCENARIOS.join(', ')}`);
  }
  const scenario = scenarioId as Scenario;
  return { scenario, parameters: validateScenarioParameters(scenario, b.parameters) };
}
