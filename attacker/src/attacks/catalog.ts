import { InputError, integer } from '../config.js';
import type { DefenseLayer, HostScenario, L7Scenario, Scenario } from '../types.js';

export const hostScenarios = [
  {
    id: 'S1' as HostScenario,
    layer: 'L2' as DefenseLayer,
    name: 'SSH tới máy server',
    script: 'ssh_chain.py',
    description: 'Kết nối SSH thật tới Target Server và giữ phiên an toàn (sẵn sàng mở rộng thao tác hậu SSH).',
    defaults: { hold_sec: 5 },
  },
  {
    id: 'S2' as HostScenario,
    layer: 'L1' as DefenseLayer,
    name: 'ARP Spoofing (L2 MitM)',
    script: 'arp_spoof.py',
    description: 'ARP Reply thật tới Target, giả mạo IP Client. Chuyển tiếp IPv4 trên Attacker và gửi ARP khôi phục khi dừng.',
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

export function validateScenarioParameters(scenario: Scenario, raw: unknown): Record<string, number> {
  const parameters = raw ?? {};
  if (typeof parameters !== 'object' || !parameters || Array.isArray(parameters)) {
    throw new InputError(`parameters for ${scenario} must be an object`);
  }
  const p = parameters as Record<string, unknown>;
  if (scenario === 'S1') {
    if (Object.keys(p).some(k => k !== 'hold_sec')) throw new InputError('Unknown scenario parameter');
    return { hold_sec: integer(p.hold_sec ?? 5, 'hold_sec', 0, 30) };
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

export function validateStart(body: unknown): { scenario: Scenario; parameters: Record<string, number> } {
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
