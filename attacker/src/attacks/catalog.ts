import { InputError, integer } from '../config.js';
import type { DefenseLayer, L7Scenario, MixMode, MixScenario } from '../types.js';

export const scenarios = [
  { id: 'S1', layer: 'L2' as DefenseLayer, name: 'Chuỗi SSH lab', script: 'ssh_chain.py', description: 'SSH thật; reconnect, giữ phiên và thao tác tệp mẫu có phạm vi. Không cài backdoor hoặc xóa log hệ thống.', defaults: { hold_sec: 5 } },
  { id: 'S2', layer: 'L1' as DefenseLayer, name: 'SYN có giới hạn', script: 'syn_flood.py', description: 'Raw SYN qua Scapy; không tự chuyển sang TCP connect khi thiếu quyền.', defaults: { pps: 50, duration_sec: 5 } },
  { id: 'S3', layer: 'L2' as DefenseLayer, name: 'Giới hạn file descriptor', script: 'fd_exhaustion.py', description: 'Tiến trình Python riêng trên Target qua SSH; đọc giới hạn FD thật.', defaults: { max_fds: 128, hold_sec: 3 } },
  { id: 'S5', layer: 'L1' as DefenseLayer, name: 'ARP Spoofing (L2 MitM)', script: 'arp_spoof.py', description: 'ARP Reply thật tới Target, giả mạo IP Client. Chuyển tiếp IPv4 trên Attacker và gửi ARP khôi phục khi dừng.', defaults: { duration_sec: 8, interval_sec: 2, observe: 1 } },
] as const;

export const l7MixScenarios = [
  { id: 'L7_SQLI' as L7Scenario, layer: 'L3' as DefenseLayer, name: 'SQL Injection (L3)', cliScenario: 'sqli', description: 'Chuỗi xác minh SQLi 7 bước: Step 0 khóa 401 → 5 probe cú pháp → Admin Profile & Vault (duration_sec=0 chạy 1 chuỗi xác minh).', defaults: { duration_sec: 0, interval_ms: 400 } },
  { id: 'L7_DOS' as L7Scenario, layer: 'L3' as DefenseLayer, name: 'Heavy CPU DoS (L3)', cliScenario: 'dos', description: 'Tấn công lặp GET /api/reports/analytics?iterations=80000 kiểm chứng Rate Limiter L3 & Auto-Block.', defaults: { duration_sec: 8, interval_ms: 500 } },
] as const;

export const ALLOWED_MIX_SCENARIOS: readonly MixScenario[] = ['S1', 'S2', 'S3', 'S5', 'L7_SQLI', 'L7_DOS'] as const;

export function isL7Scenario(scenario: MixScenario): scenario is L7Scenario {
  return scenario === 'L7_SQLI' || scenario === 'L7_DOS';
}

export function scenarioLayer(scenario: MixScenario): DefenseLayer {
  const host = scenarios.find(s => s.id === scenario);
  if (host) return host.layer;
  return 'L3';
}

export function mixCatalog() {
  return [
    ...scenarios.map(({ script: _, ...s }) => ({ ...s, execution_mode: executionMode(s.id) })),
    ...l7MixScenarios.map(({ cliScenario: _, ...s }) => ({ ...s, execution_mode: 'real' as const })),
  ];
}

export function executionMode(_scenario: MixScenario) {
  return 'real' as const;
}

export function validateScenarioParameters(scenario: MixScenario, raw: unknown): Record<string, number> {
  const parameters = raw ?? {};
  if (typeof parameters !== 'object' || !parameters || Array.isArray(parameters)) {
    throw new InputError(`parameters for ${scenario} must be an object`);
  }
  const p = parameters as Record<string, unknown>;
  if (isL7Scenario(scenario)) {
    const allowedKeys = new Set(['duration_sec', 'interval_ms']);
    if (Object.keys(p).some(k => !allowedKeys.has(k))) {
      throw new InputError(`Unknown parameter for ${scenario}`);
    }
    if (scenario === 'L7_SQLI') {
      return {
        duration_sec: integer(p.duration_sec ?? 0, 'duration_sec', 0, 30),
        interval_ms: integer(p.interval_ms ?? 400, 'interval_ms', 100, 5000),
      };
    }
    return {
      duration_sec: integer(p.duration_sec ?? 8, 'duration_sec', 1, 30),
      interval_ms: integer(p.interval_ms ?? 500, 'interval_ms', 100, 5000),
    };
  }
  const definition = scenarios.find(s => s.id === scenario)!;
  if (Object.keys(p).some(k => !Object.hasOwn(definition.defaults, k))) {
    throw new InputError('Unknown scenario parameter');
  }
  const result: Record<string, number> = {};
  if (definition.id === 'S1') {
    result.hold_sec = integer(p.hold_sec ?? 5, 'hold_sec', 0, 15);
  }
  if (definition.id === 'S2') {
    result.pps = integer(p.pps ?? 50, 'pps', 1, 150);
    result.duration_sec = integer(p.duration_sec ?? 5, 'duration_sec', 1, 15);
  }
  if (definition.id === 'S3') {
    result.max_fds = integer(p.max_fds ?? 128, 'max_fds', 8, 256);
    result.hold_sec = integer(p.hold_sec ?? 3, 'hold_sec', 1, 8);
  }
  if (definition.id === 'S5') {
    result.duration_sec = integer(p.duration_sec ?? 8, 'duration_sec', 1, 15);
    result.interval_sec = integer(p.interval_sec ?? 2, 'interval_sec', 1, 5);
    result.observe = integer(p.observe ?? 1, 'observe', 0, 1);
  }
  return result;
}

export function validateStart(body: unknown): { scenario: MixScenario; parameters: Record<string, number> } {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new InputError('Expected a JSON object');
  const b = body as Record<string, unknown>;
  if (Object.keys(b).some(k => !['scenario', 'parameters'].includes(k))) throw new InputError('Unknown request field');
  const scenarioId = b.scenario;
  if (typeof scenarioId !== 'string' || !ALLOWED_MIX_SCENARIOS.includes(scenarioId as MixScenario)) {
    throw new InputError(`scenario must be one of ${ALLOWED_MIX_SCENARIOS.join(', ')}`);
  }
  const scenario = scenarioId as MixScenario;
  return { scenario, parameters: validateScenarioParameters(scenario, b.parameters) };
}

export interface ValidatedMixStart {
  mode: MixMode;
  scenarios: MixScenario[];
  duration_sec: number;
  phase_duration_sec: number;
  switch_gap_ms: number;
  rounds: number;
  parameters: Partial<Record<MixScenario, Record<string, number>>>;
}

export function validateMixStart(body: unknown): ValidatedMixStart {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new InputError('Expected a JSON object');
  const b = body as Record<string, unknown>;
  const allowedFields = new Set([
    'mode', 'scenarios', 'duration_sec', 'phase_duration_sec', 'switch_gap_ms', 'rounds', 'parameters',
  ]);
  if (Object.keys(b).some(k => !allowedFields.has(k))) throw new InputError('Unknown mix request field');
  if (b.mode !== 'concurrent' && b.mode !== 'rotation') {
    throw new InputError('mode must be either concurrent or rotation');
  }
  if (!Array.isArray(b.scenarios) || b.scenarios.length === 0) {
    throw new InputError('scenarios must be a non-empty array');
  }
  const seen = new Set<string>();
  const selected: MixScenario[] = [];
  for (const item of b.scenarios) {
    if (typeof item !== 'string' || !ALLOWED_MIX_SCENARIOS.includes(item as MixScenario)) {
      throw new InputError(`Unsupported mix scenario "${String(item)}"; allowed: ${ALLOWED_MIX_SCENARIOS.join(', ')}`);
    }
    if (seen.has(item)) {
      throw new InputError(`Duplicate scenario "${item}" in mix request`);
    }
    seen.add(item);
    selected.push(item as MixScenario);
  }
  const duration_sec = integer(b.duration_sec ?? 15, 'duration_sec', 1, 120);
  const phase_duration_sec = integer(b.phase_duration_sec ?? 4, 'phase_duration_sec', 1, 30);
  const switch_gap_ms = integer(b.switch_gap_ms ?? 300, 'switch_gap_ms', 0, 5000);
  const rounds = integer(b.rounds ?? (b.mode === 'rotation' ? 2 : 1), 'rounds', 0, 20);
  const rawParams = b.parameters ?? {};
  if (typeof rawParams !== 'object' || !rawParams || Array.isArray(rawParams)) {
    throw new InputError('parameters must be an object keyed by scenario ID');
  }
  const paramsObj = rawParams as Record<string, unknown>;
  const parameters: Partial<Record<MixScenario, Record<string, number>>> = {};
  for (const [key, value] of Object.entries(paramsObj)) {
    if (!ALLOWED_MIX_SCENARIOS.includes(key as MixScenario)) {
      throw new InputError(`Unknown scenario key "${key}" in parameters`);
    }
    parameters[key as MixScenario] = validateScenarioParameters(key as MixScenario, value);
  }
  for (const sc of selected) {
    if (!parameters[sc]) {
      parameters[sc] = validateScenarioParameters(sc, {});
    }
  }
  return { mode: b.mode, scenarios: selected, duration_sec, phase_duration_sec, switch_gap_ms, rounds, parameters };
}
