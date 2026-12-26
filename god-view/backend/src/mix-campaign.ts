import type { DefenseLayerCode, TelemetryLog } from '@shared/schemas';
import type { AttackEvent } from '@shared/schemas/attack-event';

export type MixMode = 'concurrent' | 'rotation';
export type MixCampaignLifecycleState = 'IDLE' | 'RUNNING' | 'STOPPED' | 'COMPLETED' | 'FAILED';

export interface MixChildRunInfo {
  run_id: string;
  scenario: string;
  state: string;
  updated_at: string;
}

export interface MixCampaignState {
  campaign_id: string | null;
  mode: MixMode | null;
  state: MixCampaignLifecycleState;
  scenarios: string[];
  active_scenarios: string[];
  active_layers: DefenseLayerCode[];
  phase_index: number | null;
  round: number | null;
  total_rounds: number | null;
  child_runs: MixChildRunInfo[];
  started_at: string | null;
  ended_at: string | null;
  updated_at: string;
}

export interface MixIngestResult {
  changed: boolean;
  state: MixCampaignState;
  s1PhaseActivated: boolean;
}

export class MixValidationError extends Error {
  readonly statusCode = 400;
  constructor(message: string) {
    super(message);
    this.name = 'MixValidationError';
  }
}

const FORBIDDEN_SCENARIOS = new Set(['S4', 'S6']);

const SCENARIO_ALIAS_MAP: Record<string, string> = {
  S1: 'S1',
  SSH_CHAIN: 'S1',
  S2: 'S2',
  SYN_FLOOD: 'S2',
  S3: 'S3',
  FD_EXHAUSTION: 'S3',
  S5: 'S5',
  ARP_SPOOF: 'S5',
  SQLI: 'SQLI',
  SQL_INJECTION: 'SQLI',
  HEAVY_DOS: 'HEAVY_DOS',
  DOS: 'HEAVY_DOS',
};

const SCENARIO_TO_LAYER: Record<string, DefenseLayerCode> = {
  S2: 'L1_NETWORK',
  S5: 'L1_NETWORK',
  S3: 'L2_OS',
  S1: 'L2_OS',
  SQLI: 'L3_APP',
  HEAVY_DOS: 'L3_APP',
};

const LAYER_ORDER: DefenseLayerCode[] = ['L1_NETWORK', 'L2_OS', 'L3_APP'];

export function normalizeMixScenario(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const upper = raw.trim().toUpperCase().replace(/[\s-]+/g, '_');
  if (!upper) return null;
  if (FORBIDDEN_SCENARIOS.has(upper)) {
    throw new MixValidationError(`Kịch bản "${upper}" đã bị loại trừ khỏi phạm vi demo (không hỗ trợ S4, S6).`);
  }
  return SCENARIO_ALIAS_MAP[upper] || null;
}

export function normalizeMixScenarioList(rawList: unknown, strict = true): string[] {
  if (!Array.isArray(rawList)) return [];
  const result: string[] = [];
  for (const item of rawList) {
    const normalized = normalizeMixScenario(item);
    if (!normalized) {
      if (strict && typeof item === 'string' && item.trim()) {
        throw new MixValidationError(
          `Kịch bản Mix không hợp lệ: "${item}". Chỉ chấp nhận S1, S2, S3, S5, SQLI, HEAVY_DOS.`,
        );
      }
      continue;
    }
    if (!result.includes(normalized)) {
      result.push(normalized);
    }
  }
  return result;
}

function deriveLayersFromScenarios(scenarios: string[]): DefenseLayerCode[] {
  const set = new Set<DefenseLayerCode>();
  for (const sc of scenarios) {
    const layer = SCENARIO_TO_LAYER[sc];
    if (layer) set.add(layer);
  }
  return LAYER_ORDER.filter((l) => set.has(l));
}

function normalizeMixMode(raw: unknown): MixMode | null {
  if (typeof raw !== 'string') return null;
  const lower = raw.trim().toLowerCase();
  if (lower === 'concurrent' || lower === 'parallel') return 'concurrent';
  if (lower === 'rotation' || lower === 'rapid_rotation' || lower === 'sequential') return 'rotation';
  return null;
}

function normalizeLifecycleState(raw: unknown): MixCampaignLifecycleState | null {
  if (typeof raw !== 'string') return null;
  const upper = raw.trim().toUpperCase();
  if (upper === 'RUNNING' || upper === 'STARTING' || upper === 'ACTIVE' || upper === 'PHASE_CHANGE') {
    return 'RUNNING';
  }
  if (upper === 'STOPPED' || upper === 'CANCELLED' || upper === 'ABORTED') return 'STOPPED';
  if (upper === 'COMPLETED' || upper === 'FINISHED' || upper === 'DONE') return 'COMPLETED';
  if (upper === 'FAILED' || upper === 'ERROR') return 'FAILED';
  if (upper === 'IDLE') return 'IDLE';
  return null;
}

/**
 * MIX-01: Theo dõi trạng thái chiến dịch Tấn công Mix (2 kiểu: concurrent & rotation)
 * - Từ chối tuyệt đối S4, S6 (HTTP 400)
 * - Tương thích ngược qua tự động trích xuất metadata từ /api/events/attack & /api/telemetry
 */
export class MixCampaignTracker {
  private state: MixCampaignState;

  constructor() {
    this.state = this.createIdleState();
  }

  private createIdleState(): MixCampaignState {
    return {
      campaign_id: null,
      mode: null,
      state: 'IDLE',
      scenarios: [],
      active_scenarios: [],
      active_layers: [],
      phase_index: null,
      round: null,
      total_rounds: null,
      child_runs: [],
      started_at: null,
      ended_at: null,
      updated_at: new Date().toISOString(),
    };
  }

  getState(): MixCampaignState {
    return {
      ...this.state,
      scenarios: [...this.state.scenarios],
      active_scenarios: [...this.state.active_scenarios],
      active_layers: [...this.state.active_layers],
      child_runs: this.state.child_runs.map((r) => ({ ...r })),
    };
  }

  reset(): MixCampaignState {
    this.state = this.createIdleState();
    return this.getState();
  }

  /**
   * Xử lý sự kiện từ POST /api/events/mix
   */
  ingestMixEvent(body: Record<string, unknown>): MixIngestResult {
    if (!body || typeof body !== 'object') {
      throw new MixValidationError('Payload sự kiện Mix không hợp lệ.');
    }

    const nowIso =
      typeof body.timestamp === 'string' && body.timestamp.trim()
        ? body.timestamp.trim()
        : new Date().toISOString();

    const rawMode = body.mode ?? body.mix_mode;
    const mode = normalizeMixMode(rawMode);
    if (rawMode !== undefined && !mode) {
      throw new MixValidationError('Chế độ Mix không hợp lệ. Chỉ chấp nhận "concurrent" hoặc "rotation".');
    }

    const scenarios =
      body.scenarios !== undefined ? normalizeMixScenarioList(body.scenarios, true) : [];
    const activeScenariosInput =
      body.active_scenarios !== undefined
        ? normalizeMixScenarioList(body.active_scenarios, true)
        : body.current_scenario !== undefined
          ? normalizeMixScenarioList([body.current_scenario], true)
          : [];

    if (body.scenario !== undefined) {
      // Validate cả trường đơn lẻ nếu có gửi kèm
      const single = normalizeMixScenario(body.scenario);
      if (single && !activeScenariosInput.includes(single)) {
        activeScenariosInput.push(single);
      }
    }

    // Validate toàn bộ child_runs (kể cả S4/S6) vào biến tạm TRƯỚC khi mutate this.state
    const parsedChildRuns: Array<{ runId: string; scenario: string; state: string }> = [];
    if (Array.isArray(body.child_runs)) {
      for (const item of body.child_runs) {
        if (!item || typeof item !== 'object') continue;
        const rec = item as Record<string, unknown>;
        const runId = typeof rec.run_id === 'string' ? rec.run_id.trim() : '';
        const sc = normalizeMixScenario(rec.scenario);
        if (!runId || !sc) continue;
        parsedChildRuns.push({
          runId,
          scenario: sc,
          state: String(rec.state || 'RUNNING').toUpperCase(),
        });
      }
    }

    const nextLifecycle =
      normalizeLifecycleState(body.state ?? body.status ?? body.event_type) || 'RUNNING';

    const incomingCampaignId =
      typeof body.campaign_id === 'string' && body.campaign_id.trim()
        ? body.campaign_id.trim()
        : this.state.campaign_id || `mix-${Date.now()}`;

    const isNewCampaign =
      Boolean(this.state.campaign_id && this.state.campaign_id !== incomingCampaignId) ||
      this.state.state === 'IDLE';

    if (isNewCampaign) {
      this.state = this.createIdleState();
      this.state.campaign_id = incomingCampaignId;
      this.state.started_at = nowIso;
    }

    if (mode) this.state.mode = mode;
    else if (!this.state.mode) this.state.mode = 'concurrent';

    this.state.state = nextLifecycle;

    if (scenarios.length > 0) {
      this.state.scenarios = scenarios;
    } else if (activeScenariosInput.length > 0) {
      for (const sc of activeScenariosInput) {
        if (!this.state.scenarios.includes(sc)) this.state.scenarios.push(sc);
      }
    }

    if (nextLifecycle === 'STOPPED' || nextLifecycle === 'COMPLETED' || nextLifecycle === 'FAILED') {
      this.state.active_scenarios = [];
      this.state.active_layers = [];
      this.state.ended_at = nowIso;
    } else if (nextLifecycle === 'IDLE') {
      this.state.active_scenarios = [];
      this.state.active_layers = [];
      this.state.ended_at = null;
    } else {
      this.state.ended_at = null;
      if (activeScenariosInput.length > 0) {
        this.state.active_scenarios = activeScenariosInput;
      } else if (this.state.mode === 'concurrent' && this.state.scenarios.length > 0) {
        this.state.active_scenarios = [...this.state.scenarios];
      }
      this.state.active_layers = deriveLayersFromScenarios(
        this.state.active_scenarios.length > 0 ? this.state.active_scenarios : this.state.scenarios,
      );
    }

    if (typeof body.phase_index === 'number' && Number.isFinite(body.phase_index)) {
      this.state.phase_index = body.phase_index;
    }
    if (typeof body.round === 'number' && Number.isFinite(body.round)) {
      this.state.round = body.round;
    }
    if (typeof body.total_rounds === 'number' && Number.isFinite(body.total_rounds)) {
      this.state.total_rounds = body.total_rounds;
    }

    for (const child of parsedChildRuns) {
      this.upsertChildRun(child.runId, child.scenario, child.state, nowIso);
    }

    this.state.updated_at = nowIso;
    const s1PhaseActivated =
      this.state.state === 'RUNNING' && this.state.active_scenarios.includes('S1');

    return {
      changed: true,
      state: this.getState(),
      s1PhaseActivated,
    };
  }

  /**
   * MIX-02: Tự động trích xuất metadata Mix từ POST /api/events/attack để tương thích ngược
   */
  extractFromAttackEvent(event: AttackEvent): MixIngestResult {
    const p = (event.payload || {}) as Record<string, unknown>;
    const campaignId = typeof p.campaign_id === 'string' ? p.campaign_id.trim() : '';
    const mixMode = normalizeMixMode(p.mix_mode ?? p.mode);
    if (!campaignId && !mixMode && !Array.isArray(p.active_scenarios)) {
      return { changed: false, state: this.getState(), s1PhaseActivated: false };
    }

    const nowIso = event.timestamp || new Date().toISOString();
    // Validate toàn bộ scenario / scenarios / active_scenarios vào biến tạm TRƯỚC khi mutate this.state
    const scenario = normalizeMixScenario(event.scenario);
    const parsedScenarios = Array.isArray(p.scenarios)
      ? normalizeMixScenarioList(p.scenarios, false)
      : null;
    const explicitActive = Array.isArray(p.active_scenarios)
      ? normalizeMixScenarioList(p.active_scenarios, false)
      : null;
    const explicitMixState = normalizeLifecycleState(p.mix_state ?? p.campaign_state);
    const stepState = String(p.state || p.type || 'RUNNING').toUpperCase();
    const isTerminal =
      stepState === 'COMPLETED' || stepState === 'STOPPED' || stepState === 'FAILED';

    const effectiveCampaignId = campaignId || this.state.campaign_id || `mix-${event.run_id}`;
    if (
      !this.state.campaign_id ||
      this.state.campaign_id !== effectiveCampaignId ||
      this.state.state === 'IDLE'
    ) {
      this.state = this.createIdleState();
      this.state.campaign_id = effectiveCampaignId;
      this.state.started_at = nowIso;
    }

    if (mixMode) this.state.mode = mixMode;
    else if (!this.state.mode) this.state.mode = 'concurrent';

    if (parsedScenarios && parsedScenarios.length > 0) {
      this.state.scenarios = parsedScenarios;
    }
    if (scenario && !this.state.scenarios.includes(scenario)) {
      this.state.scenarios.push(scenario);
    }

    if (typeof p.phase_index === 'number' && Number.isFinite(p.phase_index)) {
      this.state.phase_index = p.phase_index;
    }
    if (typeof p.round === 'number' && Number.isFinite(p.round)) {
      this.state.round = p.round;
    }
    if (typeof p.total_rounds === 'number' && Number.isFinite(p.total_rounds)) {
      this.state.total_rounds = p.total_rounds;
    }

    if (scenario) {
      this.upsertChildRun(event.run_id, scenario, stepState, nowIso);
    }

    if (explicitActive) {
      this.state.active_scenarios = explicitActive;
    } else if (scenario) {
      if (this.state.mode === 'rotation') {
        this.state.active_scenarios = isTerminal ? [] : [scenario];
      } else {
        if (isTerminal) {
          this.state.active_scenarios = this.state.active_scenarios.filter((s) => s !== scenario);
        } else if (!this.state.active_scenarios.includes(scenario)) {
          this.state.active_scenarios.push(scenario);
        }
      }
    }

    if (explicitMixState) {
      this.state.state = explicitMixState;
      if (explicitMixState === 'IDLE') {
        this.state.ended_at = null;
        this.state.active_scenarios = [];
      } else if (explicitMixState !== 'RUNNING') {
        this.state.ended_at = nowIso;
        this.state.active_scenarios = [];
      } else {
        this.state.ended_at = null;
      }
    } else {
      const terminalStates = new Set(['COMPLETED', 'STOPPED', 'FAILED']);
      const allRunsDone =
        this.state.child_runs.length > 0 &&
        this.state.child_runs.every((r) => terminalStates.has(r.state));
      const allPlannedScenariosDone =
        this.state.mode !== 'rotation' ||
        this.state.scenarios.length === 0 ||
        this.state.scenarios.every((sc) => {
          const runsForScenario = this.state.child_runs.filter((r) => r.scenario === sc);
          return (
            runsForScenario.length > 0 &&
            runsForScenario.every((r) => terminalStates.has(r.state))
          );
        });
      if (isTerminal && allRunsDone && allPlannedScenariosDone && this.state.active_scenarios.length === 0) {
        this.state.state = stepState === 'STOPPED' ? 'STOPPED' : 'COMPLETED';
        this.state.ended_at = nowIso;
      } else {
        this.state.state = 'RUNNING';
        this.state.ended_at = null;
      }
    }

    this.state.active_layers = deriveLayersFromScenarios(this.state.active_scenarios);
    this.state.updated_at = nowIso;

    return {
      changed: true,
      state: this.getState(),
      s1PhaseActivated: this.state.state === 'RUNNING' && this.state.active_scenarios.includes('S1'),
    };
  }

  /**
   * MIX-02: Tự động trích xuất metadata Mix từ POST /api/telemetry (L3 SQLi / Heavy DoS)
   */
  extractFromTelemetry(log: TelemetryLog): MixIngestResult {
    const meta =
      log.metadata && typeof log.metadata === 'object'
        ? (log.metadata as Record<string, unknown>)
        : null;
    if (!meta) {
      return { changed: false, state: this.getState(), s1PhaseActivated: false };
    }
    const campaignId = typeof meta.campaign_id === 'string' ? meta.campaign_id.trim() : '';
    const mixMode = normalizeMixMode(meta.mix_mode ?? meta.mode);
    if (!campaignId && !mixMode) {
      return { changed: false, state: this.getState(), s1PhaseActivated: false };
    }

    // Validate toàn bộ scenario / scenarios / active_scenarios vào biến tạm TRƯỚC khi mutate this.state
    const scenario = normalizeMixScenario(meta.scenario ?? log.attack_tag);
    const parsedScenarios = Array.isArray(meta.scenarios)
      ? normalizeMixScenarioList(meta.scenarios, false)
      : null;
    const parsedActiveScenarios = Array.isArray(meta.active_scenarios)
      ? normalizeMixScenarioList(meta.active_scenarios, false)
      : null;
    const nextState = normalizeLifecycleState(meta.mix_state) || 'RUNNING';
    const nowIso = typeof log.timestamp === 'string' ? log.timestamp : new Date().toISOString();

    const effectiveCampaignId = campaignId || this.state.campaign_id || `mix-l7-${Date.now()}`;
    if (
      !this.state.campaign_id ||
      this.state.campaign_id !== effectiveCampaignId ||
      this.state.state === 'IDLE'
    ) {
      this.state = this.createIdleState();
      this.state.campaign_id = effectiveCampaignId;
      this.state.started_at = nowIso;
    }

    if (mixMode) this.state.mode = mixMode;
    else if (!this.state.mode) this.state.mode = 'concurrent';

    this.state.state = nextState;
    if (parsedScenarios && parsedScenarios.length > 0) {
      this.state.scenarios = parsedScenarios;
    }
    if (scenario && !this.state.scenarios.includes(scenario)) {
      this.state.scenarios.push(scenario);
    }

    if (nextState === 'COMPLETED' || nextState === 'STOPPED' || nextState === 'FAILED') {
      this.state.active_scenarios = [];
      this.state.active_layers = [];
      this.state.ended_at = nowIso;
    } else if (nextState === 'IDLE') {
      this.state.active_scenarios = [];
      this.state.active_layers = [];
      this.state.ended_at = null;
    } else {
      this.state.ended_at = null;
      if (parsedActiveScenarios) {
        this.state.active_scenarios = parsedActiveScenarios;
      } else if (scenario) {
        if (this.state.mode === 'rotation') {
          this.state.active_scenarios = [scenario];
        } else if (!this.state.active_scenarios.includes(scenario)) {
          this.state.active_scenarios.push(scenario);
        }
      }
      this.state.active_layers = deriveLayersFromScenarios(this.state.active_scenarios);
    }

    if (typeof meta.phase_index === 'number' && Number.isFinite(meta.phase_index)) {
      this.state.phase_index = meta.phase_index;
    }
    if (typeof meta.round === 'number' && Number.isFinite(meta.round)) {
      this.state.round = meta.round;
    }
    if (typeof meta.total_rounds === 'number' && Number.isFinite(meta.total_rounds)) {
      this.state.total_rounds = meta.total_rounds;
    }

    this.state.updated_at = nowIso;

    return {
      changed: true,
      state: this.getState(),
      s1PhaseActivated: this.state.state === 'RUNNING' && this.state.active_scenarios.includes('S1'),
    };
  }

  private upsertChildRun(runId: string, scenario: string, state: string, nowIso: string) {
    const idx = this.state.child_runs.findIndex((r) => r.run_id === runId);
    if (idx >= 0) {
      this.state.child_runs[idx] = { run_id: runId, scenario, state, updated_at: nowIso };
    } else {
      this.state.child_runs.push({ run_id: runId, scenario, state, updated_at: nowIso });
      if (this.state.child_runs.length > 24) {
        this.state.child_runs.shift();
      }
    }
  }
}
