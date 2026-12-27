export type Scenario = 'S1' | 'S2' | 'S3' | 'S5';
export type L7Scenario = 'L7_SQLI' | 'L7_DOS';
export type MixScenario = Scenario | L7Scenario;
export type MixMode = 'concurrent' | 'rotation';
export type DefenseLayer = 'L1' | 'L2' | 'L3';
export type State = 'STARTING' | 'RUNNING' | 'STOPPING' | 'COMPLETED' | 'STOPPED' | 'FAILED';
export type CampaignState = 'IDLE' | State;
export type Outcome = 'OBSERVED' | 'BLOCKED' | 'INCONCLUSIVE';
export interface WorkerResult {
  outcome: Outcome;
  summary: string;
  measurements: Record<string, unknown>;
  cleanup_pending: boolean;
}
export interface Run {
  execution_mode?: AttackEvent['execution_mode'];
  run_id: string;
  scenario: MixScenario;
  state: State;
  parameters: Record<string, number>;
  started_at: string;
  ended_at?: string;
  result?: WorkerResult;
  error?: string;
  cleanup_pending: boolean;
  campaign_id?: string;
  mix_mode?: MixMode;
}
export interface AttackEvent {
  schema_version: '1.0';
  event_id: string;
  run_id: string;
  timestamp: string;
  source_node: 'ATTACKER';
  source_ip: string;
  target_ip: string;
  scenario: MixScenario;
  event_type: 'RUN_STATE' | 'WORKER_EVENT';
  execution_mode: 'real' | 'simulated';
  payload: Record<string, unknown>;
}
export interface MixTelemetryContext {
  campaign_id: string;
  mix_mode: MixMode;
  active_scenarios: MixScenario[];
  phase_index: number;
  round: number;
}
export interface MixChildRun {
  id: string;
  run_id: string;
  scenario: MixScenario;
  layer: DefenseLayer;
  execution_mode: 'real' | 'simulated';
  state: State;
  phase_index: number;
  round: number;
  started_at: string;
  ended_at?: string;
  outcome?: Outcome;
  summary?: string;
  measurements?: Record<string, unknown>;
  cleanup_pending: boolean;
  error?: string;
}
export interface MixCampaignStatus {
  campaign_id: string | null;
  mode: MixMode | null;
  state: CampaignState;
  scenarios: MixScenario[];
  active_scenarios: MixScenario[];
  phase_index: number;
  round: number;
  rounds: number;
  duration_sec: number;
  phase_duration_sec: number;
  switch_gap_ms: number;
  started_at: string | null;
  ended_at: string | null;
  child_runs: MixChildRun[];
  summary: {
    total: number;
    running: number;
    completed: number;
    blocked: number;
    stopped: number;
    failed: number;
  };
  error?: string;
  allowed_scenarios: readonly MixScenario[];
}
