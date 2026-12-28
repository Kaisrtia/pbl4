export type DefenseAction = 'allowed' | 'blocked' | 'rate_limited' | 'detected' | (string & {});

export interface TrafficActionBucket {
  allowed: number;
  rate_limited: number;
  blocked: number;
}

export type WorkspaceTab = 'topology' | 'packets' | 'analytics' | 'ssh';
export type InspectorTab = 'arp-cache-card' | 'pstree-card' | 'l7-alerts-card';
export type TopoRenderMode = '3d' | '2d';

export interface NodesMap {
  client: string;
  target: string;
  attacker: string;
  monitor: string;
}

export interface DefenseLayersState {
  l1_network: boolean;
  l2_os: boolean;
  l3_app: boolean | null;
  l3_subflags?: {
    rate_limit?: boolean;
  };
}

export interface SocketMetrics {
  established: number;
  time_wait: number;
  source?: string;
}

export interface ArpEntry {
  ip: string;
  mac: string;
  expected_mac?: string;
  iface?: string;
  role?: string;
  spoofed?: boolean;
  nud_state?: string;
  updated_at?: string;
}

export interface ArpDefenseSnapshot {
  version?: string;
  monitored_ip?: string;
  iface?: string;
  fsm_state?: string;
  nud_state?: string;
  nud_lladdr?: string | null;
  verified_mac?: string | null;
  monitor_mac?: string | null;
  mac_verified?: boolean;
  ownership?: string;
  pinned?: boolean;
  lease_remaining_sec?: number | null;
  anomaly_score?: number | null;
  anomaly_band?: 'NORMAL' | 'ELEVATED' | 'HIGH' | null;
  last_x_t?: number | null;
  client_risk?: string;
  last_conflict_mac?: string | null;
  last_conflict_reason?: string;
  updated_at?: string;
}

export interface MitmPacket {
  id?: string;
  timestamp?: string;
  src_ip?: string;
  dst_ip?: string;
  method?: string;
  endpoint?: string;
  credentials_preview?: string;
  summary?: string;
}

export interface NetworkState {
  mitm_active: boolean;
  spoofed_mac?: string | null;
  arp_table: ArpEntry[];
  sniffed_packets?: MitmPacket[];
  mitm_packets?: MitmPacket[];
  arp_defense?: ArpDefenseSnapshot | null;
}

export interface ProcessNode {
  pid: number;
  name: string;
  cmd?: string;
  user?: string;
  suspicious?: boolean;
  children?: ProcessNode[];
}

export interface ReverseShellState {
  active: boolean;
  kind?: string;
  mode?: string;
  hacker_ip?: string;
  hacker_port?: number;
  shell_cmd?: string;
  command?: string;
  pid?: number;
}

export interface L7AlertItem {
  id?: string;
  timestamp?: string;
  attack_tag?: string;
  client_ip?: string;
  endpoint?: string;
  status_code?: number;
  defense_action?: string;
  rule_id?: string;
  detail?: string;
}

export interface L7RiskSummary {
  client_ip: string;
  risk_score: number;
  score_threshold: number;
  violation_count: number;
  auto_blocked: boolean;
  defense_action: string;
  updated_at: string;
}

export interface OsL7State {
  pstree: ProcessNode[];
  reverse_shell: ReverseShellState;
  l7_alerts: L7AlertItem[];
  l7_counters?: {
    heavy_dos_count?: number;
    heavy_dos?: number;
    [key: string]: number | undefined;
  };
  l7_risk?: L7RiskSummary | null;
}

export interface TelemetryLog {
  id?: string;
  timestamp?: string | number;
  protocol?: string;
  stage?: string;
  method?: string;
  endpoint?: string;
  status_code?: number;
  response_time?: number;
  client_ip?: string;
  server_ip?: string;
  is_suspicious?: boolean;
  attack_tag?: string;
  defense_action?: DefenseAction;
  rule_id?: string;
  rule_match?: {
    rule_id?: string;
    offending_payload?: string;
    matched_patterns?: string[];
  };
  payload_summary?: Record<string, unknown> | string | null;
  metadata?: {
    l7_block_entry?: { reason?: string; [key: string]: unknown };
    reason?: string;
    summary_bytes?: number;
    [key: string]: unknown;
  };
  raw_attack_event?: AttackEvent;
}

export interface AttackEvent {
  schema_version?: string;
  event_id: string;
  run_id: string;
  timestamp: string;
  source_node?: string;
  source_ip?: string;
  target_ip?: string;
  scenario: 'S1' | 'S2' | 'S3' | string;
  event_type: 'RUN_STATE' | 'WORKER_EVENT' | string;
  execution_mode: 'real';
  payload: Record<string, unknown>;
}

export interface CapturedPacketEvent {
  packet_id: string;
  timestamp: string;
  protocol: string;
  osi_layer?: number;
  src_ip: string;
  src_port?: number | null;
  dst_ip: string;
  dst_port?: number | null;
  http_method?: string;
  http_path?: string;
  verdict: 'OBSERVED' | 'FLAGGED' | 'DROPPED';
  blocked_by_layer?: string;
  matched_rule_id?: string;
  payload_preview?: string;
}

export interface RuleHit {
  hit_id?: string;
  timestamp: string;
  rule_id: string;
  rule_name?: string;
  defense_layer: 'L1_NETWORK' | 'L2_OS' | 'L3_APP' | string;
  severity?: string;
  src_ip: string;
  dst_ip?: string;
  observed_value?: string | number;
  threshold_value?: string | number;
  mitigation_applied?: string;
  payload_preview?: string;
}

export interface DetectionRule {
  rule_id: string;
  name?: string;
  defense_layer?: string;
  enabled: boolean;
}

export interface PacketStats {
  total_packets?: number;
  observed_count?: number;
  flagged_count?: number;
  dropped_count?: number;
  pcap_agent_packets?: number;
  l7_derived_packets?: number;
}

export interface RuleStats {
  total_hits?: number;
  mitigated_hits?: number;
  unmitigated_hits?: number;
  by_rule?: Record<string, number>;
}

export interface BlocklistEntry {
  ip: string;
  source: 'AUTO_RULE' | 'MANUAL' | string;
  enforcement: 'BOTH' | 'L1_IPTABLES' | 'L3_APP_BAN' | string;
  rule_id?: string;
  blocked_at?: string;
  expires_at?: string | null;
  reason?: string;
}

export interface AutoMitigationState {
  enabled: boolean;
  auto_block_ip: boolean;
  auto_enable_shield: boolean;
  active_blocklist: BlocklistEntry[];
  metrics?: {
    auto_blocked_count?: number;
    manual_blocked_count?: number;
    last_reaction_ms?: number | null;
    avg_reaction_ms?: number | null;
    total_auto_actions?: number;
  };
}

export interface CorrelationIncident {
  incident_id: string;
  source_ip?: string;
  src_ip?: string;
  status: string;
  risk_score: number;
  layers?: string[];
  rules?: string[];
  rule_ids?: string[];
  hit_count?: number;
  summary?: string;
  last_seen?: string;
  updated_at?: string;
}

export interface CorrelationSummary {
  total_incidents: number;
  escalated_count: number;
  highest_risk_score?: number;
  max_risk_score: number;
}

export interface LanSubService {
  name: string;
  status: string;
  detail?: string;
}

export interface LanMachineHealth {
  machine_label: string;
  ip: string;
  endpoint: string;
  status: 'ONLINE' | 'DEGRADED' | 'OFFLINE' | 'UNKNOWN' | string;
  rtt_ms?: number | null;
  services?: LanSubService[];
}

export interface LanHeartbeatSnapshot {
  updated_at?: string;
  deployment_mode?: string;
  machines?: Record<'target' | 'attacker' | 'monitor', LanMachineHealth>;
}

export interface LanConfig {
  deployment_mode: string;
  config_source?: string;
  endpoints: {
    monitor_ip: string;
    monitor_port: number;
    target_ip: string;
    target_app_url: string;
    target_agent_url: string;
    client_ip: string;
    attacker_ip: string;
    attacker_url: string;
    whitelist_ips?: string[];
  };
}

export interface SshSessionCommandEntry {
  timestamp: string;
  kind: 'auth' | 'exec' | 'sftp' | 'shell' | 'banner' | 'blocked' | 'system' | string;
  command: string;
  file_path?: string | null;
  pid?: number | null;
}

export interface SshTrackedSession {
  session_id: string;
  src_ip: string;
  user: string;
  fingerprint: string | null;
  key_type?: string | null;
  client_banner?: string | null;
  pid?: number | null;
  started_at?: string;
  last_seen_at?: string;
  active: boolean;
  whitelisted: boolean;
  suspicious: boolean;
  anomalies: string[];
  commands: SshSessionCommandEntry[];
  contained: boolean;
  key_revoked: boolean;
}

export interface AuthorizedKeySummary {
  fingerprint: string;
  key_type: string;
  comment?: string;
  index?: number;
}

export interface BackdoorFinding {
  category: string;
  severity: string;
  summary: string;
  detail: string;
  fingerprint?: string;
}

export interface BackdoorScanReport {
  scanned_at: string;
  status: 'CLEAN' | 'SUSPICIOUS' | string;
  findings: BackdoorFinding[];
}

export interface SshDefenseEvaluation {
  agent_reachable?: boolean;
  l2_agent_synced?: boolean;
  ssh_policy_mode?: string | null;
  iptables_ban_active?: boolean;
  blocked_packets_port22?: number;
  auth_rejected_count?: number;
  killed_sessions_count?: number;
  revoked_keys_count?: number;
  suspicious_sessions_count?: number;
  contained_sessions_count?: number;
}

export interface SshSecuritySnapshot {
  sessions: SshTrackedSession[];
  authorized_keys: AuthorizedKeySummary[];
  authorized_keys_backup_active: boolean;
  l2_ssh_policy_active: boolean;
  last_backdoor_scan: BackdoorScanReport | null;
  whitelist_ips: string[];
  work_hours?: { start_hour: number; end_hour: number };
  evaluation?: SshDefenseEvaluation;
  updated_at?: string | null;
}
