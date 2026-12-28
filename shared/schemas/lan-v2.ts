/**
 * ==============================================================================
 * JSON Schema v2 — 3-Machine Real LAN, Packet Capture, Detection Rules,
 * Auto-Mitigation & Manual IP Blocklist Contracts (F1-ALL)
 * ==============================================================================
 * Dùng chung cho cả 3 thành viên:
 * - TV1 (Hạnh Nguyên): God-View SIEM Backend & Frontend (Máy 3 - Monitor)
 * - TV2 (Minh Trí): Host Agent, Packet Sniffer, Attacker S1/S2/S3/S5, iptables (Máy 1 & 2)
 * - TV3 (Hoàng Trung): Target App ElectroShop & L7 Rule Matcher/Ban (Máy 1)
 */

export type SchemaVersionV2 = '2.0';

// ==============================================================================
// 1. 3-MACHINE REAL LAN CONFIGURATION & HEARTBEAT (M1: F1-ALL & F1-T1)
// ==============================================================================

export type LanDeploymentMode = 'lan-3-machines' | 'docker-lab';

export type LanMachineId = 'target' | 'attacker' | 'monitor';

export type LanNodeConnectivity = 'ONLINE' | 'DEGRADED' | 'OFFLINE' | 'UNKNOWN';

export interface LanNodeEndpoints {
  /** IP thật của Máy 1 (Target Server: ElectroShop + Host Agent + Defense Scripts) */
  target_ip: string;
  /** URL đầy đủ của Target App ElectroShop trên Máy 1 (mặc định :18000 theo Fix-Plan F1-T3) */
  target_app_url: string;
  /** URL tùy chọn cho Defense / iptables Control Agent của TV2 trên Máy 1 (mặc định :18080) */
  target_agent_url: string;

  /** IP thật của Máy 2 (Attacker Engine + Scapy + Continuous Attack Loop) */
  attacker_ip: string;
  /** URL đầy đủ của Attacker Control Panel trên Máy 2 (mặc định :19090 theo Fix-Plan F3-T2) */
  attacker_url: string;

  /** IP thật của Máy 3 (Monitor / God-View SIEM — tự nhận diện từ card mạng LAN/Wi-Fi) */
  monitor_ip: string;
  /** Cổng HTTP/WebSocket của God-View trên Máy 3 (mặc định :4000) */
  monitor_port: number;

  /** IP nguồn lưu lượng Client hợp lệ (mặc định trùng monitor_ip hoặc cấu hình riêng) */
  client_ip: string;

  /** Danh sách IP tuyệt đối không bị Auto-Mitigation / Blocklist chặn (luôn gồm monitor_ip & 127.0.0.1) */
  whitelist_ips: string[];
}

export interface LanTopologyConfig {
  schema_version: SchemaVersionV2;
  deployment_mode: LanDeploymentMode;
  endpoints: LanNodeEndpoints;
  /** Nguồn cấu hình hiện tại ('env' | 'runtime_file' | 'ui_override') */
  config_source: 'env' | 'runtime_file' | 'ui_override';
  updated_at: string;
}

export interface LanSubServiceStatus {
  name: string;
  status: LanNodeConnectivity;
  rtt_ms: number | null;
  last_seen_at: string | null;
  detail?: string;
}

export interface LanMachineHealth {
  machine_id: LanMachineId;
  machine_label: string;
  role_title: string;
  ip: string;
  endpoint: string;
  status: LanNodeConnectivity;
  rtt_ms: number | null;
  last_seen_at: string | null;
  last_probe_at: string | null;
  probe_error: string | null;
  services: LanSubServiceStatus[];
}

export interface LanHeartbeatSnapshot {
  schema_version: SchemaVersionV2;
  deployment_mode: LanDeploymentMode;
  overall_status: LanNodeConnectivity;
  probe_interval_ms: number;
  machines: Record<LanMachineId, LanMachineHealth>;
  detected_monitor_ips: string[];
  updated_at: string;
}

// ==============================================================================
// 2. LIVE PACKET CAPTURE SCHEMA (M2: F2-T1, F2-T2 — Đọc -> Phân tích -> Đánh chặn)
// ==============================================================================

export type PacketProtocol = 'ARP' | 'TCP' | 'UDP' | 'ICMP' | 'HTTP' | 'SSH' | 'DNS' | (string & {});

export type OsiLayerNumber = 2 | 3 | 4 | 7;

/**
 * Phân biệt rạch ròi theo góp ý giảng viên:
 * - OBSERVED: Bắt đọc/giám sát lưu lượng bình thường (Intercept/Log)
 * - FLAGGED: Đã khớp tập luật phát hiện bất thường (Rule Hit) nhưng chưa chặn
 * - DROPPED: Đã bị đánh chặn/loại bỏ gói tin hoặc kết nối (Block/Drop)
 */
export type PacketVerdict = 'OBSERVED' | 'FLAGGED' | 'DROPPED';

export interface CapturedPacketEvent {
  schema_version: SchemaVersionV2;
  packet_id: string;
  timestamp: string;
  capture_node: 'target-server' | 'monitor' | 'gateway' | (string & {});
  iface: string;
  osi_layer: OsiLayerNumber;
  protocol: PacketProtocol;
  src_ip: string;
  src_port?: number | null;
  src_mac?: string | null;
  dst_ip: string;
  dst_port?: number | null;
  dst_mac?: string | null;
  length_bytes: number;
  tcp_flags?: string[];
  arp_opcode?: 'REQUEST' | 'REPLY' | null;
  http_method?: string | null;
  http_path?: string | null;
  payload_preview?: string;
  verdict: PacketVerdict;
  matched_rule_id?: string | null;
  blocked_by_layer?: DefenseLayerCode | null;
  /** Gợi ý filter Wireshark tương ứng để đối chiếu trực tiếp khi demo */
  wireshark_filter?: string;
  metadata?: Record<string, unknown>;
}

// ==============================================================================
// 3. DETECTION RULES ENGINE SCHEMA (M2: F2-T1, F2-T3)
// ==============================================================================

export type DefenseLayerCode = 'L1_NETWORK' | 'L2_OS' | 'L3_APP';

export type RuleSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type RuleActionPolicy = 'ALERT_ONLY' | 'AUTO_BLOCK_IP' | 'AUTO_ENABLE_SHIELD';

export interface DetectionRuleDefinition {
  rule_id: string;
  name: string;
  description: string;
  attack_category: string;
  defense_layer: DefenseLayerCode;
  osi_layer: OsiLayerNumber | 'OS';
  metric: string;
  threshold_label: string;
  threshold_value: number | string;
  window_sec?: number;
  severity: RuleSeverity;
  enabled: boolean;
  default_action: RuleActionPolicy;
}

export interface DetectionRuleHitEvent {
  schema_version: SchemaVersionV2;
  hit_id: string;
  timestamp: string;
  rule_id: string;
  rule_name: string;
  attack_category: string;
  defense_layer: DefenseLayerCode;
  osi_layer: OsiLayerNumber | 'OS';
  severity: RuleSeverity;
  src_ip: string;
  dst_ip: string;
  observed_value: number | string;
  threshold_value: number | string;
  payload_preview?: string;
  packet_id?: string | null;
  mitigation_applied: 'NONE' | 'AUTO_BLOCKED' | 'MANUAL_BLOCKED' | 'SHIELD_BLOCKED';
  metadata?: Record<string, unknown>;
}

// ==============================================================================
// 4. AUTO-MITIGATION & MANUAL IP BLOCKLIST SCHEMA (M3: F3-T1, F3-T2, F3-T3)
// ==============================================================================

export type IpBlockActionSource = 'AUTO_RULE' | 'MANUAL_ADMIN';

export type IpBlockEnforcementLayer = 'L1_IPTABLES' | 'L3_APP_BAN' | 'BOTH';

export interface IpBlockEntry {
  ip: string;
  reason: string;
  rule_id: string | null;
  source: IpBlockActionSource;
  enforcement: IpBlockEnforcementLayer;
  blocked_at: string;
  expires_at: string | null;
  active: boolean;
  hit_count: number;
}

export interface IpBlockCommand {
  schema_version: SchemaVersionV2;
  action: 'BLOCK' | 'UNBLOCK';
  ip: string;
  source: IpBlockActionSource;
  enforcement: IpBlockEnforcementLayer;
  reason: string;
  rule_id?: string | null;
  requested_at: string;
}

export interface AutoMitigationState {
  enabled: boolean;
  auto_block_ip: boolean;
  auto_enable_shield: boolean;
  whitelist_ips: string[];
  active_blocklist: IpBlockEntry[];
  updated_at: string;
}

// ==============================================================================
// 5. SSH LEAKED-KEY DETECTION, KEY LIFECYCLE & BACKDOOR SCAN SCHEMAS
// ==============================================================================

export type SshAnomalyReason =
  | 'NON_WHITELIST_IP'
  | 'OFF_HOURS'
  | 'AUTOMATED_CLIENT'
  | 'CONCURRENT_IP'
  | 'SFTP_EXFIL'
  | 'SUSPICIOUS_EXEC';

export type SshAuditEventType =
  | 'AUTH_ACCEPTED'
  | 'AUTH_FAILED'
  | 'SESSION_OPENED'
  | 'SESSION_CLOSED'
  | 'COMMAND_EXEC'
  | 'SFTP_ACCESS'
  | 'CLIENT_BANNER';

export interface SshAuditEvent {
  schema_version?: SchemaVersionV2;
  event_id?: string;
  timestamp: string;
  event_type: SshAuditEventType;
  src_ip: string;
  src_port?: number | null;
  user: string;
  fingerprint?: string | null;
  key_type?: string | null;
  client_banner?: string | null;
  pid?: number | null;
  session_id?: string | null;
  command?: string | null;
  file_path?: string | null;
  raw_line?: string | null;
}

export interface SshSessionCommandEntry {
  timestamp: string;
  kind: 'auth' | 'exec' | 'sftp' | 'shell' | 'banner' | 'blocked' | 'system';
  command: string;
  file_path?: string | null;
  pid?: number | null;
}

export interface SshTrackedSession {
  session_id: string;
  src_ip: string;
  user: string;
  fingerprint: string | null;
  key_type: string | null;
  client_banner: string | null;
  pid: number | null;
  started_at: string;
  last_seen_at: string;
  active: boolean;
  whitelisted: boolean;
  suspicious: boolean;
  anomalies: SshAnomalyReason[];
  commands: SshSessionCommandEntry[];
  contained: boolean;
  key_revoked: boolean;
}

export interface AuthorizedKeySummary {
  fingerprint: string;
  key_type: string;
  comment: string;
  index: number;
}

export interface BackdoorFinding {
  category: 'authorized_keys' | 'scheduled_tasks' | 'users_and_sudoers' | 'listening_ports';
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  summary: string;
  detail: string;
}

export interface BackdoorScanReport {
  scanned_at: string;
  status: 'CLEAN' | 'SUSPICIOUS';
  checks: {
    authorized_keys: { status: 'CLEAN' | 'SUSPICIOUS'; count: number; added: number };
    scheduled_tasks: { status: 'CLEAN' | 'SUSPICIOUS'; count: number; added: number };
    users_and_sudoers: { status: 'CLEAN' | 'SUSPICIOUS'; count: number; added: number };
    listening_ports: { status: 'CLEAN' | 'SUSPICIOUS'; count: number; added: number };
  };
  findings: BackdoorFinding[];
}

export interface SshDefenseEvaluation {
  agent_reachable: boolean;
  l2_agent_synced: boolean;
  ssh_policy_mode: string | null;
  iptables_ban_active: boolean;
  blocked_packets_port22: number;
  auth_rejected_count: number;
  killed_sessions_count: number;
  revoked_keys_count: number;
  suspicious_sessions_count: number;
  contained_sessions_count: number;
}

export interface SshSecuritySnapshot {
  sessions: SshTrackedSession[];
  authorized_keys: AuthorizedKeySummary[];
  authorized_keys_backup_active: boolean;
  l2_ssh_policy_active: boolean;
  last_backdoor_scan: BackdoorScanReport | null;
  whitelist_ips: string[];
  work_hours: { start_hour: number; end_hour: number };
  evaluation: SshDefenseEvaluation;
  updated_at: string;
}

// ==============================================================================
// 6. RUNTIME TYPE GUARDS
// ==============================================================================

export function isValidIpv4OrHost(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 253) return false;
  if (trimmed === 'localhost') return true;
  // IPv4 strict check
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const match = trimmed.match(ipv4);
  if (match) {
    return match.slice(1).every((part) => {
      const n = Number(part);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
  }
  // Hostname check
  return /^[a-zA-Z0-9.-]+$/.test(trimmed);
}

export function isCapturedPacketEvent(obj: unknown): obj is CapturedPacketEvent {
  if (typeof obj !== 'object' || obj === null) return false;
  const p = obj as Record<string, unknown>;
  return (
    p.schema_version === '2.0' &&
    typeof p.packet_id === 'string' &&
    typeof p.timestamp === 'string' &&
    typeof p.protocol === 'string' &&
    typeof p.src_ip === 'string' &&
    typeof p.dst_ip === 'string' &&
    typeof p.length_bytes === 'number' &&
    (p.verdict === 'OBSERVED' || p.verdict === 'FLAGGED' || p.verdict === 'DROPPED')
  );
}

export function isDetectionRuleHitEvent(obj: unknown): obj is DetectionRuleHitEvent {
  if (typeof obj !== 'object' || obj === null) return false;
  const r = obj as Record<string, unknown>;
  return (
    r.schema_version === '2.0' &&
    typeof r.hit_id === 'string' &&
    typeof r.rule_id === 'string' &&
    typeof r.rule_name === 'string' &&
    typeof r.src_ip === 'string' &&
    typeof r.dst_ip === 'string'
  );
}
