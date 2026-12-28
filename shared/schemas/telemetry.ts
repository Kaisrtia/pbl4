/**
 * Telemetry Log Schemas & Types
 * Quy định định dạng bản tin Telemetry từ Target App / Agents gửi về God-View Node (172.20.0.99)
 */

/**
 * Các phương thức HTTP hợp lệ
 */
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS' | 'HEAD' | (string & {});

/**
 * Các nhãn phân loại tấn công định danh cho 3 kịch bản demo:
 * - S1: SSH_CHAIN (SSH tới máy server)
 * - S2: ARP_SPOOF (ARP Spoofing / L2 MitM)
 * - S3: HEAVY_DOS (DDoS tầng ứng dụng L7)
 */
export type AttackType =
  | 'NORMAL'
  | 'SSH_CHAIN'
  | 'ARP_SPOOF'
  | 'HEAVY_DOS'
  | (string & {});

/**
 * Kết quả khớp luật phát hiện tầng ứng dụng L7
 */
export interface L7RuleMatch {
  rule_id: string;
  rule_name: string;
  layer: 'L7_APPLICATION';
  category: 'HEAVY_DOS';
  severity: 'MEDIUM' | 'HIGH' | 'CRITICAL';
  client_ip: string;
  endpoint: string;
  matched_patterns: string[];
  offending_payload: string;
  threshold?: string;
  observed_value?: number;
  rate_rps?: number;
  attempts_count?: number;
}

/**
 * Hành động xử lý của các lớp phòng thủ (L1/L2/L3)
 */
export type DefenseAction = 'allowed' | 'blocked' | 'rate_limited' | 'sanitized' | 'monitored' | (string & {});

/**
 * Tóm tắt dữ liệu payload của request/response
 * Đảm bảo ghi nhận đủ thông tin phát hiện tấn công nhưng không làm quá tải băng thông truyền về God-View
 */
export interface PayloadSummary {
  /** Query params dạng object hoặc string raw query */
  query?: Record<string, unknown> | string;

  /** Trích xuất nội dung body (đã che hoặc cắt ngắn nếu quá dài) */
  body_preview?: string | Record<string, unknown>;

  /** Header liên quan như Content-Type, Authorization preview, User-Agent */
  headers?: Record<string, string>;

  /** URL route params (ví dụ: { id: "123" }) */
  params?: Record<string, unknown>;

  /** MIME type của payload (application/json, multipart/form-data, ...) */
  content_type?: string;

  /** Kích thước byte của payload */
  content_length?: number;

  /** Cờ đánh dấu body đã bị cắt ngắn do vượt quá giới hạn ký tự */
  truncated?: boolean;

  /** Cờ đánh dấu payload có chứa dữ liệu nhạy cảm cần ẩn */
  has_credentials?: boolean;

  /** Dấu hiệu nghi vấn được phát hiện sơ bộ tại middleware (ví dụ: shell chars ';', '|', '../') */
  detected_patterns?: string[];

  /** Cho phép các trường mở rộng linh hoạt */
  [key: string]: unknown;
}

/**
 * Cấu trúc bản tin Telemetry Log gửi về God-View
 * Đáp ứng đầy đủ các trường yêu cầu:
 * - timestamp: Thời điểm phát sinh sự kiện (ISO 8601 string hoặc unix ms)
 * - method: HTTP Method (GET, POST, ...)
 * - endpoint: URI/Path được gọi (ví dụ: /api/v1/login, /api/v1/resources/download)
 * - status_code: Mã phản hồi HTTP (200, 401, 403, 500, ...)
 * - response_time: Thời gian xử lý request (tính bằng milliseconds)
 * - client_ip: Địa chỉ IP của client gửi request (ví dụ: 172.20.0.10, 172.20.0.66)
 * - payload_summary: Bản tóm tắt tham số hoặc payload của request
 */
export interface TelemetryLog {
  /** Thời gian ghi nhận sự kiện (ISO 8601 string: '2026-10-29T09:00:00.000Z' hoặc Unix timestamp ms) */
  timestamp: string | number;

  /** Phương thức HTTP của yêu cầu */
  method: HttpMethod;

  /** Đường dẫn endpoint được gọi */
  endpoint: string;

  /** HTTP Status Code phản hồi */
  status_code: number;

  /** Thời gian phản hồi request (ms) */
  response_time: number;

  /** Địa chỉ IP của máy khách gửi yêu cầu */
  client_ip: string;

  /** Tóm tắt dữ liệu payload (body preview, query params, độ dài, ...) */
  payload_summary: PayloadSummary | string;

  // --- Các trường mở rộng hữu ích cho hệ thống Giám sát God-View ---
  /** Mã định danh duy nhất cho log entry hoặc trace ID (UUID v4) */
  id?: string;

  /** IP của node Server tiếp nhận request (mặc định: 172.20.0.20) */
  server_ip?: string;

  /** User-Agent của client */
  user_agent?: string;

  /** Thông tin user đã đăng nhập nếu có */
  user_id?: string | number;
  username?: string;

  /** Thông điệp lỗi nếu status_code >= 400 */
  error_message?: string;

  /** Cờ cảnh báo request bất thường (dấu hiệu tấn công) */
  is_suspicious?: boolean;

  /** Nhãn phân loại tấn công (phục vụ hiển thị cảnh báo đồ họa trên God-View Dashboard) */
  attack_tag?: AttackType;

  /** Hành động phòng thủ đã áp dụng đối với request này */
  defense_action?: DefenseAction;

  /** Mã luật phát hiện L7 bị vi phạm (ví dụ: L7-SQLI-001, L7-CMDI-001) */
  rule_id?: string;

  /** Chi tiết kết quả khớp luật L7 (Rule ID, patterns, offending payload, rate_rps) */
  rule_match?: L7RuleMatch;

  /** Dữ liệu tùy biến mở rộng khác */
  metadata?: Record<string, unknown>;
}

/**
 * Định dạng bản tin đóng gói qua WebSocket stream lên God-View Dashboard
 */
export interface TelemetryStreamMessage<T = TelemetryLog> {
  event: 'telemetry:log' | 'telemetry:alert' | 'telemetry:batch';
  node: 'target-server' | 'client' | 'hacker';
  data: T;
  sent_at: string | number;
}

// ==========================================
// W3-T1: L2/L4 Network & Host Telemetry Schemas
// ==========================================

/**
 * Một dòng trong bảng ARP Cache (/proc/net/arp)
 */
export interface ArpCacheEntry {
  ip: string;
  mac: string;
  expected_mac?: string;
  iface: string;
  role: 'CLIENT' | 'TARGET_SERVER' | 'HACKER' | 'GATEWAY' | (string & {});
  spoofed: boolean;
  nud_state?: string;
  updated_at: string;
}

export type ArpFsmState =
  | 'UNKNOWN'
  | 'VERIFIED'
  | 'SUSPICIOUS'
  | 'CONFLICT'
  | 'PROTECTED'
  | 'RECOVERY';

export type ArpOwnershipMode =
  | 'DYNAMIC'
  | 'ADMIN_STATIC'
  | 'AGENT_MANUAL'
  | 'AGENT_LEASE';

export type ClientRiskLevel = 'NONE' | 'ELEVATED' | 'POSSIBLE_MITM';

export interface ArpDefenseSnapshot {
  version: 'v1' | 'v2' | 'v3' | (string & {});
  monitored_ip: string;
  iface: string;
  fsm_state: ArpFsmState;
  nud_state: string;
  nud_lladdr?: string | null;
  verified_mac?: string | null;
  monitor_mac?: string | null;
  mac_verified: boolean;
  ownership: ArpOwnershipMode;
  pinned: boolean;
  lease_remaining_sec: number | null;
  anomaly_score: number | null;
  anomaly_band?: 'NORMAL' | 'ELEVATED' | 'HIGH' | null;
  last_x_t?: number | null;
  ewma_params?: {
    tau_sec: number;
    theta_clear: number;
    theta_warn: number;
    theta_high: number;
  } | null;
  client_risk: ClientRiskLevel;
  last_conflict_mac?: string | null;
  last_conflict_reason?: string;
  updated_at: string;
}

/**
 * Gói tin nhạy cảm (mật khẩu / token) bị bắt lén khi MitM ARP Spoofing đang kích hoạt
 */
export interface SniffedPacket {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  method: string;
  endpoint: string;
  username?: string;
  password?: string;
  token_preview?: string;
  raw_preview: string;
}

/**
 * Tổng hợp trạng thái tấn công mạng L2 (ARP Spoofing) trên God-View
 */
export interface NetworkAttackState {
  mitm_active: boolean;
  arp_table: ArpCacheEntry[];
  sniffed_packets: SniffedPacket[];
  arp_defense?: ArpDefenseSnapshot | null;
  last_updated: string;
}

// ==========================================
// OS (S1 SSH) & Application L7 (S3 DDoS) Telemetry Schemas
// ==========================================

/**
 * Một nút tiến trình trong Cây tiến trình (`pstree`) của Target Server
 */
export interface ProcessTreeNode {
  pid: number;
  name: string;
  cmd: string;
  user: string;
  suspicious?: boolean;
  children?: ProcessTreeNode[];
}

/**
 * Trạng thái phiên SSH (S1) từ Attacker tới Target Server
 */
export interface ReverseShellStatus {
  active: boolean;
  kind?: 'ssh_chain';
  spawned_at: string | null;
  shell_cmd: string | null;
  server_ip: string;
  hacker_ip: string;
  hacker_port: number;
  pid: number | null;
}

/**
 * Một mục cảnh báo tấn công DDoS Tầng Ứng dụng L7 (S3)
 */
export interface L7SecurityAlert {
  id: string;
  timestamp: string;
  category: 'HEAVY_DOS';
  severity: 'HIGH' | 'CRITICAL';
  client_ip: string;
  endpoint: string;
  payload_preview: string;
  status_code: number;
  blocked: boolean;
  attempts_count?: number;
  rate_rps?: number;
  rule_id?: string;
  rule_name?: string;
  matched_patterns?: string[];
  threshold?: string;
}

/**
 * Bộ đếm thống kê đòn tấn công DDoS L7 (S3)
 */
export interface L7AttackCounters {
  heavy_dos_count: number;
}

/**
 * Tổng hợp trạng thái giám sát HĐH (S1 SSH) & Tầng Ứng dụng L7 (S3 DDoS) trên God-View
 */
export interface OsAndL7AttackState {
  pstree: ProcessTreeNode[];
  suspicious_processes: string[];
  reverse_shell: ReverseShellStatus;
  l7_alerts: L7SecurityAlert[];
  l7_counters: L7AttackCounters;
  last_updated: string;
}

// ==========================================
// 3-Layer Defense Funnel Schemas (L1 Network - L2 OS - L3 App)
// ==========================================

export type DefenseLayerId = 'l1' | 'l2' | 'l3';

export interface L3SubFlagsState {
  rate_limit: boolean;
}

/**
 * Trạng thái tổng hợp của 3 Lớp Khiên Chắn trên God-View:
 * - l1_network: Khiên Mạng (L1) — Static ARP chống S2 ARP Spoofing & iptables chặn IP
 * - l2_os: Khiên Hệ điều hành (L2) — Kiểm soát truy cập S1 SSH / tài khoản dịch vụ
 * - l3_app: Khiên Ứng dụng (L3/L7) — Dynamic Rate Limiting & IP Ban chống S3 App DDoS
 */
export interface ThreeLayerDefenseState {
  l1_network: boolean;
  l2_os: boolean;
  l3_app: boolean | null;
  l3_subflags: L3SubFlagsState | null;
  updated_at: string;
}

export interface LabResetSummary {
  network_arp_restored: boolean;
  mitm_disabled: boolean;
  os_reverse_shell_killed: boolean;
  telemetry_buffer_cleared: boolean;
  defense_shields_reset: boolean;
  target_app_reset: boolean;
  target_reset_details: Record<string, unknown> | null;
  elapsed_ms: number;
  within_3s_sla: boolean;
  timestamp: string;
}

// ==========================================
// Type Guards (Kiểm tra kiểu lúc runtime)
// ==========================================

/**
 * Type guard kiểm tra đối tượng có phải TelemetryLog hợp lệ không
 */
export function isTelemetryLog(obj: unknown): obj is TelemetryLog {
  if (typeof obj !== 'object' || obj === null) return false;
  const log = obj as Record<string, unknown>;
  return (
    (typeof log.timestamp === 'string' || typeof log.timestamp === 'number') &&
    typeof log.method === 'string' &&
    typeof log.endpoint === 'string' &&
    typeof log.status_code === 'number' &&
    typeof log.response_time === 'number' &&
    typeof log.client_ip === 'string' &&
    (typeof log.payload_summary === 'object' || typeof log.payload_summary === 'string')
  );
}
