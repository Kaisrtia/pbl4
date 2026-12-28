import type {
  AuthorizedKeySummary,
  BackdoorScanReport,
  SshAnomalyReason,
  SshAuditEvent,
  SshSecuritySnapshot,
  SshSessionCommandEntry,
  SshTrackedSession,
} from '@shared/schemas';

const ALLOWED_PUBKEY_PREFIXES = [
  'ssh-ed25519',
  'ssh-rsa',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'sk-ssh-ed25519@openssh.com',
  'sk-ecdsa-sha2-nistp256@openssh.com',
];

const AUTOMATED_BANNER_RE = /(paramiko|libssh|golang|go\b|python|netmiko|fabric|asyncssh|curl)/i;
const SUSPICIOUS_CMD_RE = /(python3?\s+-u\s+-|authorized_keys|crontab|\/etc\/(?:passwd|shadow|hostname|sudoers)|curl\s|wget\s|nc\s|bash\s+-i|chmod\s+\+s|base64)/i;

function normalizeIp(ip: string): string {
  const cleaned = String(ip || '').trim().replace(/^::ffff:/, '');
  return cleaned === '::1' ? '127.0.0.1' : cleaned;
}

export function validateAdminPublicKeyInput(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new Error('Public Key phải là chuỗi văn bản.');
  }
  const text = raw.trim();
  if (!text) {
    throw new Error('Vui lòng dán chuỗi OpenSSH Public Key (.pub).');
  }
  const upper = text.toUpperCase();
  if (upper.includes('PRIVATE KEY') || upper.includes('BEGIN OPENSSH') || upper.includes('BEGIN RSA') || upper.includes('BEGIN EC')) {
    throw new Error('TỪ CHỐI: Tuyệt đối không nhập Private Key lên SIEM! Chỉ nạp Public Key (.pub) do Admin tự tạo trên máy cá nhân.');
  }
  if (/[\r\n\x00-\x1f\x7f]/.test(text) || text.length > 4096) {
    throw new Error('Public Key phải gồm đúng 1 dòng hợp lệ (không xuống dòng, tối đa 4096 ký tự).');
  }
  const parts = text.split(/\s+/);
  const typeIdx = parts.findIndex((p) => ALLOWED_PUBKEY_PREFIXES.includes(p));
  if (typeIdx < 0 || typeIdx + 1 >= parts.length) {
    throw new Error('Định dạng Public Key không hợp lệ (cần bắt đầu bằng ssh-ed25519, ssh-rsa hoặc ecdsa-sha2-...).');
  }
  const blob = Buffer.from(parts[typeIdx + 1], 'base64');
  if (blob.length < 32) {
    throw new Error('Dữ liệu khóa Public Key không hợp lệ (quá ngắn).');
  }
  return text;
}

export class SshSecurityMonitor {
  private readonly sessions = new Map<string, SshTrackedSession>();
  private authorizedKeys: AuthorizedKeySummary[] = [];
  private authorizedKeysBackupActive = false;
  private l2SshPolicyActive = false;
  private agentReachable = false;
  private l2AgentSynced = false;
  private sshPolicyMode: string | null = null;
  private iptablesBanActive = false;
  private blockedPacketsPort22 = 0;
  private authRejectedCount = 0;
  private killedSessionsCount = 0;
  private revokedKeysCount = 0;
  private lastBackdoorScan: BackdoorScanReport | null = null;
  private whitelistIps = new Set<string>(['127.0.0.1', '::1']);
  private readonly workHours = {
    start_hour: Number(process.env.SSH_WORK_START_HOUR ?? 8),
    end_hour: Number(process.env.SSH_WORK_END_HOUR ?? 18),
  };
  private updatedAt = new Date().toISOString();
  private static readonly MAX_SESSIONS = 60;
  private static readonly MAX_COMMANDS_PER_SESSION = 60;

  setWhitelistIps(ips: string[]) {
    this.whitelistIps = new Set(['127.0.0.1', '::1', ...ips.map(normalizeIp)].filter(Boolean));
    // Re-evaluate whitelisted flag on existing sessions
    for (const s of this.sessions.values()) {
      s.whitelisted = this.isWhitelisted(s.src_ip);
    }
    this.updatedAt = new Date().toISOString();
  }

  isWhitelisted(ip: string): boolean {
    const norm = normalizeIp(ip);
    return this.whitelistIps.has(norm) || norm === 'localhost';
  }

  private isOffHours(isoTimestamp: string): boolean {
    const dt = new Date(isoTimestamp);
    if (Number.isNaN(dt.getTime())) return false;
    const hour = dt.getHours();
    return hour < this.workHours.start_hour || hour >= this.workHours.end_hour;
  }

  private addAnomaly(session: SshTrackedSession, reason: SshAnomalyReason) {
    if (!session.anomalies.includes(reason)) {
      session.anomalies.push(reason);
    }
    session.suspicious = session.anomalies.length > 0;
  }

  private appendCommand(session: SshTrackedSession, entry: SshSessionCommandEntry) {
    const last = session.commands[session.commands.length - 1];
    if (last && last.kind === entry.kind && last.command === entry.command && last.file_path === entry.file_path) {
      return;
    }
    session.commands.push(entry);
    if (session.commands.length > SshSecurityMonitor.MAX_COMMANDS_PER_SESSION) {
      session.commands.shift();
    }
  }

  private pruneOldSessions() {
    if (this.sessions.size <= SshSecurityMonitor.MAX_SESSIONS) return;
    const sorted = [...this.sessions.entries()].sort((a, b) => a[1].last_seen_at.localeCompare(b[1].last_seen_at));
    while (this.sessions.size > SshSecurityMonitor.MAX_SESSIONS && sorted.length > 0) {
      const oldest = sorted.shift();
      if (oldest) this.sessions.delete(oldest[0]);
    }
  }

  ingestEvent(event: SshAuditEvent): { session: SshTrackedSession; isNewAnomaly: boolean } {
    const ts = event.timestamp || new Date().toISOString();
    const srcIp = normalizeIp(event.src_ip);
    const user = (event.user || 'unknown').trim() || 'unknown';
    const sessionKey = (event.session_id && event.session_id.trim()) || `ssh-${srcIp}-${user}`;

    let session = this.sessions.get(sessionKey);
    const prevAnomalyCount = session ? session.anomalies.length : 0;

    if (!session) {
      session = {
        session_id: sessionKey,
        src_ip: srcIp,
        user,
        fingerprint: event.fingerprint || null,
        key_type: event.key_type || null,
        client_banner: event.client_banner || null,
        pid: typeof event.pid === 'number' ? event.pid : null,
        started_at: ts,
        last_seen_at: ts,
        active: event.event_type !== 'SESSION_CLOSED' && event.event_type !== 'AUTH_FAILED',
        whitelisted: this.isWhitelisted(srcIp),
        suspicious: false,
        anomalies: [],
        commands: [],
        contained: false,
        key_revoked: false,
      };
      this.sessions.set(sessionKey, session);
      this.pruneOldSessions();
    } else {
      session.last_seen_at = ts;
      if (event.fingerprint) session.fingerprint = event.fingerprint;
      if (event.key_type) session.key_type = event.key_type;
      if (event.client_banner) session.client_banner = event.client_banner;
      if (typeof event.pid === 'number') session.pid = event.pid;
      if (user !== 'unknown' && session.user === 'unknown') session.user = user;
    }

    // Context evaluation (Whitelist IP, Off-hours, Automated Client, Concurrent Fingerprint IP)
    if (!session.whitelisted && srcIp && srcIp !== '0.0.0.0') {
      this.addAnomaly(session, 'NON_WHITELIST_IP');
    }
    if (event.event_type === 'AUTH_ACCEPTED' && !session.whitelisted && this.isOffHours(ts)) {
      this.addAnomaly(session, 'OFF_HOURS');
    }
    if (session.client_banner && AUTOMATED_BANNER_RE.test(session.client_banner)) {
      this.addAnomaly(session, 'AUTOMATED_CLIENT');
    }
    if (session.fingerprint) {
      for (const other of this.sessions.values()) {
        if (
          other.session_id !== session.session_id &&
          other.active &&
          other.fingerprint === session.fingerprint &&
          other.src_ip !== session.src_ip
        ) {
          this.addAnomaly(session, 'CONCURRENT_IP');
          this.addAnomaly(other, 'CONCURRENT_IP');
        }
      }
    }

    // Event-specific timeline entries
    switch (event.event_type) {
      case 'AUTH_ACCEPTED':
        session.active = true;
        this.appendCommand(session, {
          timestamp: ts,
          kind: 'auth',
          command: `Accepted ${event.key_type || 'publickey'} for ${session.user}${session.fingerprint ? ` (${session.fingerprint})` : ''}`,
          pid: session.pid,
        });
        break;
      case 'AUTH_FAILED':
        session.active = false;
        this.authRejectedCount += 1;
        this.appendCommand(session, {
          timestamp: ts,
          kind: 'blocked',
          command: `BLOCKED [OpenSSH Auth]: Rejected ${event.key_type || 'publickey'} for ${session.user}@${srcIp}`,
          pid: session.pid,
        });
        break;
      case 'CLIENT_BANNER':
        this.appendCommand(session, {
          timestamp: ts,
          kind: 'banner',
          command: `SSH banner: ${event.client_banner || 'unknown'}`,
          pid: session.pid,
        });
        break;
      case 'SESSION_OPENED':
        session.active = true;
        this.appendCommand(session, {
          timestamp: ts,
          kind: 'shell',
          command: event.command || 'SSH session opened',
          pid: session.pid,
        });
        break;
      case 'COMMAND_EXEC': {
        session.active = true;
        const cmd = event.command || 'unknown command';
        if (SUSPICIOUS_CMD_RE.test(cmd)) {
          this.addAnomaly(session, 'SUSPICIOUS_EXEC');
        }
        this.appendCommand(session, {
          timestamp: ts,
          kind: 'exec',
          command: cmd,
          pid: typeof event.pid === 'number' ? event.pid : session.pid,
        });
        break;
      }
      case 'SFTP_ACCESS':
        session.active = true;
        this.addAnomaly(session, 'SFTP_EXFIL');
        this.appendCommand(session, {
          timestamp: ts,
          kind: 'sftp',
          command: event.command || `sftp read ${event.file_path || ''}`.trim(),
          file_path: event.file_path || null,
          pid: session.pid,
        });
        break;
      case 'SESSION_CLOSED':
        session.active = false;
        this.appendCommand(session, {
          timestamp: ts,
          kind: 'system',
          command: 'SSH session closed',
          pid: session.pid,
        });
        break;
    }

    this.updatedAt = ts;
    return {
      session: this.cloneSession(session),
      isNewAnomaly: session.anomalies.length > prevAnomalyCount,
    };
  }

  markIpContained(ip: string, killedCount = 0) {
    const norm = normalizeIp(ip);
    const now = new Date().toISOString();
    let matched = false;
    for (const s of this.sessions.values()) {
      if (s.src_ip === norm) {
        matched = true;
        s.active = false;
        s.contained = true;
        this.appendCommand(s, {
          timestamp: now,
          kind: 'blocked',
          command: `BLOCKED [Containment]: iptables DROP :22 + L2 Policy${killedCount > 0 ? ` · killed ${killedCount} PID` : ''}`,
        });
      }
    }
    if (!matched) {
      const session = this.ensureSessionForIp(norm, now);
      session.active = false;
      session.contained = true;
      this.appendCommand(session, {
        timestamp: now,
        kind: 'blocked',
        command: `BLOCKED [Containment]: iptables DROP :22 + L2 Policy${killedCount > 0 ? ` · killed ${killedCount} PID` : ''}`,
      });
    }
    this.l2SshPolicyActive = true;
    this.updatedAt = now;
  }

  markFingerprintRevoked(fingerprint: string, revokedCount = 1, killedCount = 0) {
    const now = new Date().toISOString();
    let matched = false;
    for (const s of this.sessions.values()) {
      if (s.fingerprint === fingerprint) {
        matched = true;
        s.active = false;
        s.key_revoked = true;
        this.appendCommand(s, {
          timestamp: now,
          kind: 'blocked',
          command: `BLOCKED [Key Revoked]: Removed ${fingerprint} from authorized_keys${killedCount > 0 ? ` · killed ${killedCount} PID` : ''}`,
        });
      }
    }
    if (!matched && this.sessions.size > 0) {
      const latest = [...this.sessions.values()].sort((a, b) => b.last_seen_at.localeCompare(a.last_seen_at))[0];
      if (latest) {
        this.appendCommand(latest, {
          timestamp: now,
          kind: 'blocked',
          command: `BLOCKED [Key Revoked]: Removed ${fingerprint} from authorized_keys${killedCount > 0 ? ` · killed ${killedCount} PID` : ''}`,
        });
      }
    }
    this.authorizedKeys = this.authorizedKeys.filter((k) => k.fingerprint !== fingerprint);
    this.authorizedKeysBackupActive = true;
    this.revokedKeysCount += Math.max(0, revokedCount);
    this.updatedAt = now;
  }

  private ensureSessionForIp(srcIp: string, ts: string): SshTrackedSession {
    const norm = normalizeIp(srcIp);
    const existing = [...this.sessions.values()]
      .filter((s) => s.src_ip === norm)
      .sort((a, b) => b.last_seen_at.localeCompare(a.last_seen_at))[0];
    if (existing) {
      existing.last_seen_at = ts;
      return existing;
    }
    const key = `ssh-blocked-${norm}`;
    const created: SshTrackedSession = {
      session_id: key,
      src_ip: norm,
      user: 'ssh-peer',
      fingerprint: null,
      key_type: null,
      client_banner: null,
      pid: null,
      started_at: ts,
      last_seen_at: ts,
      active: false,
      whitelisted: this.isWhitelisted(norm),
      suspicious: !this.isWhitelisted(norm),
      anomalies: this.isWhitelisted(norm) ? [] : ['NON_WHITELIST_IP'],
      commands: [],
      contained: false,
      key_revoked: false,
    };
    this.sessions.set(key, created);
    this.pruneOldSessions();
    return created;
  }

  recordBlockedAction(srcIp: string, command: string, timestamp?: string) {
    const ts = timestamp || new Date().toISOString();
    const session = this.ensureSessionForIp(srcIp, ts);
    this.appendCommand(session, {
      timestamp: ts,
      kind: 'blocked',
      command,
    });
    this.updatedAt = ts;
  }

  recordDroppedPort22Packet(count = 1) {
    this.blockedPacketsPort22 += Math.max(0, count);
    this.updatedAt = new Date().toISOString();
  }

  recordKilledPids(count: number) {
    if (count > 0) {
      this.killedSessionsCount += count;
      this.updatedAt = new Date().toISOString();
    }
  }

  setEnforcementStatus(patch: {
    agentReachable?: boolean;
    l2AgentSynced?: boolean;
    sshPolicyMode?: string | null;
    iptablesBanActive?: boolean;
  }) {
    if (typeof patch.agentReachable === 'boolean') this.agentReachable = patch.agentReachable;
    if (typeof patch.l2AgentSynced === 'boolean') this.l2AgentSynced = patch.l2AgentSynced;
    if (patch.sshPolicyMode !== undefined) this.sshPolicyMode = patch.sshPolicyMode;
    if (typeof patch.iptablesBanActive === 'boolean') this.iptablesBanActive = patch.iptablesBanActive;
    this.updatedAt = new Date().toISOString();
  }

  syncTargetSshStatus(data: {
    authorized_keys?: AuthorizedKeySummary[];
    authorized_keys_backup_active?: boolean;
    ssh_policy_active?: boolean;
    ssh_policy_mode?: string | null;
    blocked?: boolean;
    agent_reachable?: boolean;
  }) {
    if (Array.isArray(data.authorized_keys)) {
      this.authorizedKeys = data.authorized_keys.map((k) => ({ ...k }));
    }
    if (typeof data.authorized_keys_backup_active === 'boolean') {
      this.authorizedKeysBackupActive = data.authorized_keys_backup_active;
    }
    if (typeof data.ssh_policy_active === 'boolean') {
      this.l2SshPolicyActive = data.ssh_policy_active;
    }
    if (data.ssh_policy_mode !== undefined) {
      this.sshPolicyMode = data.ssh_policy_mode;
    }
    if (typeof data.blocked === 'boolean') {
      this.iptablesBanActive = data.blocked;
    }
    if (typeof data.agent_reachable === 'boolean') {
      this.agentReachable = data.agent_reachable;
    }
    this.updatedAt = new Date().toISOString();
  }

  setL2SshPolicyActive(active: boolean) {
    this.l2SshPolicyActive = active;
    if (active) {
      for (const s of this.sessions.values()) {
        if (!s.whitelisted) s.active = false;
      }
    }
    this.updatedAt = new Date().toISOString();
  }

  setBackdoorReport(report: BackdoorScanReport) {
    this.lastBackdoorScan = JSON.parse(JSON.stringify(report)) as BackdoorScanReport;
    this.updatedAt = report.scanned_at || new Date().toISOString();
  }

  private cloneSession(s: SshTrackedSession): SshTrackedSession {
    return {
      ...s,
      anomalies: [...s.anomalies],
      commands: s.commands.map((c) => ({ ...c })),
    };
  }

  getSnapshot(): SshSecuritySnapshot {
    const list = [...this.sessions.values()]
      .map((s) => this.cloneSession(s))
      .sort((a, b) => Number(b.active) - Number(a.active) || b.last_seen_at.localeCompare(a.last_seen_at));
    return {
      sessions: list,
      authorized_keys: this.authorizedKeys.map((k) => ({ ...k })),
      authorized_keys_backup_active: this.authorizedKeysBackupActive,
      l2_ssh_policy_active: this.l2SshPolicyActive,
      last_backdoor_scan: this.lastBackdoorScan
        ? (JSON.parse(JSON.stringify(this.lastBackdoorScan)) as BackdoorScanReport)
        : null,
      whitelist_ips: [...this.whitelistIps],
      work_hours: { ...this.workHours },
      evaluation: {
        agent_reachable: this.agentReachable,
        l2_agent_synced: this.l2AgentSynced,
        ssh_policy_mode: this.sshPolicyMode,
        iptables_ban_active: this.iptablesBanActive,
        blocked_packets_port22: this.blockedPacketsPort22,
        auth_rejected_count: this.authRejectedCount,
        killed_sessions_count: this.killedSessionsCount,
        revoked_keys_count: this.revokedKeysCount,
        suspicious_sessions_count: list.filter((s) => s.suspicious).length,
        contained_sessions_count: list.filter((s) => s.contained).length,
      },
      updated_at: this.updatedAt,
    };
  }

  reset() {
    this.sessions.clear();
    this.lastBackdoorScan = null;
    this.l2SshPolicyActive = false;
    this.l2AgentSynced = false;
    this.sshPolicyMode = null;
    this.iptablesBanActive = false;
    this.blockedPacketsPort22 = 0;
    this.authRejectedCount = 0;
    this.killedSessionsCount = 0;
    this.revokedKeysCount = 0;
    this.authorizedKeysBackupActive = false;
    this.updatedAt = new Date().toISOString();
  }
}
