import type {
  AutoMitigationState,
  DefenseLayerId,
  DetectionRuleDefinition,
  DetectionRuleHitEvent,
  IpBlockActionSource,
  IpBlockEnforcementLayer,
  IpBlockEntry,
  ThreeLayerDefenseState,
} from '@shared/schemas';
import { isValidIpv4OrHost } from '../../../shared/schemas/lan-v2';

export interface DefenseStateFlags {
  l3_master: boolean;
  anti_sqli: boolean;
  rate_limit: boolean;
  input_sanitization: boolean;
  auto_block?: boolean;
}

export type DefenseSubFlag = 'anti_sqli' | 'rate_limit' | 'input_sanitization';

const VALID_SUB_FLAGS: ReadonlySet<string> = new Set([
  'anti_sqli',
  'rate_limit',
  'input_sanitization',
]);

const VALID_LAYERS: ReadonlySet<string> = new Set(['l1', 'l2', 'l3']);

export function isDefenseSubFlag(flag: unknown): flag is DefenseSubFlag {
  return typeof flag === 'string' && VALID_SUB_FLAGS.has(flag);
}

export function isDefenseLayerId(layer: unknown): layer is DefenseLayerId {
  return typeof layer === 'string' && VALID_LAYERS.has(layer);
}

export interface IpBlockExecutionResult {
  entry: IpBlockEntry;
  l1_synced: boolean;
  l3_synced: boolean;
}

export interface AutoMitigationTriggerOutcome {
  triggered: boolean;
  blocked_ip: string | null;
  shield_enabled: DefenseLayerId | null;
  shields_enabled: DefenseLayerId[];
  entry: IpBlockEntry | null;
  reaction_latency_ms: number | null;
}

export interface AutoMitigationMetrics {
  last_reaction_ms: number | null;
  avg_reaction_ms: number | null;
  total_auto_actions: number;
  auto_blocked_count: number;
  manual_blocked_count: number;
}

export interface AutoMitigationStateWithMetrics extends AutoMitigationState {
  metrics: AutoMitigationMetrics;
}

export interface ThreeMachineResetResult {
  target_reset: boolean;
  target_details: Record<string, unknown> | null;
  target_blocklist_cleared: boolean;
  target_agent_reset: boolean;
  attacker_reset: boolean;
  attacker_mix_stopped?: boolean;
  attacker_runs_stopped?: boolean;
}

function normalizeIpKey(ip: string): string {
  const cleaned = String(ip || '').trim().replace(/^::ffff:/, '');
  return cleaned === '::1' ? '127.0.0.1' : cleaned;
}

/**
 * EC-SQLI-02: Hợp nhất mức chặn Blocklist theo nguyên tắc CHỈ NÂNG CẤP
 * (L3_APP_BAN + L1_IPTABLES -> BOTH; không bao giờ hạ từ BOTH xuống L3_APP_BAN).
 */
export function mergeEnforcement(
  existing: IpBlockEnforcementLayer | undefined,
  incoming: IpBlockEnforcementLayer,
): IpBlockEnforcementLayer {
  if (!existing || existing === incoming) return incoming;
  if (existing === 'BOTH' || incoming === 'BOTH') return 'BOTH';
  return 'BOTH';
}

/**
 * Target is authoritative for L3; God-View Hub coordinates:
 * - L1 (Network: iptables / Static ARP / Dynamic IP Ban)
 * - L2 (OS/Kernel: syncookies / ulimit / cgroups)
 * - L3 (App: SQLi / RateLimit / InputSanitization / L7 IP Ban)
 * - F3-T1: Auto-Mitigation & Manual Active IP Blocklist
 * - F4-T1: Synchronized 3-Machine 1-Touch LAN Reset
 */
export class TargetDefense {
  state: boolean | null = null;
  currentState: DefenseStateFlags | null = null;
  l1Network: boolean = false;
  l2Os: boolean = false;

  private targetUrl: string;
  private targetAgentUrl: string;
  private attackerUrl: string;
  private attackerApiToken?: string;
  private pending: Promise<unknown> = Promise.resolve();

  // F3-T1: Auto-Mitigation & Active IP Blocklist State
  private autoMitigationEnabled = false;
  private autoBlockIpEnabled = true;
  private autoEnableShieldEnabled = true;
  private whitelistIps: Set<string> = new Set(['127.0.0.1', '::1']);
  private readonly blocklist = new Map<string, IpBlockEntry>();
  private readonly inFlightBlocks = new Map<string, Promise<IpBlockExecutionResult>>();
  private autoMitigationUpdatedAt = new Date().toISOString();
  private lastReactionMs: number | null = null;
  private totalReactionMs = 0;
  private totalAutoActions = 0;

  constructor(
    targetUrl: string,
    options?: {
      targetAgentUrl?: string;
      attackerUrl?: string;
      attackerApiToken?: string;
      whitelistIps?: string[];
    },
  ) {
    this.targetUrl = targetUrl.trim().replace(/\/+$/, '');
    this.targetAgentUrl = (options?.targetAgentUrl || '').trim().replace(/\/+$/, '');
    this.attackerUrl = (options?.attackerUrl || '').trim().replace(/\/+$/, '');
    if (options?.attackerApiToken !== undefined) {
      this.attackerApiToken = options.attackerApiToken.trim();
    }
    if (Array.isArray(options?.whitelistIps)) {
      this.setWhitelistIps(options.whitelistIps);
    }
  }

  private getAttackerHeaders(): Record<string, string> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    const token =
      this.attackerApiToken !== undefined
        ? this.attackerApiToken
        : (process.env.ATTACKER_API_TOKEN || '').trim();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    return headers;
  }

  getTargetUrl(): string {
    return this.targetUrl;
  }

  setTargetUrl(nextUrl: string): boolean {
    const normalized = nextUrl.trim().replace(/\/+$/, '');
    if (!normalized || normalized === this.targetUrl) return false;
    this.targetUrl = normalized;
    this.state = null;
    this.currentState = null;
    // Gỡ các entry L3_APP_BAN đồng bộ từ Target cũ để tránh lệch trạng thái khi đổi máy Target
    for (const [ip, entry] of this.blocklist.entries()) {
      if (entry.enforcement === 'L3_APP_BAN') {
        this.blocklist.delete(ip);
      }
    }
    return true;
  }

  setTargetAgentUrl(nextUrl: string): void {
    this.targetAgentUrl = nextUrl.trim().replace(/\/+$/, '');
  }

  setAttackerUrl(nextUrl: string): void {
    this.attackerUrl = nextUrl.trim().replace(/\/+$/, '');
  }

  setWhitelistIps(ips: string[]): void {
    this.whitelistIps = new Set(
      ['127.0.0.1', '::1', ...ips.map((ip) => normalizeIpKey(ip))].filter(Boolean),
    );
    this.autoMitigationUpdatedAt = new Date().toISOString();
  }

  isWhitelisted(ip: string): boolean {
    const norm = normalizeIpKey(ip);
    return this.whitelistIps.has(norm) || norm === 'localhost';
  }

  isIpBlocked(ip: string): boolean {
    const norm = normalizeIpKey(ip);
    const entry = this.blocklist.get(norm);
    if (!entry) return false;
    if (entry.expires_at) {
      const expMs = Date.parse(entry.expires_at);
      if (Number.isFinite(expMs) && expMs <= Date.now()) {
        this.blocklist.delete(norm);
        this.autoMitigationUpdatedAt = new Date().toISOString();
        return false;
      }
    }
    return Boolean(entry.active);
  }

  /**
   * Tự động gỡ bỏ các IP trong Blocklist đã quá hạn expires_at
   */
  pruneExpiredBlocklist(nowMs: number = Date.now()): string[] {
    const removed: string[] = [];
    for (const [ip, entry] of this.blocklist.entries()) {
      if (entry.expires_at) {
        const expMs = Date.parse(entry.expires_at);
        if (Number.isFinite(expMs) && expMs <= nowMs) {
          this.blocklist.delete(ip);
          removed.push(ip);
        }
      }
    }
    if (removed.length > 0) {
      this.autoMitigationUpdatedAt = new Date(nowMs).toISOString();
    }
    return removed;
  }

  getAutoMitigationState(): AutoMitigationStateWithMetrics {
    this.pruneExpiredBlocklist();
    const entries = [...this.blocklist.values()].map((item) => ({ ...item }));
    let autoCount = 0;
    let manualCount = 0;
    for (const item of entries) {
      if (item.source === 'AUTO_RULE') autoCount += 1;
      else manualCount += 1;
    }
    return {
      enabled: this.autoMitigationEnabled,
      auto_block_ip: this.autoBlockIpEnabled,
      auto_enable_shield: this.autoEnableShieldEnabled,
      whitelist_ips: [...this.whitelistIps],
      active_blocklist: entries,
      updated_at: this.autoMitigationUpdatedAt,
      metrics: {
        last_reaction_ms: this.lastReactionMs,
        avg_reaction_ms:
          this.totalAutoActions > 0
            ? Math.round((this.totalReactionMs / this.totalAutoActions) * 10) / 10
            : null,
        total_auto_actions: this.totalAutoActions,
        auto_blocked_count: autoCount,
        manual_blocked_count: manualCount,
      },
    };
  }

  async setAutoMitigation(patch: {
    enabled?: boolean;
    auto_block_ip?: boolean;
    auto_enable_shield?: boolean;
  }): Promise<AutoMitigationState> {
    if (typeof patch.enabled === 'boolean') this.autoMitigationEnabled = patch.enabled;
    if (typeof patch.auto_block_ip === 'boolean') this.autoBlockIpEnabled = patch.auto_block_ip;
    if (typeof patch.auto_enable_shield === 'boolean') {
      this.autoEnableShieldEnabled = patch.auto_enable_shield;
    }
    this.autoMitigationUpdatedAt = new Date().toISOString();

    // Đồng bộ cờ auto_block sang Target App (F3-T3) ở chế độ best-effort
    const syncAutoBlock = this.autoMitigationEnabled && this.autoBlockIpEnabled;
    try {
      await fetch(`${this.targetUrl}/api/defense/set`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ auto_block: syncAutoBlock }),
        signal: AbortSignal.timeout(1200),
      });
    } catch {
      // Target có thể offline hoặc chạy mock server không cần auto_block
    }

    return this.getAutoMitigationState();
  }

  /**
   * F3-T1: Chặn IP nguồn (từ AUTO_RULE hoặc MANUAL_ADMIN) và đẩy lệnh xuống:
   * - L3 App (Target App F3-T3: POST /api/defense/blocklist/block)
   * - L1 Network (TV2 Defense Agent iptables: POST /api/blocklist/block)
   */
  async blockIp(params: {
    ip: string;
    reason: string;
    source: IpBlockActionSource;
    enforcement?: IpBlockEnforcementLayer;
    rule_id?: string | null;
    duration_ms?: number | null;
  }): Promise<IpBlockExecutionResult> {
    const normIp = normalizeIpKey(params.ip);
    if (!isValidIpv4OrHost(normIp)) {
      throw new Error(`Địa chỉ IP không hợp lệ: "${params.ip}"`);
    }
    if (this.isWhitelisted(normIp)) {
      throw new Error(
        `Không thể chặn IP "${normIp}" vì nằm trong Monitor Whitelist (bảo vệ kết nối SIEM).`,
      );
    }

    const existing = this.blocklist.get(normIp);
    const enforcement: IpBlockEnforcementLayer = mergeEnforcement(
      existing?.enforcement,
      params.enforcement || 'BOTH',
    );
    const inFlightKey = `${normIp}:${enforcement}`;
    if (params.source === 'AUTO_RULE') {
      const existingInFlight = this.inFlightBlocks.get(inFlightKey);
      if (existingInFlight) {
        return existingInFlight;
      }
    }

    const nowIso = new Date().toISOString();
    const expiresAt =
      typeof params.duration_ms === 'number' && params.duration_ms > 0
        ? new Date(Date.now() + params.duration_ms).toISOString()
        : null;

    const entry: IpBlockEntry = {
      ip: normIp,
      reason: params.reason.trim() || 'Blocked by God-View Defense Hub',
      rule_id: params.rule_id ?? existing?.rule_id ?? null,
      source: params.source,
      enforcement,
      blocked_at: existing?.blocked_at || nowIso,
      expires_at: expiresAt,
      active: true,
      hit_count: (existing?.hit_count || 0) + 1,
    };
    this.blocklist.set(normIp, entry);
    this.autoMitigationUpdatedAt = nowIso;

    const executeSync = (async (): Promise<IpBlockExecutionResult> => {
      let l1Synced = false;
      let l3Synced = false;

      const tasks: Promise<void>[] = [];

      if (enforcement === 'L3_APP_BAN' || enforcement === 'BOTH') {
        tasks.push(
          fetch(`${this.targetUrl}/api/defense/blocklist/block`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              ip: normIp,
              mode: params.source === 'AUTO_RULE' ? 'AUTO' : 'MANUAL',
              rule_id: entry.rule_id ?? undefined,
              reason: `[${params.source}] ${entry.reason}`,
              duration_ms: params.duration_ms ?? null,
            }),
            signal: AbortSignal.timeout(1500),
          })
            .then((res) => {
              if (res.ok) l3Synced = true;
            })
            .catch(() => {
              l3Synced = false;
            }),
        );
      }

      if ((enforcement === 'L1_IPTABLES' || enforcement === 'BOTH') && this.targetAgentUrl) {
        tasks.push(
          fetch(`${this.targetAgentUrl}/api/blocklist/block`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              schema_version: '2.0',
              action: 'BLOCK',
              ip: normIp,
              source: params.source,
              enforcement,
              reason: entry.reason,
              rule_id: entry.rule_id,
              requested_at: nowIso,
            }),
            signal: AbortSignal.timeout(1500),
          })
            .then((res) => {
              if (res.ok) l1Synced = true;
            })
            .catch(() => {
              l1Synced = false;
            }),
        );
      }

      await Promise.all(tasks);
      return { entry: { ...entry }, l1_synced: l1Synced, l3_synced: l3Synced };
    })();

    if (params.source === 'AUTO_RULE') {
      this.inFlightBlocks.set(inFlightKey, executeSync);
      executeSync.finally(() => {
        if (this.inFlightBlocks.get(inFlightKey) === executeSync) {
          this.inFlightBlocks.delete(inFlightKey);
        }
      });
    }

    return executeSync;
  }

  /**
   * F3-T1: Gỡ chặn IP thủ công ngay trên God-View Monitor (đồng bộ gỡ cả L1 iptables & L3 App Ban)
   */
  async unblockIp(ip: string): Promise<{
    ip: string;
    removed: boolean;
    l1_synced: boolean;
    l3_synced: boolean;
  }> {
    const normIp = normalizeIpKey(ip);
    const removed = this.blocklist.delete(normIp);
    for (const key of this.inFlightBlocks.keys()) {
      if (key.startsWith(`${normIp}:`)) {
        this.inFlightBlocks.delete(key);
      }
    }
    this.autoMitigationUpdatedAt = new Date().toISOString();

    let l1Synced = false;
    let l3Synced = false;

    const tasks: Promise<void>[] = [
      fetch(`${this.targetUrl}/api/defense/blocklist/unblock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: normIp }),
        signal: AbortSignal.timeout(1500),
      })
        .then((res) => {
          if (res.ok) l3Synced = true;
        })
        .catch(() => {
          l3Synced = false;
        }),
    ];

    if (this.targetAgentUrl) {
      tasks.push(
        fetch(`${this.targetAgentUrl}/api/blocklist/unblock`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            schema_version: '2.0',
            action: 'UNBLOCK',
            ip: normIp,
            source: 'MANUAL_ADMIN',
            enforcement: 'BOTH',
            reason: 'Unblocked by administrator on God-View Monitor',
            requested_at: new Date().toISOString(),
          }),
          signal: AbortSignal.timeout(1500),
        })
          .then((res) => {
            if (res.ok) l1Synced = true;
          })
          .catch(() => {
            l1Synced = false;
          }),
      );
    }

    await Promise.all(tasks);
    return { ip: normIp, removed, l1_synced: l1Synced, l3_synced: l3Synced };
  }

  async clearBlocklist(): Promise<{ cleared_count: number; l1_synced: boolean; l3_synced: boolean }> {
    const clearedCount = this.blocklist.size;
    this.blocklist.clear();
    this.inFlightBlocks.clear();
    this.autoMitigationUpdatedAt = new Date().toISOString();

    let l1Synced = false;
    let l3Synced = false;
    const tasks: Promise<void>[] = [
      fetch(`${this.targetUrl}/api/defense/blocklist`, {
        method: 'DELETE',
        signal: AbortSignal.timeout(1500),
      })
        .then((res) => {
          if (res.ok) l3Synced = true;
        })
        .catch(() => {
          l3Synced = false;
        }),
    ];
    if (this.targetAgentUrl) {
      tasks.push(
        fetch(`${this.targetAgentUrl}/api/blocklist`, {
          method: 'DELETE',
          signal: AbortSignal.timeout(1500),
        })
          .then((res) => {
            if (res.ok) l1Synced = true;
          })
          .catch(() => {
            l1Synced = false;
          }),
      );
    }
    await Promise.all(tasks);
    return { cleared_count: clearedCount, l1_synced: l1Synced, l3_synced: l3Synced };
  }

  /**
   * Đồng bộ ngược một IP đã bị Target App (L3) tự động/thủ công chặn về Active IP Blocklist của God-View
   * để quản trị viên luôn nhìn thấy và có thể bấm UNBLOCK trực tiếp trên SIEM.
   */
  syncBlockedIpFromTarget(params: {
    ip: string;
    reason?: string;
    rule_id?: string | null;
    mode?: string;
    blocked_at?: string;
    expires_at?: string | null;
    violation_count?: number;
    is_poll_sync?: boolean;
  }): { changed: boolean; entry: IpBlockEntry | null } {
    const normIp = normalizeIpKey(params.ip);
    if (!isValidIpv4OrHost(normIp)) {
      return { changed: false, entry: null };
    }
    const existing = this.blocklist.get(normIp);
    // Bỏ qua nếu bản ghi từ Target đã hết hạn (chỉ xóa entry thuần L3_APP_BAN, giữ nguyên BOTH / L1_IPTABLES)
    if (params.expires_at) {
      const expMs = Date.parse(params.expires_at);
      if (Number.isFinite(expMs) && expMs <= Date.now()) {
        if (existing?.enforcement === 'L3_APP_BAN') {
          this.blocklist.delete(normIp);
          this.autoMitigationUpdatedAt = new Date().toISOString();
          return { changed: true, entry: null };
        }
        return { changed: false, entry: existing ? { ...existing } : null };
      }
    }

    const source: IpBlockActionSource =
      String(params.mode || '').toUpperCase() === 'MANUAL' ? 'MANUAL_ADMIN' : 'AUTO_RULE';
    const nextReason =
      (params.reason && params.reason.trim()) ||
      existing?.reason ||
      'Auto-blocked by Target Server L3 Application Defense';
    const nextRuleId = params.rule_id ?? existing?.rule_id ?? null;
    const nowIso = new Date().toISOString();

    // Khi đồng bộ thụ động (poll / GET), không cộng dồn hit_count giả
    const nextHitCount = params.is_poll_sync
      ? Math.max(existing?.hit_count || 0, params.violation_count || 1)
      : Math.max((existing?.hit_count || 0) + 1, params.violation_count || 1);

    const nextEnforcement = mergeEnforcement(existing?.enforcement, 'L3_APP_BAN');
    const nextExpiresAt =
      existing && existing.enforcement !== 'L3_APP_BAN' && existing.expires_at === null
        ? null
        : params.expires_at ?? existing?.expires_at ?? null;

    const entry: IpBlockEntry = {
      ip: normIp,
      reason: nextReason,
      rule_id: nextRuleId,
      source: existing?.source || source,
      enforcement: nextEnforcement,
      blocked_at: existing?.blocked_at || params.blocked_at || nowIso,
      expires_at: nextExpiresAt,
      active: true,
      hit_count: nextHitCount,
    };

    const changed =
      !existing ||
      existing.reason !== entry.reason ||
      existing.rule_id !== entry.rule_id ||
      existing.enforcement !== entry.enforcement ||
      existing.expires_at !== entry.expires_at ||
      existing.hit_count !== entry.hit_count;

    this.blocklist.set(normIp, entry);
    if (changed) {
      this.autoMitigationUpdatedAt = nowIso;
    }
    return { changed, entry: { ...entry } };
  }

  /**
   * Kéo danh sách IP đang bị chặn từ Target App (GET /api/defense/blocklist) để hợp nhất
   * và tự gỡ bỏ các entry L3_APP_BAN đã hết hạn hoặc đã được unblock trực tiếp trên Target.
   */
  async syncBlocklistFromTarget(): Promise<boolean> {
    let anyChanged = this.pruneExpiredBlocklist().length > 0;
    try {
      const res = await fetch(`${this.targetUrl}/api/defense/blocklist`, {
        signal: AbortSignal.timeout(1200),
      });
      if (!res.ok) return anyChanged;
      const data = (await res.json()) as {
        blocked_ips?: Array<{
          ip?: string;
          mode?: string;
          reason?: string;
          rule_id?: string;
          blocked_at?: string;
          expires_at?: string | null;
          violation_count?: number;
        }>;
      };
      if (!Array.isArray(data.blocked_ips)) return anyChanged;

      const remoteActiveIps = new Set<string>();
      for (const item of data.blocked_ips) {
        if (!item?.ip) continue;
        const normIp = normalizeIpKey(item.ip);
        if (!isValidIpv4OrHost(normIp)) continue;
        const result = this.syncBlockedIpFromTarget({
          ip: normIp,
          mode: item.mode,
          reason: item.reason,
          rule_id: item.rule_id ?? null,
          blocked_at: item.blocked_at,
          expires_at: item.expires_at ?? null,
          violation_count: item.violation_count,
          is_poll_sync: true,
        });
        if (result.entry) {
          remoteActiveIps.add(normIp);
        }
        if (result.changed) anyChanged = true;
      }

      // Gỡ các IP có enforcement === 'L3_APP_BAN' (nguồn Target) không còn tồn tại trên Target App
      for (const [ip, entry] of this.blocklist.entries()) {
        if (entry.enforcement === 'L3_APP_BAN' && !remoteActiveIps.has(ip)) {
          this.blocklist.delete(ip);
          this.autoMitigationUpdatedAt = new Date().toISOString();
          anyChanged = true;
        }
      }

      return anyChanged;
    } catch {
      return anyChanged;
    }
  }

  /**
   * F3-T1: Phản ứng Tự động (Auto-Mitigation) khi Detection Rules Engine phát hiện vi phạm ngưỡng
   */
  async handleRuleHitAutoMitigation(
    hit: DetectionRuleHitEvent,
    _rule?: DetectionRuleDefinition,
  ): Promise<AutoMitigationTriggerOutcome> {
    if (!this.autoMitigationEnabled) {
      return {
        triggered: false,
        blocked_ip: null,
        shield_enabled: null,
        shields_enabled: [],
        entry: null,
        reaction_latency_ms: null,
      };
    }

    const t0 = performance.now();
    const shieldsEnabled: DefenseLayerId[] = [];
    let blockedIp: string | null = null;
    let entry: IpBlockEntry | null = null;
    const isDistributedSpoofedSyn =
      hit.rule_id === 'L1-SYN-001' && Boolean(hit.metadata?.distributed_spoofed_syn);
    const isWhitelistSpoofSyn =
      hit.rule_id === 'L1-SYN-001' &&
      !isDistributedSpoofedSyn &&
      (Boolean(hit.metadata?.whitelist_spoof_suspected) || this.isWhitelisted(hit.src_ip));
    const isArpMacMismatch = Boolean(hit.metadata?.arp_mac_mismatch);
    const requiresProtocolSynShields = isDistributedSpoofedSyn || isWhitelistSpoofSyn;

    // 1) Tự động bật lớp khiên tương ứng nếu Auto-Enable Shield đang bật (đồng bộ thật tới Máy 1)
    if (this.autoEnableShieldEnabled) {
      if (requiresProtocolSynShields) {
        // EC-S2-01 & EC-S2-02: SYN Flood giả mạo IP ngẫu nhiên hoặc giả mạo IP Whitelist
        // -> bật đồng thời Khiên giao thức L1 (SYN rate-limit) + L2 (tcp_syncookies)
        const syncTasks: Promise<void>[] = [];
        if (!this.l1Network) {
          shieldsEnabled.push('l1');
          syncTasks.push(this.setLayerAndSync('l1', true).then(() => undefined));
        }
        if (!this.l2Os) {
          shieldsEnabled.push('l2');
          syncTasks.push(this.setLayerAndSync('l2', true).then(() => undefined));
        }
        if (syncTasks.length > 0) {
          await Promise.all(syncTasks);
        }
      } else if ((isArpMacMismatch || hit.defense_layer === 'L1_NETWORK') && !this.l1Network) {
        await this.setLayerAndSync('l1', true);
        shieldsEnabled.push('l1');
      } else if (hit.defense_layer === 'L2_OS' && !this.l2Os) {
        await this.setLayerAndSync('l2', true);
        shieldsEnabled.push('l2');
      } else if (hit.defense_layer === 'L3_APP' && this.state !== true) {
        try {
          await this.change(true);
          shieldsEnabled.push('l3');
        } catch {
          // Target App offline; vẫn tiếp tục ghi nhận blocklist cục bộ
        }
      }
    }

    const shieldEnabled: DefenseLayerId | null = shieldsEnabled[0] ?? null;

    // 2) Tự động chặn IP nguồn khi Auto-Block IP đang bật
    // EC-S2-01 & EC-S2-02: Không chặn IP rác (random spoof) và tuyệt đối không khóa IP Whitelist (SIEM Monitor)
    // EC-S5-01: Không chặn nhầm IP nạn nhân (Target/Client) khi ARP Reply giả mạo MAC lệch
    const shouldBlock = this.autoBlockIpEnabled && !requiresProtocolSynShields && !isArpMacMismatch;

    if (isDistributedSpoofedSyn) {
      hit.metadata = {
        ...(hit.metadata || {}),
        mitigation_strategy: 'PROTOCOL_SHIELD_L1_L2',
        ip_block_skipped_reason: 'distributed_spoofed_syn',
      };
      if (shieldsEnabled.length > 0 && hit.mitigation_applied === 'NONE') {
        hit.mitigation_applied = 'SHIELD_BLOCKED';
      }
    } else if (isWhitelistSpoofSyn) {
      hit.metadata = {
        ...(hit.metadata || {}),
        whitelist_spoof_suspected: true,
        mitigation_strategy: 'PROTOCOL_SHIELD_L1_L2',
        ip_block_skipped_reason: 'whitelist_protected',
      };
      if (shieldsEnabled.length > 0 && hit.mitigation_applied === 'NONE') {
        hit.mitigation_applied = 'SHIELD_BLOCKED';
      }
    } else if (isArpMacMismatch) {
      hit.metadata = {
        ...(hit.metadata || {}),
        mitigation_strategy: 'STATIC_ARP_SHIELD_L1',
        ip_block_skipped_reason: 'arp_spoofed_victim_ip',
      };
      if ((shieldsEnabled.length > 0 || this.l1Network) && hit.mitigation_applied === 'NONE') {
        hit.mitigation_applied = 'SHIELD_BLOCKED';
      }
    } else if (shouldBlock && isValidIpv4OrHost(hit.src_ip) && !this.isWhitelisted(hit.src_ip)) {
      try {
        const enforcement: IpBlockEnforcementLayer = 'BOTH';
        const res = await this.blockIp({
          ip: hit.src_ip,
          reason: `Auto-blocked on ${hit.rule_id} (${hit.rule_name}: observed=${hit.observed_value})`,
          source: 'AUTO_RULE',
          enforcement,
          rule_id: hit.rule_id,
        });
        blockedIp = res.entry.ip;
        entry = res.entry;
        hit.mitigation_applied = 'AUTO_BLOCKED';
      } catch {
        // Bỏ qua nếu IP thuộc whitelist
      }
    } else if (shieldEnabled && hit.mitigation_applied === 'NONE') {
      hit.mitigation_applied = 'SHIELD_BLOCKED';
    }

    const triggered = Boolean(blockedIp || shieldsEnabled.length > 0);
    let reactionLatencyMs: number | null = null;
    if (triggered) {
      reactionLatencyMs = Math.max(1, Math.round((performance.now() - t0) * 10) / 10);
      this.lastReactionMs = reactionLatencyMs;
      this.totalReactionMs += reactionLatencyMs;
      this.totalAutoActions += 1;
      this.autoMitigationUpdatedAt = new Date().toISOString();
    }

    return {
      triggered,
      blocked_ip: blockedIp,
      shield_enabled: shieldEnabled,
      shields_enabled: shieldsEnabled,
      entry,
      reaction_latency_ms: reactionLatencyMs,
    };
  }

  getLayersState(): ThreeLayerDefenseState {
    return {
      l1_network: this.l1Network,
      l2_os: this.l2Os,
      l3_app: this.state,
      l3_subflags: this.currentState
        ? {
            anti_sqli: this.currentState.anti_sqli,
            rate_limit: this.currentState.rate_limit,
            input_sanitization: this.currentState.input_sanitization,
          }
        : null,
      updated_at: new Date().toISOString(),
    };
  }

  setLayer(layer: 'l1' | 'l2', enabled?: boolean): boolean {
    if (layer === 'l1') {
      this.l1Network = typeof enabled === 'boolean' ? enabled : !this.l1Network;
      return this.l1Network;
    }
    this.l2Os = typeof enabled === 'boolean' ? enabled : !this.l2Os;
    return this.l2Os;
  }

  /**
   * F4-ALL: Đồng bộ thật lệnh bật/tắt Khiên L1/L2 xuống Máy 1 Defense Control Agent (:18080)
   * (thực thi l1-enable/disable.sh & l2-enable/disable.sh trên Linux Host thật).
   */
  async setLayerAndSync(
    layer: 'l1' | 'l2',
    enabled?: boolean,
  ): Promise<{ active: boolean; agent_synced: boolean; agent_error?: string }> {
    const active = this.setLayer(layer, enabled);
    if (!this.targetAgentUrl) {
      return { active, agent_synced: false };
    }
    try {
      const res = await fetch(`${this.targetAgentUrl}/api/defense/${layer}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: active }),
        signal: AbortSignal.timeout(1500),
      });
      const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
      const explicitReject = body !== null && body.success === false;
      if (!res.ok || explicitReject) {
        const detail =
          (typeof body?.message === 'string' && body.message) ||
          (typeof body?.error === 'string' && body.error) ||
          `HTTP ${res.status}`;
        const agentError = `Defense Agent (${this.targetAgentUrl}/api/defense/${layer}) rejected enabled=${active}: ${detail}`;
        console.warn(`[TargetDefense] ${agentError}`);
        return { active, agent_synced: false, agent_error: agentError };
      }
      return { active, agent_synced: true };
    } catch {
      // Agent offline / standalone Docker mode -> giữ nguyên trạng thái cục bộ
      return { active, agent_synced: false };
    }
  }

  /**
   * W6-T1 & F4-T1: Khôi phục đồng bộ trạng thái sạch cho cả 3 máy qua mạng LAN trong < 3s:
   * - Máy 1 Target App: POST /api/system/reset + DELETE /api/defense/blocklist
   * - Máy 1 Defense Agent (TV2): POST /api/reset (xóa iptables/ARP/tiến trình)
   * - Máy 2 Attacker (TV2): POST /api/runs/stop-all (dừng vòng lặp tấn công liên tục nếu đang chạy)
   * - Máy 3 Monitor: Xóa sạch Active IP Blocklist & đưa 3 lớp khiên về OFF
   */
  async resetTargetAndLayers(): Promise<ThreeMachineResetResult> {
    this.l1Network = false;
    this.l2Os = false;
    this.blocklist.clear();
    this.inFlightBlocks.clear();
    this.lastReactionMs = null;
    this.totalReactionMs = 0;
    this.totalAutoActions = 0;
    this.autoMitigationUpdatedAt = new Date().toISOString();

    let targetReset = false;
    let targetDetails: Record<string, unknown> | null = null;
    let targetBlocklistCleared = false;
    let targetAgentReset = false;
    let attackerReset = false;
    let attackerMixStopped = false;
    let attackerRunsStopped = false;

    const resetTargetPromise = (async () => {
      let shouldFallbackToggle = false;
      try {
        const response = await fetch(`${this.targetUrl}/api/system/reset`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
          signal: AbortSignal.timeout(1400),
        });
        if (response.ok) {
          const data = (await response.json().catch(() => null)) as Record<string, unknown> | null;
          const resetSummary =
            data && typeof data.reset_summary === 'object' && data.reset_summary !== null
              ? (data.reset_summary as Record<string, unknown>)
              : null;
          const flagsReset =
            resetSummary &&
            typeof resetSummary.defense_flags_reset === 'object' &&
            resetSummary.defense_flags_reset !== null
              ? (resetSummary.defense_flags_reset as Record<string, unknown>)
              : null;
          if (flagsReset && typeof flagsReset.l3_master === 'boolean') {
            this.state = flagsReset.l3_master;
            this.currentState = {
              l3_master: flagsReset.l3_master,
              anti_sqli:
                typeof flagsReset.anti_sqli === 'boolean' ? flagsReset.anti_sqli : flagsReset.l3_master,
              rate_limit:
                typeof flagsReset.rate_limit === 'boolean' ? flagsReset.rate_limit : flagsReset.l3_master,
              input_sanitization:
                typeof flagsReset.input_sanitization === 'boolean'
                  ? flagsReset.input_sanitization
                  : flagsReset.l3_master,
            };
            targetReset = true;
            targetDetails = resetSummary;
            targetBlocklistCleared = true;
            return;
          }
          // Server phản hồi HTTP 200 nhưng không có reset_summary chuẩn -> fallback gọi change(false)
          shouldFallbackToggle = true;
        } else {
          // Server đang online nhưng endpoint /api/system/reset trả 404/500 -> fallback gọi change(false)
          shouldFallbackToggle = true;
        }
      } catch {
        // Mạng timeout / Target offline -> không đợi thêm timeout thứ 2 để đảm bảo SLA Reset < 3s
        this.state = null;
        this.currentState = null;
        return;
      }

      if (shouldFallbackToggle) {
        try {
          await this.change(false);
          targetReset = true;
        } catch {
          this.state = null;
          this.currentState = null;
        }
      }
    })();

    const clearTargetBlocklistPromise = fetch(`${this.targetUrl}/api/defense/blocklist`, {
      method: 'DELETE',
      signal: AbortSignal.timeout(1200),
    })
      .then((res) => {
        if (res.ok) targetBlocklistCleared = true;
      })
      .catch(() => undefined);

    const resetAgentPromise = this.targetAgentUrl
      ? fetch(`${this.targetAgentUrl}/api/reset`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ source: 'god-view-1-touch-reset' }),
          signal: AbortSignal.timeout(1200),
        })
          .then((res) => {
            if (res.ok) targetAgentReset = true;
          })
          .catch(() => undefined)
      : Promise.resolve();

    const attackerHeaders = this.getAttackerHeaders();

    const stopAttackerMixPromise = this.attackerUrl
      ? fetch(`${this.attackerUrl}/api/v1/mix/stop`, {
          method: 'POST',
          headers: attackerHeaders,
          body: JSON.stringify({ source: 'god-view-1-touch-reset' }),
          signal: AbortSignal.timeout(1200),
        })
          .then((res) => {
            if (res.ok) attackerMixStopped = true;
          })
          .catch(() => undefined)
      : Promise.resolve();

    const resetAttackerPromise = this.attackerUrl
      ? fetch(`${this.attackerUrl}/api/runs/stop-all`, {
          method: 'POST',
          headers: attackerHeaders,
          body: JSON.stringify({ source: 'god-view-1-touch-reset' }),
          signal: AbortSignal.timeout(1200),
        })
          .then((res) => {
            if (res.ok) attackerRunsStopped = true;
          })
          .catch(() => undefined)
      : Promise.resolve();

    await Promise.all([
      resetTargetPromise,
      clearTargetBlocklistPromise,
      resetAgentPromise,
      stopAttackerMixPromise,
      resetAttackerPromise,
    ]);

    attackerReset = attackerMixStopped || attackerRunsStopped;

    // Nếu công tắc Auto-Mitigation vẫn đang bật trên Monitor sau Reset Lab, đồng bộ lại cờ auto_block xuống Target
    if (this.autoMitigationEnabled && this.autoBlockIpEnabled && targetReset) {
      try {
        await fetch(`${this.targetUrl}/api/defense/set`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ auto_block: true }),
          signal: AbortSignal.timeout(600),
        });
      } catch {
        // Best-effort sync
      }
    }

    return {
      target_reset: targetReset,
      target_details: targetDetails,
      target_blocklist_cleared: targetBlocklistCleared,
      target_agent_reset: targetAgentReset,
      attacker_reset: attackerReset,
      attacker_mix_stopped: attackerMixStopped,
      attacker_runs_stopped: attackerRunsStopped,
    };
  }

  // Serialize reads and writes so a slow poll cannot overwrite a newer toggle.
  private enqueue(endpoint: string, body?: unknown): Promise<boolean> {
    const next = this.pending.then(() => this.request(endpoint, body));
    this.pending = next.catch(() => undefined);
    return next;
  }

  private async request(endpoint: string, body?: unknown): Promise<boolean> {
    try {
      const response = await fetch(`${this.targetUrl}/api/defense/${endpoint}`, {
        method: body === undefined ? 'GET' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(1500),
      });
      if (!response.ok) throw new Error(`Target returned HTTP ${response.status}`);
      const data = (await response.json()) as {
        flags?: Record<string, unknown>;
        current_state?: Record<string, unknown>;
      };
      const rawState = endpoint === 'status' ? data.flags : data.current_state;
      const value = rawState?.l3_master;
      if (typeof value !== 'boolean') throw new Error('Target returned an invalid defense state');

      this.state = value;
      this.currentState = {
        l3_master: value,
        anti_sqli: typeof rawState?.anti_sqli === 'boolean' ? rawState.anti_sqli : value,
        rate_limit: typeof rawState?.rate_limit === 'boolean' ? rawState.rate_limit : value,
        input_sanitization:
          typeof rawState?.input_sanitization === 'boolean' ? rawState.input_sanitization : value,
        auto_block: typeof rawState?.auto_block === 'boolean' ? rawState.auto_block : undefined,
      };
      return value;
    } catch (error) {
      this.state = null;
      this.currentState = null;
      throw error;
    }
  }

  read() {
    return this.enqueue('status');
  }

  change(options?: boolean | { enabled?: boolean; flag?: DefenseSubFlag }) {
    if (typeof options === 'boolean') {
      return this.enqueue('set', {
        l3_master: options,
        anti_sqli: options,
        rate_limit: options,
        input_sanitization: options,
      });
    }
    if (options && options.enabled !== undefined) {
      return this.enqueue('set', {
        l3_master: options.enabled,
        anti_sqli: options.enabled,
        rate_limit: options.enabled,
        input_sanitization: options.enabled,
      });
    }
    if (options && options.flag !== undefined) {
      return this.enqueue('toggle', { flag: options.flag });
    }
    return this.enqueue('toggle', {});
  }
}
