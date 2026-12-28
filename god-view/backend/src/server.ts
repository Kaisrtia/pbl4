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
  ArpDefenseSnapshot,
  ArpFsmState,
  ArpOwnershipMode,
  ClientRiskLevel,
  SniffedPacket,
  NetworkAttackState,
  ProcessTreeNode,
  L7SecurityAlert,
  OsAndL7AttackState,
  LabResetSummary,
  CapturedPacketEvent,
  DetectionRuleHitEvent,
  IpBlockEnforcementLayer,
  SshAuditEvent,
} from '@shared/schemas';
import type { AttackEvent } from '@shared/schemas/attack-event';
import { readFileSync } from 'node:fs';
import Ajv from 'ajv';
import { TargetDefense, isDefenseSubFlag, isDefenseLayerId } from './defense';
import { MultiLayerCorrelationEngine } from './correlation-engine';
import { SshSecurityMonitor, validateAdminPublicKeyInput } from './ssh-monitor';

const app = express();
const server = http.createServer(app);

const io = new SocketIOServer(server, {
  cors: { origin: '*', methods: ['GET', 'POST'] },
});

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

const telemetryBuffer = new RingBuffer<TelemetryLog>(config.maxBufferSize);

const initialLanEndpoints = lanConfigManager.getConfig().endpoints;
const defense = new TargetDefense(initialLanEndpoints.target_app_url, {
  targetAgentUrl: initialLanEndpoints.target_agent_url,
  attackerUrl: initialLanEndpoints.attacker_url,
  whitelistIps: initialLanEndpoints.whitelist_ips,
});
const detectionEngine = new DetectionRulesEngine({ maxPackets: 300, maxHits: 200 });
const correlationEngine = new MultiLayerCorrelationEngine({ windowMs: 25_000 });
const sshMonitor = new SshSecurityMonitor();
sshMonitor.setWhitelistIps(initialLanEndpoints.whitelist_ips);
const pendingEscalationIps = new Set<string>();
let correlationDirty = false;
let isResettingLab = false;
let labResetEpoch = 0;

detectionEngine.setRuleSignalListener((signal) => {
  if (isResettingLab) return;
  const rec = correlationEngine.recordSignal({
    source_ip: signal.source_ip,
    rule_id: signal.rule_id,
    timestamp: signal.timestamp,
  });
  if (rec.changed) correlationDirty = true;
  if (rec.shouldEscalate && rec.incident) {
    pendingEscalationIps.add(rec.incident.source_ip);
  }
});

function broadcastCorrelation() {
  io.emit('CORRELATION_UPDATE', {
    incidents: correlationEngine.getIncidents(),
    summary: correlationEngine.getSummary(),
  });
}

function broadcastAutoMitigation() {
  io.emit('AUTO_MITIGATION_UPDATE', {
    auto_mitigation: defense.getAutoMitigationState(),
  });
}

function broadcastSshSecurity() {
  io.emit('SSH_SECURITY_UPDATE', {
    ssh_security: sshMonitor.getSnapshot(),
  });
}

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

      if (!autoState.enabled) continue;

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
          // Skip whitelisted or invalid IP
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
      if (outcome.blocked_ip) result.blockedIps.add(outcome.blocked_ip);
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
  if (result.shieldChanged) broadcastDefense();
  if (result.anyTriggered) broadcastAutoMitigation();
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
const validateAttack = new Ajv({ strict: false }).compile<AttackEvent>(
  JSON.parse(readFileSync(config.attackSchema, 'utf8')),
);

const socketMetrics = {
  source: 'simulated' as 'simulated' | 'host_agent',
  established: 12,
  time_wait: 4,
  last_updated: new Date().toISOString(),
};

// ==========================================
// S2: L2 NETWORK STATE (ARP CACHE & MITM SNIFFER)
// ==========================================
const DEFAULT_MACS = {
  client: '02:42:ac:14:00:0a',
  target: '02:42:ac:14:00:14',
  attacker: '02:42:ac:14:00:42',
};

const learnedMacByIp = new Map<string, string>();

function normalizeUnicastMac(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const mac = raw.trim().toLowerCase();
  if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) return null;
  if (mac === '00:00:00:00:00:00' || mac === 'ff:ff:ff:ff:ff:ff') return null;
  if ((parseInt(mac.slice(0, 2), 16) & 1) === 1) return null;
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
  if (!ip || !mac || networkState.mitm_active) return false;
  const knownIps = new Set([config.nodes.client, config.nodes.target, config.nodes.attacker]);
  if (!knownIps.has(ip) || learnedMacByIp.has(ip)) return false;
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
    { ip: config.nodes.client, mac: clientMac, expected_mac: clientMac, iface: 'eth0', role: 'CLIENT', spoofed: false, updated_at: now },
    { ip: config.nodes.target, mac: targetMac, expected_mac: targetMac, iface: 'eth0', role: 'TARGET_SERVER', spoofed: false, updated_at: now },
    { ip: config.nodes.attacker, mac: attackerMac, expected_mac: attackerMac, iface: 'eth0', role: 'HACKER', spoofed: false, updated_at: now },
  ];
}

const networkState: NetworkAttackState = {
  mitm_active: false,
  arp_table: createCleanArpTable(),
  sniffed_packets: [],
  arp_defense: null,
  last_updated: new Date().toISOString(),
};

function poisonArpCache(hackerMac: string = getBaselineMac(config.nodes.attacker, DEFAULT_MACS.attacker)) {
  const now = new Date().toISOString();
  networkState.mitm_active = true;
  networkState.arp_table = networkState.arp_table.map((entry) =>
    entry.role === 'TARGET_SERVER' || entry.role === 'CLIENT'
      ? { ...entry, mac: hackerMac, spoofed: true, updated_at: now }
      : { ...entry, updated_at: now },
  );
  networkState.last_updated = now;
}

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

function resetNetworkState() {
  networkState.mitm_active = false;
  networkState.arp_table = createCleanArpTable();
  networkState.sniffed_packets = [];
  networkState.arp_defense = null;
  networkState.last_updated = new Date().toISOString();
}

// ==========================================
// S1 (SSH) & S3 (APP DDOS) STATE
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
        { pid: 18, name: 'sshd', cmd: '/usr/sbin/sshd -D -e', user: 'root', suspicious: false, children: [] },
        {
          pid: 24,
          name: 'node',
          cmd: 'node dist/main.js (Target Server :8000)',
          user: 'node',
          suspicious: false,
          children: [
            { pid: 31, name: 'sqlite3-worker', cmd: 'sqlite3 /data/target.sqlite', user: 'node', suspicious: false },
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
      hacker_port: 22,
      pid: null,
    },
    l7_alerts: [],
    l7_counters: { heavy_dos_count: 0 },
    last_updated: new Date().toISOString(),
  };
}

let osL7State: OsAndL7AttackState = createCleanOsL7State();

function resetOsL7State() {
  osL7State = createCleanOsL7State();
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

function activateSshSessionInTree(shellCmd?: string, port = 22) {
  const now = new Date().toISOString();
  const cmdStr = shellCmd || `ssh session <- ${config.nodes.attacker}`;
  const sshChildPid = 412;

  if (socketMetrics.source !== 'host_agent') {
    const cleanTree = createCleanProcessTree();
    const rootNode = cleanTree[0];
    const sshdProc = rootNode?.children?.find((c) => c.name === 'sshd') || rootNode;
    if (sshdProc) {
      sshdProc.children = [
        ...(sshdProc.children || []),
        {
          pid: sshChildPid,
          name: 'sshd',
          cmd: `sshd: lab@${config.nodes.attacker} (${cmdStr})`,
          user: 'lab',
          suspicious: true,
        },
      ];
    }
    osL7State.pstree = cleanTree;
  }

  osL7State.suspicious_processes = [`sshd: lab@${config.nodes.attacker}`, cmdStr];
  osL7State.reverse_shell = {
    active: true,
    kind: 'ssh_chain',
    spawned_at: now,
    shell_cmd: cmdStr,
    server_ip: config.nodes.target,
    hacker_ip: config.nodes.attacker,
    hacker_port: port,
    pid: sshChildPid,
  };
  osL7State.last_updated = now;
}

function clearSshSessionInTree() {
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
  }
  osL7State.last_updated = new Date().toISOString();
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
    rule_id: alert.rule_id,
    rule_name: alert.rule_name,
  };
  osL7State.l7_alerts.push(entry);
  if (osL7State.l7_alerts.length > 50) osL7State.l7_alerts.shift();
  osL7State.last_updated = entry.timestamp;
  return entry;
}

function updateOsAndL7FromLog(log: TelemetryLog) {
  const tag = log.attack_tag || 'NORMAL';
  if (tag !== 'HEAVY_DOS') return;

  const summary =
    typeof log.payload_summary === 'object' && log.payload_summary !== null
      ? (log.payload_summary as Record<string, unknown>)
      : {};
  const query =
    typeof summary.query === 'object' && summary.query !== null
      ? (summary.query as Record<string, unknown>)
      : {};
  const ts = typeof log.timestamp === 'string' ? log.timestamp : new Date().toISOString();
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
    log.status_code === 503 ||
    log.defense_action === 'rate_limited' ||
    log.defense_action === 'blocked';

  osL7State.l7_counters.heavy_dos_count += 1;
  appendL7Alert({
    timestamp: ts,
    category: 'HEAVY_DOS',
    severity: blocked ? 'CRITICAL' : 'HIGH',
    client_ip: log.client_ip,
    endpoint: log.endpoint,
    payload_preview:
      iter !== null
        ? `App DDoS CPU Exhaustion (iterations=${iter})`
        : `App DDoS Burst (${log.endpoint})`,
    status_code: log.status_code,
    blocked,
    attempts_count: log.rule_match?.attempts_count,
    rate_rps: log.rule_match?.rate_rps,
    rule_id: log.rule_id || 'L7-DOS-001',
  });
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
  if (networkState.sniffed_packets.length > 50) networkState.sniffed_packets.shift();
  networkState.last_updated = entry.timestamp;
  return entry;
}

function extractSniffedInfoFromLog(log: TelemetryLog) {
  const summary =
    typeof log.payload_summary === 'object' && log.payload_summary !== null
      ? (log.payload_summary as Record<string, unknown>)
      : {};
  const body =
    typeof summary.body_preview === 'object' && summary.body_preview !== null
      ? (summary.body_preview as Record<string, unknown>)
      : {};
  const headers =
    typeof summary.headers === 'object' && summary.headers !== null
      ? (summary.headers as Record<string, string>)
      : {};

  const username =
    typeof body.username === 'string'
      ? body.username
      : typeof summary.username === 'string'
        ? summary.username
        : undefined;
  const password =
    typeof body.password === 'string'
      ? body.password
      : typeof summary.password === 'string'
        ? summary.password
        : undefined;
  const tokenPreview =
    typeof body.token === 'string'
      ? body.token
      : typeof summary.token_preview === 'string'
        ? summary.token_preview
        : typeof headers.authorization === 'string'
          ? headers.authorization
          : undefined;

  if (username || password || tokenPreview) {
    const previewParts = [`${log.method} ${log.endpoint} HTTP/1.1`];
    if (username) previewParts.push(`user="${username}"`);
    if (password) previewParts.push(`pass="${password}"`);
    if (tokenPreview) previewParts.push(`token="${tokenPreview}"`);
    appendSniffedPacket({
      timestamp: typeof log.timestamp === 'string' ? log.timestamp : new Date().toISOString(),
      src_ip: config.nodes.client,
      dst_ip: config.nodes.target,
      method: log.method,
      endpoint: log.endpoint,
      username,
      password,
      token_preview: tokenPreview,
      raw_preview: previewParts.join(' | '),
    });
  }
}

function updateSocketMetricsFromLog(log: TelemetryLog) {
  const isSimulatedHost = socketMetrics.source !== 'host_agent';
  if (log.attack_tag === 'ARP_SPOOF') {
    if (!defense.l1Network) {
      poisonArpCache();
    }
  } else if (log.attack_tag === 'HEAVY_DOS') {
    if (isSimulatedHost) {
      socketMetrics.established = Math.min(socketMetrics.established + 8, 120);
      socketMetrics.time_wait = Math.min(socketMetrics.time_wait + 4, 80);
    }
  } else {
    if (isSimulatedHost) {
      socketMetrics.established = Math.max(8, Math.min(socketMetrics.established + 1, 60));
      socketMetrics.time_wait = Math.min(socketMetrics.time_wait + 1, 30);
    }
    if (networkState.mitm_active && !defense.l1Network) {
      extractSniffedInfoFromLog(log);
    }
  }
  if (isSimulatedHost) {
    socketMetrics.last_updated = new Date().toISOString();
  }
}

const socketDecayInterval = setInterval(() => {
  if (isResettingLab || socketMetrics.source === 'host_agent') return;
  let changed = false;
  if (socketMetrics.time_wait > 4) {
    socketMetrics.time_wait = Math.max(4, socketMetrics.time_wait - 2);
    changed = true;
  }
  if (socketMetrics.established > 12) {
    socketMetrics.established = Math.max(12, socketMetrics.established - 2);
    changed = true;
  }
  if (changed) {
    socketMetrics.last_updated = new Date().toISOString();
    io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
  }
}, 1500);
socketDecayInterval.unref();
server.on('close', () => clearInterval(socketDecayInterval));

// ==========================================
// REST API ENDPOINTS
// ==========================================

app.post('/api/telemetry', async (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }
  const requestResetEpoch = labResetEpoch;
  const log: TelemetryLog = req.body;
  if (!log || !log.endpoint || typeof log.status_code !== 'number') {
    res.status(400).json({ success: false, message: 'Bản tin Telemetry không đúng định dạng TelemetryLog.' });
    return;
  }
  if (!log.timestamp) log.timestamp = new Date().toISOString();

  lanHeartbeat.recordSighting('target_app_l7');
  telemetryBuffer.push(log);

  const l7Detection = detectionEngine.evaluateL7Telemetry(log, defense.getLayersState(), {
    target: config.nodes.target,
    attacker: config.nodes.attacker,
  });
  if (l7Detection.rule_hit) {
    await processRuleHitsWithAutoMitigation([l7Detection.rule_hit]);
  }
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }

  updateSocketMetricsFromLog(log);
  updateOsAndL7FromLog(log);

  const logMeta =
    log.metadata && typeof log.metadata === 'object'
      ? (log.metadata as Record<string, unknown>)
      : null;
  if (Boolean(logMeta?.l7_auto_blocked || logMeta?.l7_ip_ban) && log.client_ip) {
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
          'Auto-blocked by Target Server L3 Application Defense',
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
    if (syncRes.changed) broadcastAutoMitigation();
  }

  await flushCorrelationEscalations();
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }

  io.emit('GOD_VIEW_UPDATE', {
    log,
    buffer_size: telemetryBuffer.size(),
    metrics: socketMetrics,
    network_state: networkState,
    os_l7_state: osL7State,
    defense_l3_state: defense.state,
    defense_layers: defense.getLayersState(),
  });
  io.emit('PACKET_CAPTURE_UPDATE', {
    packets: [l7Detection.packet],
    packet_stats: detectionEngine.getPacketStats(),
  });

  res.status(200).json({
    success: true,
    buffer_size: telemetryBuffer.size(),
    rule_hit: l7Detection.rule_hit,
  });
});

app.get('/api/telemetry/history', (_req: Request, res: Response) => {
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
  });
});

app.delete('/api/telemetry/clear', (_req: Request, res: Response) => {
  clearLocalTelemetryState();
  broadcastCorrelation();
  io.emit('GOD_VIEW_RESET', {
    message: 'Telemetry buffer cleared by user.',
    timestamp: new Date().toISOString(),
    network_state: networkState,
    os_l7_state: osL7State,
    metrics: socketMetrics,
    defense_layers: defense.getLayersState(),
    detection_snapshot: detectionEngine.getSnapshot(),
    incidents: correlationEngine.getIncidents(),
    correlation_summary: correlationEngine.getSummary(),
  });
  res.status(200).json({ success: true, message: 'Đã xóa rỗng bộ đệm Telemetry.' });
});

function clearLocalTelemetryState() {
  telemetryBuffer.clear();
  attackEvents.clear();
  socketMetrics.established = 12;
  socketMetrics.time_wait = 4;
  socketMetrics.source = 'simulated';
  socketMetrics.last_updated = new Date().toISOString();
  resetNetworkState();
  resetOsL7State();
  detectionEngine.reset();
  correlationEngine.reset();
  sshMonitor.reset();
  pendingEscalationIps.clear();
  correlationDirty = false;
}

let activeResetPromise: Promise<LabResetSummary> | null = null;

async function performFullLabReset(): Promise<LabResetSummary> {
  if (activeResetPromise) return activeResetPromise;

  activeResetPromise = (async () => {
    const startTime = performance.now();
    isResettingLab = true;
    labResetEpoch += 1;
    clearLocalTelemetryState();

    let targetResetResult;
    try {
      targetResetResult = await defense.resetTargetAndLayers();
    } finally {
      clearLocalTelemetryState();
      isResettingLab = false;
    }

    if (Array.isArray(targetResetResult.target_authorized_keys)) {
      sshMonitor.syncTargetSshStatus({
        authorized_keys: targetResetResult.target_authorized_keys,
        authorized_keys_backup_active: false,
        ssh_policy_active: false,
        ssh_policy_mode: null,
        blocked: false,
        agent_reachable: true,
      });
    } else {
      const remoteSsh = await defense.fetchTargetSshStatus();
      if (remoteSsh.reachable) {
        sshMonitor.syncTargetSshStatus({
          authorized_keys: remoteSsh.authorized_keys,
          authorized_keys_backup_active: remoteSsh.authorized_keys_backup_active,
          ssh_policy_active: remoteSsh.ssh_policy_active,
          ssh_policy_mode: remoteSsh.ssh_policy_mode,
          blocked: remoteSsh.blocked,
          agent_reachable: true,
        });
      }
    }

    const elapsedMs = Math.max(1, Math.round(performance.now() - startTime));
    const now = new Date().toISOString();

    const summary: LabResetSummary = {
      network_arp_restored: true,
      mitm_disabled: true,
      os_reverse_shell_killed: true,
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
    broadcastCorrelation();
    broadcastSshSecurity();
    io.emit('GOD_VIEW_RESET', {
      message: `Khôi phục trạng thái sạch toàn Lab (1-Touch Reset) hoàn tất trong ${elapsedMs}ms.`,
      timestamp: now,
      reset_summary: {
        ...summary,
        target_blocklist_cleared: targetResetResult.target_blocklist_cleared,
        target_agent_reset: targetResetResult.target_agent_reset,
        attacker_reset: targetResetResult.attacker_reset,
      },
      network_state: networkState,
      os_l7_state: osL7State,
      metrics: socketMetrics,
      defense_l3_state: defense.state,
      defense_layers: defense.getLayersState(),
      detection_snapshot: detectionEngine.getSnapshot(),
      auto_mitigation: defense.getAutoMitigationState(),
      ssh_security: sshMonitor.getSnapshot(),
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
    message: `Đã khôi phục trạng thái sạch toàn hệ thống trong ${summary.elapsed_ms}ms.`,
    reset_summary: summary,
    network_state: networkState,
    os_l7_state: osL7State,
    metrics: socketMetrics,
    defense_l1_network: defense.l1Network,
    defense_l2_os: defense.l2Os,
    defense_l3_app: defense.state,
    defense_layers: defense.getLayersState(),
  });
});

app.get('/api/telemetry/network', (_req: Request, res: Response) => {
  res.status(200).json({ success: true, network_state: networkState, metrics: socketMetrics });
});

app.post('/api/telemetry/network', (req: Request, res: Response) => {
  const body = req.body || {};
  if (body.action === 'reset_arp' || body.mitm_active === false) {
    networkState.mitm_active = false;
    networkState.arp_table = createCleanArpTable();
    networkState.last_updated = new Date().toISOString();
  } else if (body.action === 'poison_arp' || body.mitm_active === true) {
    poisonArpCache(typeof body.hacker_mac === 'string' ? body.hacker_mac : DEFAULT_MACS.attacker);
  }
  if (Array.isArray(body.arp_table)) {
    networkState.arp_table = body.arp_table;
    networkState.mitm_active = body.arp_table.some((entry: ArpCacheEntry) => Boolean(entry.spoofed));
    networkState.last_updated = new Date().toISOString();
  }
  if (body.sniffed_packet && typeof body.sniffed_packet === 'object') {
    appendSniffedPacket(body.sniffed_packet);
  }
  io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
  res.status(200).json({ success: true, network_state: networkState, metrics: socketMetrics });
});

function isArpEntrySpoofed(entry: ArpCacheEntry | null | undefined): boolean {
  if (!entry) return true;
  if (entry.spoofed) return true;
  const exp = entry.expected_mac?.trim().toLowerCase();
  const obs = entry.mac?.trim().toLowerCase();
  return Boolean(exp && obs && exp !== obs);
}

function applyHostArpTable(arpTable: ArpCacheEntry[], nowIso: string) {
  if (defense.l1Network) {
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
    res.status(200).json({ success: true, ignored_during_reset: true });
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

  if (isClientNode) {
    const clientRuleHits = Array.isArray(arp_table)
      ? detectionEngine.evaluateHostTelemetry(
          { arp_table: arp_table as ArpCacheEntry[] },
          defense.getLayersState(),
          { target: config.nodes.target, attacker: config.nodes.attacker },
        )
      : [];
    if (clientRuleHits.length > 0) await processRuleHitsWithAutoMitigation(clientRuleHits);
    await flushCorrelationEscalations();
    if (isResettingLab || requestResetEpoch !== labResetEpoch) {
      res.status(200).json({ success: true, ignored_during_reset: true });
      return;
    }
    if (Array.isArray(arp_table)) applyHostArpTable(arp_table as ArpCacheEntry[], nowIso);
    if (Array.isArray(arp_table) || baselineMacsUpdated) {
      io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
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

  const hostRuleHits = detectionEngine.evaluateHostTelemetry(
    {
      arp_table: Array.isArray(arp_table) ? arp_table : undefined,
      reverse_shell: reverse_shell && typeof reverse_shell === 'object' ? reverse_shell : undefined,
    },
    defense.getLayersState(),
    { target: config.nodes.target, attacker: config.nodes.attacker },
  );
  if (hostRuleHits.length > 0) await processRuleHitsWithAutoMitigation(hostRuleHits);
  await flushCorrelationEscalations();
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }

  if (Array.isArray(arp_table)) applyHostArpTable(arp_table as ArpCacheEntry[], nowIso);

  if (typeof metrics.tcp_established === 'number') socketMetrics.established = metrics.tcp_established;
  if (typeof metrics.tcp_time_wait === 'number') socketMetrics.time_wait = metrics.tcp_time_wait;
  socketMetrics.source = 'host_agent';
  socketMetrics.last_updated = nowIso;

  const incomingSuspiciousShell =
    (Array.isArray(metrics.suspicious_processes) && metrics.suspicious_processes.length > 0) ||
    Boolean(reverse_shell && typeof reverse_shell === 'object' && reverse_shell.active);

  if (Array.isArray(metrics.suspicious_processes)) {
    osL7State.suspicious_processes = defense.l2Os ? [] : metrics.suspicious_processes;
  }
  if (Array.isArray(pstree) && pstree.length > 0 && !(defense.l2Os && incomingSuspiciousShell)) {
    osL7State.pstree = pstree;
  }
  if (reverse_shell && typeof reverse_shell === 'object') {
    osL7State.reverse_shell = defense.l2Os
      ? { ...osL7State.reverse_shell, active: false, spawned_at: null, shell_cmd: null, pid: null }
      : { ...osL7State.reverse_shell, ...reverse_shell };
  }
  osL7State.last_updated = nowIso;

  io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
  io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });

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

app.get('/api/telemetry/os', (_req: Request, res: Response) => {
  res.status(200).json({ success: true, os_l7_state: osL7State, metrics: socketMetrics });
});

app.post('/api/telemetry/os', (req: Request, res: Response) => {
  const body = req.body || {};
  if (body.action === 'reset_os') {
    clearSshSessionInTree();
  } else if (body.action === 'spawn_ssh' || body.reverse_shell_active === true) {
    activateSshSessionInTree(
      typeof body.shell_cmd === 'string' ? body.shell_cmd : undefined,
      typeof body.hacker_port === 'number' ? body.hacker_port : 22,
    );
  }
  if (Array.isArray(body.pstree) && body.pstree.length > 0) {
    osL7State.pstree = body.pstree;
  }
  io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
  res.status(200).json({ success: true, os_l7_state: osL7State, metrics: socketMetrics });
});

function applyLayerSideEffects(layer: 'l1' | 'l2', active: boolean) {
  if (layer === 'l1' && active) {
    restoreCleanArpTable();
    io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
  } else if (layer === 'l2' && active) {
    clearSshSessionInTree();
    io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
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

let defensePollBusy = false;
let defensePollTicks = 0;
const defensePoll = setInterval(async () => {
  if (defensePollBusy || isResettingLab) return;
  defensePollBusy = true;
  defensePollTicks += 1;
  const previous = JSON.stringify(defense.currentState);
  try {
    await defense.read();
  } catch { /* null state broadcast below */ }
  try {
    let blocklistChanged = defense.pruneExpiredBlocklist().length > 0;
    if (defensePollTicks % 3 === 0) {
      if (await defense.syncBlocklistFromTarget()) blocklistChanged = true;
    }
    if (blocklistChanged && !isResettingLab) broadcastAutoMitigation();
  } catch { /* ignore transient sync error */ }
  finally {
    if (previous !== JSON.stringify(defense.currentState)) broadcastDefense();
    defensePollBusy = false;
  }
}, 1000);
defensePoll.unref();
server.on('close', () => clearInterval(defensePoll));

app.post('/api/defense/toggle', async (req: Request, res: Response) => {
  const { layer, enabled, flag } = req.body || {};
  if (layer !== undefined && !isDefenseLayerId(layer)) {
    res.status(400).json({ success: false, message: 'layer must be one of: l1, l2, l3' });
    return;
  }
  if (enabled !== undefined && typeof enabled !== 'boolean') {
    res.status(400).json({ success: false, message: 'enabled must be boolean' });
    return;
  }
  if (flag !== undefined && !isDefenseSubFlag(flag)) {
    res.status(400).json({ success: false, message: 'flag must be rate_limit' });
    return;
  }

  if (layer === 'l1' || layer === 'l2') {
    const { active: newLayerState, agent_synced, agent_error, ssh_policy_mode, killed_pids } =
      await defense.setLayerAndSync(layer, enabled);
    if (layer === 'l2') {
      defense.l2AgentSynced = agent_synced;
      sshMonitor.setL2SshPolicyActive(newLayerState && agent_synced);
      sshMonitor.setEnforcementStatus({
        agentReachable: agent_synced,
        l2AgentSynced: agent_synced,
        sshPolicyMode: newLayerState && agent_synced ? (ssh_policy_mode ?? 'sshd_dropin') : null,
      });
      if (Array.isArray(killed_pids) && killed_pids.length > 0) {
        sshMonitor.recordKilledPids(killed_pids.length);
      }
      if (newLayerState && agent_synced) {
        sshMonitor.recordBlockedAction(
          config.nodes.attacker,
          `BLOCKED [L2 SSH Policy]: Enforced ${ssh_policy_mode || 'sshd_dropin'} on M1${Array.isArray(killed_pids) && killed_pids.length > 0 ? ` · killed ${killed_pids.length} PID` : ''}`,
        );
      }
      broadcastSshSecurity();
    }
    applyLayerSideEffects(layer, newLayerState);
    broadcastDefense();
    const label = layer === 'l1' ? 'Khiên Mạng L1 (Static ARP & iptables)' : 'Khiên HĐH L2 (Real SSH Access Control)';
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
        ? `${label}: ${newLayerState ? 'ON' : 'OFF'} (Agent: ${agent_error})`
        : `${label}: ${newLayerState ? 'ON (SECURED)' : 'OFF (VULNERABLE)'}`,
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
      message: `Khiên Ứng dụng L3 (Rate Limit): ${defense.state ? 'ON (SECURED)' : 'OFF (VULNERABLE)'}`,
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

// Attacker events (ONLY S1 SSH, S2 ARP Spoofing, S3 App-layer DDoS)
app.post('/api/events/attack', async (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }
  const requestResetEpoch = labResetEpoch;
  const event = req.body;
  if (!validateAttack(event) || (event.event_type === 'WORKER_EVENT' && event.payload.run_id !== event.run_id)) {
    res.status(400).json({ success: false, message: 'Invalid attacker event v1' });
    return;
  }
  if (attackEvents.has(event.event_id)) {
    res.json({ success: true, duplicate: true, event_id: event.event_id, status: 'PROCESSED_AND_BROADCASTED' });
    return;
  }

  attackEvents.set(event.event_id, event);
  if (attackEvents.size > config.maxBufferSize) attackEvents.delete(attackEvents.keys().next().value!);
  lanHeartbeat.recordSighting('attacker_events');

  const p = (event.payload || {}) as Record<string, unknown>;
  const stepState = String(p.state || p.type || '').toUpperCase();

  const effectiveDefenseState = defense.getEffectiveLayersState();
  const atkRuleHit = detectionEngine.evaluateAttackEvent(event, effectiveDefenseState);
  if (atkRuleHit) await processRuleHitsWithAutoMitigation([atkRuleHit]);
  await flushCorrelationEscalations();
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }
  const atkPacket = detectionEngine.recordAttackEventPacket(event, defense.getEffectiveLayersState(), atkRuleHit);

  const resultObj =
    typeof p.result === 'object' && p.result !== null ? (p.result as Record<string, unknown>) : {};
  const outcomeBlocked = resultObj.outcome === 'BLOCKED';
  const isTerminal =
    stepState === 'COMPLETED' || stepState === 'STOPPED' || stepState === 'FAILED' || stepState === 'RESULT';

  if (event.scenario === 'S1') {
    const blocked = Boolean(defense.l2Os || outcomeBlocked);
    const measurements =
      typeof p.measurements === 'object' && p.measurements !== null
        ? (p.measurements as Record<string, unknown>)
        : {};
    const stageName = typeof p.stage === 'string' ? p.stage : '';
    const s1SessionId = `s1-${event.run_id.slice(0, 8)}-${event.source_ip}`;
    if (stageName === '1_SSH_BANNER') {
      sshMonitor.ingestEvent({
        timestamp: event.timestamp,
        event_type: 'CLIENT_BANNER',
        src_ip: event.source_ip,
        user: 'ssh-peer',
        client_banner: 'paramiko (S1 automated worker)',
        session_id: s1SessionId,
      });
      broadcastSshSecurity();
    } else if (stageName === '2_SSH_CONNECTED') {
      sshMonitor.ingestEvent({
        timestamp: event.timestamp,
        event_type: 'AUTH_ACCEPTED',
        src_ip: event.source_ip,
        user: typeof measurements.hostname === 'string' ? `uid:${measurements.uid ?? '?'}@${measurements.hostname}` : 'lab',
        key_type: typeof measurements.auth_method === 'string' ? measurements.auth_method : 'publickey',
        client_banner: 'paramiko (S1 automated worker)',
        session_id: s1SessionId,
      });
      sshMonitor.ingestEvent({
        timestamp: event.timestamp,
        event_type: 'COMMAND_EXEC',
        src_ip: event.source_ip,
        user: typeof measurements.hostname === 'string' ? `uid:${measurements.uid ?? '?'}@${measurements.hostname}` : 'lab',
        command: 'python3 -u - (OS identity & path discovery)',
        session_id: s1SessionId,
      });
      broadcastSshSecurity();
    } else if (stageName === '3_FILE_EXTRACTED') {
      sshMonitor.ingestEvent({
        timestamp: event.timestamp,
        event_type: 'SFTP_ACCESS',
        src_ip: event.source_ip,
        user: 'lab',
        command: `sftp read ${String(measurements.remote_path || measurements.filename || '')} (${measurements.size_bytes ?? '?'}B)`,
        file_path: typeof measurements.remote_path === 'string' ? measurements.remote_path : null,
        session_id: s1SessionId,
      });
      broadcastSshSecurity();
    } else if (stageName === '3B_BACKDOOR_PLANTED') {
      sshMonitor.ingestEvent({
        timestamp: event.timestamp,
        event_type: 'COMMAND_EXEC',
        src_ip: event.source_ip,
        user: 'lab',
        command: `BACKDOOR PLANTED: injected ${String(measurements.backdoor_comment || 'ssh-key')} into authorized_keys + bind 127.0.0.1:${measurements.backdoor_port ?? 4444}`,
        session_id: s1SessionId,
      });
      broadcastSshSecurity();
    } else if (outcomeBlocked) {
      sshMonitor.ingestEvent({
        timestamp: event.timestamp,
        event_type: 'AUTH_FAILED',
        src_ip: event.source_ip,
        user: 'lab',
        key_type: 'publickey-rejected',
        session_id: s1SessionId,
      });
      broadcastSshSecurity();
    } else if (isTerminal) {
      sshMonitor.ingestEvent({
        timestamp: event.timestamp,
        event_type: 'SESSION_CLOSED',
        src_ip: event.source_ip,
        user: 'lab',
        session_id: s1SessionId,
      });
      broadcastSshSecurity();
    }

    if (isTerminal) {
      if (osL7State.reverse_shell.active) clearSshSessionInTree();
      io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
    } else if (!blocked && (p.state === 'RUNNING' || p.type === 'progress')) {
      const stageLabel = typeof p.stage === 'string' ? `ssh (${p.stage})` : 'ssh session active';
      activateSshSessionInTree(stageLabel, 22);
      io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
    }
  } else if (event.scenario === 'S2' && event.execution_mode !== 'real') {
    const cleanupPending =
      typeof p.cleanup_pending === 'boolean'
        ? p.cleanup_pending
        : typeof resultObj.cleanup_pending === 'boolean'
          ? resultObj.cleanup_pending
          : undefined;
    if (stepState === 'STOPPED' || (isTerminal && cleanupPending === false)) {
      restoreCleanArpTable();
      io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
    } else if (!defense.l1Network && p.peer_binding === 'MISMATCH') {
      poisonArpCache();
      io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
    } else if (defense.l1Network) {
      restoreCleanArpTable();
      io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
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
  const events = [...attackEvents.values()].filter((e) => !req.query.run_id || e.run_id === req.query.run_id);
  res.json({ count: events.length, capacity: config.maxBufferSize, events });
});

app.post('/api/telemetry/packets', async (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({ success: true, ignored_during_reset: true });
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
    res.status(400).json({ success: false, message: 'Payload gói tin trống.' });
    return;
  }

  lanHeartbeat.recordSighting('target_packet_sniffer');
  const acceptedPackets: CapturedPacketEvent[] = [];
  const generatedHits: DetectionRuleHitEvent[] = [];
  const errors: string[] = [];

  const expectedMacByIp: Record<string, string> = {};
  for (const [ip, mac] of learnedMacByIp.entries()) {
    expectedMacByIp[ip] = mac;
  }
  const learnedAttackerMac = learnedMacByIp.get(config.nodes.attacker);
  let arpStateChanged = false;
  const arpUpdateNowIso = new Date().toISOString();

  for (const item of rawList.slice(0, 100)) {
    try {
      const defenseState = defense.getEffectiveLayersState();
      const srcIpBlocked = typeof item?.src_ip === 'string' && defense.isIpBlocked(item.src_ip);
      let normalizedItem: Partial<CapturedPacketEvent> =
        srcIpBlocked && item.verdict !== 'DROPPED'
          ? { ...item, verdict: 'DROPPED', blocked_by_layer: item.blocked_by_layer || 'L1_NETWORK' }
          : item;
      const rawSrcMac = typeof normalizedItem?.src_mac === 'string' ? normalizedItem.src_mac.trim().toLowerCase() : '';
      if (
        String(normalizedItem?.protocol || '').toUpperCase() === 'ARP' &&
        normalizedItem?.arp_opcode === 'REPLY' &&
        learnedAttackerMac &&
        rawSrcMac === learnedAttackerMac &&
        normalizedItem?.src_ip &&
        normalizedItem.src_ip !== config.nodes.attacker
      ) {
        normalizedItem = {
          ...normalizedItem,
          metadata: { ...(normalizedItem.metadata || {}), spoofed: true },
        };
      }
      const result = detectionEngine.ingestCapturedPacket(normalizedItem, defenseState, config.nodes, {
        expectedMacByIp,
      });
      acceptedPackets.push(result.packet);
      if (result.rule_hit) {
        generatedHits.push(result.rule_hit);
      } else if (
        result.packet.protocol === 'ARP' &&
        result.packet.arp_opcode === 'REPLY' &&
        result.packet.matched_rule_id !== 'L1-ARP-001' &&
        !result.packet.metadata?.spoofed &&
        result.packet.verdict === 'OBSERVED'
      ) {
        if (learnNodeBaselineMac(result.packet.src_ip, result.packet.src_mac, result.packet.iface, arpUpdateNowIso)) {
          const learned = learnedMacByIp.get(result.packet.src_ip);
          if (learned) expectedMacByIp[result.packet.src_ip] = learned;
          arpStateChanged = true;
        }
      }
    } catch (err) {
      errors.push(err instanceof Error ? err.message : 'Invalid packet payload');
    }
  }

  if (acceptedPackets.length === 0) {
    res.status(400).json({ success: false, message: errors[0] || 'Không có gói tin hợp lệ.', errors });
    return;
  }

  if (generatedHits.length > 0) {
    const mitigationResult = await processRuleHitsWithAutoMitigation(generatedHits);
    if (isResettingLab || requestResetEpoch !== labResetEpoch) {
      res.status(200).json({ success: true, ignored_during_reset: true });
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

      for (let i = firstMitigatedIdx; i < acceptedPackets.length; i++) {
        const pkt = acceptedPackets[i];
        if (pkt.verdict === 'DROPPED') continue;
        if (mitigationResult.blockedIps.has(pkt.src_ip) || defense.isIpBlocked(pkt.src_ip)) {
          detectionEngine.markPacketDropped(pkt, pkt.blocked_by_layer || 'L1_NETWORK');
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
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }

  io.emit('PACKET_CAPTURE_UPDATE', {
    packets: acceptedPackets,
    packet_stats: detectionEngine.getPacketStats(),
  });

  let droppedPort22 = 0;
  let lastDroppedSrc: string | null = null;
  let lastDroppedLayer: string | null = null;
  let lastDroppedProto = 'TCP';
  for (const pkt of acceptedPackets) {
    if (pkt.verdict === 'DROPPED' && (pkt.dst_port === 22 || pkt.protocol === 'SSH')) {
      droppedPort22 += 1;
      lastDroppedSrc = pkt.src_ip;
      lastDroppedLayer = pkt.blocked_by_layer || 'L1_NETWORK';
      lastDroppedProto = pkt.tcp_flags && pkt.tcp_flags.length > 0 ? `TCP ${pkt.tcp_flags.join(',')}` : pkt.protocol;
    }
  }
  if (droppedPort22 > 0) {
    sshMonitor.recordDroppedPort22Packet(droppedPort22);
    if (lastDroppedSrc) {
      sshMonitor.recordBlockedAction(
        lastDroppedSrc,
        `BLOCKED [${lastDroppedLayer} :22]: Dropped ${lastDroppedProto} packet (${droppedPort22} pkt${droppedPort22 > 1 ? 's' : ''}) from ${lastDroppedSrc} -> :22`,
      );
    }
    broadcastSshSecurity();
  }

  for (const pkt of acceptedPackets) {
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

  if (arpStateChanged) {
    io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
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

const VALID_ARP_FSM_STATES = new Set<ArpFsmState>([
  'UNKNOWN',
  'VERIFIED',
  'SUSPICIOUS',
  'CONFLICT',
  'PROTECTED',
  'RECOVERY',
]);

const VALID_ARP_OWNERSHIP = new Set<ArpOwnershipMode>([
  'DYNAMIC',
  'ADMIN_STATIC',
  'AGENT_MANUAL',
  'AGENT_LEASE',
]);

const VALID_CLIENT_RISK = new Set<ClientRiskLevel>([
  'NONE',
  'ELEVATED',
  'POSSIBLE_MITM',
]);

// Dedicated M1 Server-side ARP Defense Telemetry (isolated from Attacker Controller stream)
app.post('/api/telemetry/arp-defense', (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }
  const raw = (req.body?.arp_defense ?? req.body) as Record<string, unknown> | null;
  if (!raw || typeof raw !== 'object') {
    res.status(400).json({ success: false, message: 'Missing arp_defense payload.' });
    return;
  }
  const fsmState = String(raw.fsm_state || '').toUpperCase() as ArpFsmState;
  const clientRisk = String(raw.client_risk || 'NONE').toUpperCase() as ClientRiskLevel;
  const ownership = String(raw.ownership || 'DYNAMIC').toUpperCase() as ArpOwnershipMode;
  if (!VALID_ARP_FSM_STATES.has(fsmState) || !VALID_CLIENT_RISK.has(clientRisk)) {
    res.status(400).json({ success: false, message: 'Invalid arp_defense state fields.' });
    return;
  }
  const rawScore = raw.anomaly_score;
  const anomalyScore =
    typeof rawScore === 'number' && Number.isFinite(rawScore)
      ? Math.max(0, Math.min(1, Number(rawScore.toFixed(4))))
      : null;
  const rawLease = raw.lease_remaining_sec;
  const leaseRemainingSec =
    typeof rawLease === 'number' && Number.isFinite(rawLease)
      ? Math.max(0, Number(rawLease.toFixed(2)))
      : null;

  const nowIso = typeof raw.updated_at === 'string' && raw.updated_at ? raw.updated_at : new Date().toISOString();
  const snapshot: ArpDefenseSnapshot = {
    version: typeof raw.version === 'string' && raw.version ? raw.version : 'v3',
    monitored_ip: typeof raw.monitored_ip === 'string' ? raw.monitored_ip : config.nodes.client,
    iface: typeof raw.iface === 'string' ? raw.iface : 'eth0',
    fsm_state: fsmState,
    nud_state: typeof raw.nud_state === 'string' && raw.nud_state ? raw.nud_state.toUpperCase() : 'NONE',
    nud_lladdr: typeof raw.nud_lladdr === 'string' ? raw.nud_lladdr : null,
    verified_mac: typeof raw.verified_mac === 'string' ? raw.verified_mac : null,
    monitor_mac: typeof raw.monitor_mac === 'string' ? raw.monitor_mac : null,
    mac_verified: Boolean(raw.mac_verified),
    ownership: VALID_ARP_OWNERSHIP.has(ownership) ? ownership : 'DYNAMIC',
    pinned: Boolean(raw.pinned),
    lease_remaining_sec: leaseRemainingSec,
    anomaly_score: anomalyScore,
    anomaly_band:
      raw.anomaly_band === 'NORMAL' || raw.anomaly_band === 'ELEVATED' || raw.anomaly_band === 'HIGH'
        ? raw.anomaly_band
        : null,
    last_x_t: typeof raw.last_x_t === 'number' && Number.isFinite(raw.last_x_t) ? raw.last_x_t : null,
    ewma_params:
      raw.ewma_params && typeof raw.ewma_params === 'object'
        ? (raw.ewma_params as ArpDefenseSnapshot['ewma_params'])
        : null,
    client_risk: clientRisk,
    last_conflict_mac: typeof raw.last_conflict_mac === 'string' ? raw.last_conflict_mac : null,
    last_conflict_reason: typeof raw.last_conflict_reason === 'string' ? raw.last_conflict_reason : '',
    updated_at: nowIso,
  };

  networkState.arp_defense = snapshot;
  networkState.last_updated = nowIso;
  io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });
  res.status(200).json({ success: true, arp_defense: snapshot });
});

app.get('/api/telemetry/packets', (req: Request, res: Response) => {
  const protocol = typeof req.query.protocol === 'string' ? req.query.protocol : undefined;
  const verdict = typeof req.query.verdict === 'string' ? req.query.verdict : undefined;
  const osiLayer = typeof req.query.osi_layer === 'string' ? parseInt(req.query.osi_layer, 10) : undefined;
  const limit = typeof req.query.limit === 'string' ? parseInt(req.query.limit, 10) : undefined;
  const packets = detectionEngine.getCapturedPackets({ protocol, verdict, osi_layer: osiLayer, limit });
  res.status(200).json({
    success: true,
    count: packets.length,
    packet_stats: detectionEngine.getPacketStats(),
    packets,
  });
});

app.get('/api/rules', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    rules: detectionEngine.getRules(),
    rule_stats: detectionEngine.getRuleStats(),
    hits: detectionEngine.getRuleHits({ limit: 100 }),
  });
});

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
    res.status(404).json({ success: false, message: `Không tìm thấy Detection Rule: ${ruleId}` });
    return;
  }
  io.emit('RULES_CATALOG_UPDATE', {
    rules: detectionEngine.getRules(),
    rule_stats: detectionEngine.getRuleStats(),
  });
  res.status(200).json({ success: true, rule: updated, rule_stats: detectionEngine.getRuleStats() });
});

app.get('/api/rules/hits', (req: Request, res: Response) => {
  const layer = typeof req.query.layer === 'string' ? req.query.layer : undefined;
  const rule_id = typeof req.query.rule_id === 'string' ? req.query.rule_id : undefined;
  const limit = typeof req.query.limit === 'string' ? parseInt(req.query.limit, 10) : undefined;
  const hits = detectionEngine.getRuleHits({ layer, rule_id, limit });
  res.status(200).json({ success: true, count: hits.length, rule_stats: detectionEngine.getRuleStats(), hits });
});

app.get('/api/defense/auto-mitigation', (_req: Request, res: Response) => {
  res.status(200).json({ success: true, auto_mitigation: defense.getAutoMitigationState() });
});

app.post('/api/defense/auto-mitigation', async (req: Request, res: Response) => {
  const { enabled, auto_block_ip, auto_enable_shield } = req.body || {};
  const current = defense.getAutoMitigationState();
  const nextEnabled = typeof enabled === 'boolean' ? enabled : !current.enabled;
  const updated = await defense.setAutoMitigation({
    enabled: nextEnabled,
    auto_block_ip: typeof auto_block_ip === 'boolean' ? auto_block_ip : undefined,
    auto_enable_shield: typeof auto_enable_shield === 'boolean' ? auto_enable_shield : undefined,
  });
  if ((!current.enabled && updated.enabled) || (updated.enabled && !current.auto_block_ip && updated.auto_block_ip)) {
    detectionEngine.clearCooldowns();
  }
  broadcastAutoMitigation();
  res.status(200).json({
    success: true,
    message: `Auto-Mitigation: ${updated.enabled ? 'BẬT (ARMED)' : 'TẮT (MANUAL ONLY)'}`,
    auto_mitigation: updated,
  });
});

app.get('/api/defense/blocklist', async (_req: Request, res: Response) => {
  if (await defense.syncBlocklistFromTarget()) broadcastAutoMitigation();
  const autoState = defense.getAutoMitigationState();
  res.status(200).json({
    success: true,
    count: autoState.active_blocklist.length,
    blocklist: autoState.active_blocklist,
    whitelist_ips: autoState.whitelist_ips,
    auto_mitigation: autoState,
  });
});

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
      reason: typeof reason === 'string' && reason.trim() ? reason.trim() : 'Manual IP block by Admin',
      source: 'MANUAL_ADMIN',
      enforcement: validEnforcement,
      rule_id: null,
      duration_ms: typeof duration_ms === 'number' ? duration_ms : null,
    });
    const escalatedIncident = correlationEngine.markEscalated(result.entry.ip, {
      enforcement: result.entry.enforcement,
      l1ShieldEnabled: defense.l1Network,
    });
    if (result.l1_synced) {
      sshMonitor.setEnforcementStatus({ agentReachable: true, iptablesBanActive: true });
      broadcastSshSecurity();
    }
    broadcastAutoMitigation();
    if (escalatedIncident) broadcastCorrelation();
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

app.post('/api/defense/blocklist/unblock', async (req: Request, res: Response) => {
  const { ip } = req.body || {};
  if (!ip || typeof ip !== 'string') {
    res.status(400).json({ success: false, message: 'Vui lòng cung cấp IP cần gỡ chặn.' });
    return;
  }
  const result = await defense.unblockIp(ip);
  if (result.l1_synced) {
    sshMonitor.setEnforcementStatus({ iptablesBanActive: false });
    broadcastSshSecurity();
  }
  broadcastAutoMitigation();
  res.status(200).json({
    success: true,
    message: result.removed ? `Đã gỡ chặn IP ${result.ip}.` : `IP ${result.ip} không có trong danh sách chặn.`,
    ...result,
    auto_mitigation: defense.getAutoMitigationState(),
  });
});

app.delete('/api/defense/blocklist', async (_req: Request, res: Response) => {
  const result = await defense.clearBlocklist();
  if (result.l1_synced) {
    sshMonitor.setEnforcementStatus({ iptablesBanActive: false });
    broadcastSshSecurity();
  }
  broadcastAutoMitigation();
  res.status(200).json({
    success: true,
    message: `Đã xóa ${result.cleared_count} IP khỏi Active IP Blocklist.`,
    ...result,
    auto_mitigation: defense.getAutoMitigationState(),
  });
});

// ==========================================
// SSH LEAKED-KEY SIEM, CONTAINMENT, KEY LIFECYCLE & BACKDOOR SCAN APIs
// ==========================================

app.post('/api/telemetry/ssh', async (req: Request, res: Response) => {
  if (isResettingLab) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }
  const requestResetEpoch = labResetEpoch;
  const body = req.body;
  const rawList: Partial<SshAuditEvent>[] = Array.isArray(body?.events)
    ? body.events
    : Array.isArray(body)
      ? body
      : body && typeof body === 'object'
        ? [body]
        : [];
  if (rawList.length === 0) {
    res.status(400).json({ success: false, message: 'Payload SSH audit trống.' });
    return;
  }

  const hits: DetectionRuleHitEvent[] = [];
  let accepted = 0;

  for (const raw of rawList.slice(0, 100)) {
    if (!raw || typeof raw !== 'object' || !raw.event_type || !raw.src_ip) continue;
    const ev: SshAuditEvent = {
      schema_version: '2.0',
      event_id: typeof raw.event_id === 'string' ? raw.event_id : undefined,
      timestamp: typeof raw.timestamp === 'string' && raw.timestamp ? raw.timestamp : new Date().toISOString(),
      event_type: raw.event_type,
      src_ip: String(raw.src_ip),
      src_port: typeof raw.src_port === 'number' ? raw.src_port : null,
      user: typeof raw.user === 'string' && raw.user ? raw.user : 'unknown',
      fingerprint: typeof raw.fingerprint === 'string' ? raw.fingerprint : null,
      key_type: typeof raw.key_type === 'string' ? raw.key_type : null,
      client_banner: typeof raw.client_banner === 'string' ? raw.client_banner : null,
      pid: typeof raw.pid === 'number' ? raw.pid : null,
      session_id: typeof raw.session_id === 'string' ? raw.session_id : null,
      command: typeof raw.command === 'string' ? raw.command : null,
      file_path: typeof raw.file_path === 'string' ? raw.file_path : null,
      raw_line: typeof raw.raw_line === 'string' ? raw.raw_line : null,
    };
    const { session } = sshMonitor.ingestEvent(ev);
    accepted += 1;

    if (session.active && session.suspicious && !defense.l2Os) {
      activateSshSessionInTree(
        ev.command || `SSH ${session.user}@${session.src_ip}${session.fingerprint ? ` (${session.fingerprint.slice(0, 16)}…)` : ''}`,
        22,
      );
      io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
    } else if (ev.event_type === 'SESSION_CLOSED' && osL7State.reverse_shell.active) {
      clearSshSessionInTree();
      io.emit('OS_L7_STATE_UPDATE', { os_l7_state: osL7State, metrics: socketMetrics });
    }

    const hit = detectionEngine.evaluateSshAuditEvent(ev, session, defense.getEffectiveLayersState(), config.nodes.target);
    if (hit) hits.push(hit);
  }

  if (accepted === 0) {
    res.status(400).json({ success: false, message: 'Không có bản tin SSH audit hợp lệ.' });
    return;
  }

  if (hits.length > 0) {
    const mit = await processRuleHitsWithAutoMitigation(hits);
    if (mit.blockedIps.size > 0) {
      for (const ip of mit.blockedIps) sshMonitor.markIpContained(ip);
    }
  }
  await flushCorrelationEscalations();
  if (isResettingLab || requestResetEpoch !== labResetEpoch) {
    res.status(200).json({ success: true, ignored_during_reset: true });
    return;
  }

  broadcastSshSecurity();
  res.status(200).json({
    success: true,
    ingested_count: accepted,
    rule_hits_count: hits.length,
    ssh_security: sshMonitor.getSnapshot(),
  });
});

app.get('/api/ssh/overview', async (_req: Request, res: Response) => {
  const remote = await defense.fetchTargetSshStatus();
  if (remote.reachable) {
    sshMonitor.syncTargetSshStatus({
      authorized_keys: remote.authorized_keys,
      authorized_keys_backup_active: remote.authorized_keys_backup_active,
      ssh_policy_active: remote.ssh_policy_active,
      ssh_policy_mode: remote.ssh_policy_mode,
      blocked: remote.blocked,
      agent_reachable: true,
    });
  } else {
    sshMonitor.setEnforcementStatus({ agentReachable: false });
  }
  res.status(200).json({
    success: true,
    agent_reachable: remote.reachable,
    ssh_user: remote.ssh_user || null,
    ssh_policy_mode: remote.ssh_policy_mode || null,
    active_peer_pids: remote.active_peer_pids || [],
    ssh_security: sshMonitor.getSnapshot(),
  });
});

app.post('/api/ssh/contain', async (req: Request, res: Response) => {
  const { ip, reason } = req.body || {};
  const targetIp = typeof ip === 'string' && ip.trim() ? ip.trim() : config.nodes.attacker;
  try {
    const outcome = await defense.containSshSession(
      targetIp,
      typeof reason === 'string' && reason.trim() ? reason.trim() : undefined,
    );
    sshMonitor.markIpContained(targetIp, outcome.killed_pids.length);
    sshMonitor.setEnforcementStatus({
      agentReachable: outcome.agent_synced,
      l2AgentSynced: outcome.agent_synced,
      sshPolicyMode: outcome.ssh_policy_mode,
      iptablesBanActive: outcome.blocked && outcome.agent_synced,
    });
    sshMonitor.recordKilledPids(outcome.killed_pids.length);
    applyLayerSideEffects('l2', true);
    broadcastDefense();
    broadcastAutoMitigation();
    broadcastSshSecurity();
    res.status(200).json({
      success: true,
      message: `Đã cô lập phiên SSH từ ${targetIp} (iptables DROP :22 + L2 SSH policy + kill ${outcome.killed_pids.length} PID).`,
      ...outcome,
      ssh_security: sshMonitor.getSnapshot(),
    });
  } catch (error) {
    res.status(400).json({
      success: false,
      message: error instanceof Error ? error.message : 'Không thể cô lập phiên SSH.',
    });
  }
});

app.post('/api/ssh/keys/revoke', async (req: Request, res: Response) => {
  const { fingerprint } = req.body || {};
  if (typeof fingerprint !== 'string' || !fingerprint.startsWith('SHA256:')) {
    res.status(400).json({ success: false, message: 'Fingerprint không hợp lệ (cần định dạng SHA256:...).' });
    return;
  }
  try {
    const outcome = await defense.revokeSshKey(fingerprint.trim());
    sshMonitor.markFingerprintRevoked(fingerprint.trim(), outcome.revoked_count, outcome.killed_pids.length);
    sshMonitor.recordKilledPids(outcome.killed_pids.length);
    sshMonitor.syncTargetSshStatus({
      authorized_keys: outcome.authorized_keys,
      authorized_keys_backup_active: outcome.backup_active,
      agent_reachable: true,
    });
    broadcastSshSecurity();
    res.status(200).json({
      success: true,
      message: `Đã thu hồi ${outcome.revoked_count} Public Key (${fingerprint.slice(0, 22)}…) và ngắt ${outcome.killed_pids.length} phiên SSH đang mở (có backup tự khôi phục khi Reset Lab).`,
      ...outcome,
      ssh_security: sshMonitor.getSnapshot(),
    });
  } catch (error) {
    res.status(502).json({
      success: false,
      message: error instanceof Error ? error.message : 'Không thể thu hồi Public Key trên Target Agent.',
    });
  }
});

app.post('/api/ssh/keys/add', async (req: Request, res: Response) => {
  const { public_key } = req.body || {};
  let validated: string;
  try {
    validated = validateAdminPublicKeyInput(public_key);
  } catch (error) {
    res.status(400).json({
      success: false,
      message: error instanceof Error ? error.message : 'Public Key không hợp lệ.',
    });
    return;
  }
  try {
    const outcome = await defense.addSshPublicKey(validated);
    sshMonitor.syncTargetSshStatus({
      authorized_keys: outcome.authorized_keys,
      authorized_keys_backup_active: outcome.backup_active,
    });
    broadcastSshSecurity();
    res.status(200).json({
      success: true,
      message: outcome.duplicate
        ? 'Public Key này đã tồn tại trong authorized_keys trên Target.'
        : 'Đã nạp Public Key mới (do Admin tự tạo trên máy cá nhân) vào Target authorized_keys.',
      ...outcome,
      ssh_security: sshMonitor.getSnapshot(),
    });
  } catch (error) {
    res.status(502).json({
      success: false,
      message: error instanceof Error ? error.message : 'Không thể nạp Public Key lên Target Agent.',
    });
  }
});

app.post('/api/ssh/backdoor-scan', async (_req: Request, res: Response) => {
  try {
    const outcome = await defense.scanTargetBackdoors();
    sshMonitor.setBackdoorReport(outcome.report);
    if (outcome.authorized_keys) {
      sshMonitor.syncTargetSshStatus({
        authorized_keys: outcome.authorized_keys,
        authorized_keys_backup_active: outcome.authorized_keys_backup_active,
        agent_reachable: true,
      });
    }
    broadcastSshSecurity();
    res.status(200).json({
      success: true,
      message:
        outcome.report.status === 'CLEAN'
          ? 'Quét 4 hạng mục Backdoor hoàn tất: Hệ thống SẠCH (không phát hiện cửa hậu mới).'
          : `CẢNH BÁO: Phát hiện ${outcome.report.findings.length} dấu hiệu Backdoor/Persistence trên Target!`,
      ...outcome,
      ssh_security: sshMonitor.getSnapshot(),
    });
  } catch (error) {
    res.status(502).json({
      success: false,
      message: error instanceof Error ? error.message : 'Không thể chạy Backdoor Scan trên Target Agent.',
    });
  }
});

function syncLanConfigToRuntimeState() {
  const cfg = lanConfigManager.getConfig();
  const targetChanged = defense.setTargetUrl(cfg.endpoints.target_app_url);
  defense.setTargetAgentUrl(cfg.endpoints.target_agent_url);
  defense.setAttackerUrl(cfg.endpoints.attacker_url);
  defense.setWhitelistIps(cfg.endpoints.whitelist_ips);
  sshMonitor.setWhitelistIps(cfg.endpoints.whitelist_ips);
  broadcastAutoMitigation();
  broadcastSshSecurity();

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
  io.emit('NETWORK_STATE_UPDATE', { network_state: networkState, metrics: socketMetrics });

  if (targetChanged) {
    void defense.read().then(broadcastDefense).catch(broadcastDefense);
    void defense.syncBlocklistFromTarget().then((changed) => { if (changed) broadcastAutoMitigation(); }).catch(() => {});
  }
}

app.get('/api/analytics/summary', (_req: Request, res: Response) => {
  const ruleStats = detectionEngine.getRuleStats();
  const packetStats = detectionEngine.getPacketStats();
  const autoState = defense.getAutoMitigationState();
  const totalAttackHits = ruleStats.total_hits;
  const blockRatePct =
    totalAttackHits > 0 ? Math.round((ruleStats.mitigated_hits / totalAttackHits) * 1000) / 10 : 0;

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

app.get('/api/lan/config', (_req: Request, res: Response) => {
  res.json({
    success: true,
    lan_config: lanConfigManager.getConfig(),
    nodes: config.nodes,
    detected_monitor_ips: lanConfigManager.getDetectedMonitorIps(),
  });
});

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

app.get('/api/lan/status', (_req: Request, res: Response) => {
  res.status(200).json({ success: true, heartbeat: lanHeartbeat.getSnapshot() });
});

app.post('/api/lan/probe', async (_req: Request, res: Response) => {
  const snapshot = await lanHeartbeat.probeAll();
  res.status(200).json({ success: true, heartbeat: snapshot });
});

app.get('/api/health', (_req: Request, res: Response) => {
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

app.get('/api/incidents', (_req: Request, res: Response) => {
  const incidents = correlationEngine.getIncidents();
  res.status(200).json({
    success: true,
    count: incidents.length,
    summary: correlationEngine.getSummary(),
    incidents,
  });
});

// Static Frontend
app.use(express.static(config.clientDir));

app.get('*', (req: Request, res: Response, next) => {
  if (req.path.startsWith('/api')) return next();
  res.sendFile(path.join(config.clientDir, 'index.html'));
});

// Socket.IO
io.on('connection', (socket) => {
  console.log(`[Socket.io] Client kết nối: ${socket.id}`);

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
    defense_l3_state: defense.state,
    defense_l1_network: defense.l1Network,
    defense_l2_os: defense.l2Os,
    defense_layers: defense.getLayersState(),
    detection_snapshot: detectionEngine.getSnapshot(),
    auto_mitigation: defense.getAutoMitigationState(),
    ssh_security: sshMonitor.getSnapshot(),
    incidents: correlationEngine.getIncidents(),
    correlation_summary: correlationEngine.getSummary(),
    capacity: telemetryBuffer.getCapacity(),
  });

  socket.on('ping_rtt', (data: { client_time: number }) => {
    socket.emit('pong_rtt', { client_time: data.client_time, server_time: Date.now() });
  });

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
  void defense.syncBlocklistFromTarget().then((changed) => { if (changed) broadcastAutoMitigation(); }).catch(() => {});

  socket.on('disconnect', () => {
    console.log(`[Socket.io] Client ngắt kết nối: ${socket.id}`);
  });
});

server.on('close', () => {
  lanHeartbeat.stop();
});

server.listen(config.port, config.host, () => {
  const lanCfg = lanConfigManager.getConfig();
  lanHeartbeat.start();
  console.log('====================================================');
  console.log(`[God-View Hub] Máy 3 (Monitor) chạy tại: http://${config.host}:${config.port}`);
  console.log(`[God-View Hub] Dashboard LAN URL: http://${lanCfg.endpoints.monitor_ip}:${config.port}`);
  console.log(`[God-View Hub] Demo Scenarios: S1 (SSH) · S2 (ARP Spoof) · S3 (App DDoS)`);
  console.log('====================================================');
});

export {
  app,
  server,
  io,
  lanConfigManager,
  lanHeartbeat,
  detectionEngine,
  correlationEngine,
  sshMonitor,
};
