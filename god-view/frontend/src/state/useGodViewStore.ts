import { useCallback, useEffect, useRef, useState } from 'react';
import { io, type Socket } from 'socket.io-client';
import type {
  AttackEvent,
  AutoMitigationState,
  CorrelationIncident,
  CorrelationSummary,
  DefenseLayersState,
  DetectionRule,
  LanConfig,
  LanHeartbeatSnapshot,
  NetworkState,
  NodesMap,
  OsL7State,
  PacketStats,
  RuleHit,
  RuleStats,
  SocketMetrics,
  SshSecuritySnapshot,
  TelemetryLog,
  TrafficActionBucket,
} from '../types/telemetry';
import {
  attackEventToTelemetryLog,
  isVisibleAttackEvent,
  isVisibleAttackTag,
  parseTimestampMs,
} from '../lib/format';

const MAX_LOGS = 300;
const EMPTY_TIMELINE = () => Array.from({ length: 30 }, () => 0);
const EMPTY_TRAFFIC_BUCKET = (): TrafficActionBucket => ({
  allowed: 0,
  rate_limited: 0,
  blocked: 0,
});
const EMPTY_TRAFFIC_TIMELINE = (): TrafficActionBucket[] =>
  Array.from({ length: 30 }, EMPTY_TRAFFIC_BUCKET);

function classifyTrafficAction(log?: TelemetryLog | null): keyof TrafficActionBucket | null {
  if (!log || log.raw_attack_event) return null;
  if (log.protocol === 'SSH' || log.protocol === 'ARP') return null;

  const action = String(log.defense_action || '').toLowerCase();
  if (action === 'blocked') return 'blocked';
  if (action === 'rate_limited') return 'rate_limited';
  if (action === 'allowed') return 'allowed';
  // Bỏ qua sự kiện phát hiện thuần từ attacker không phải HTTP response của server
  if (action === 'detected') return null;

  const status = Number(log.status_code);
  if (status === 403) return 'blocked';
  if (status === 429) return 'rate_limited';
  if (status >= 100 && status < 600) return 'allowed';
  return null;
}

// Khi L1 iptables drop gói tin S3 trước khi tới Target App, Target không gửi HTTP telemetry —
// dùng sự kiện PROGRESS status=0 của Attacker (khi IP đang bị block) để vẫn vẽ cột Blocked.
function isL1DroppedS3AttackEvent(
  event: AttackEvent,
  nodes: NodesMap,
  autoMit: AutoMitigationState,
): boolean {
  if (event.scenario !== 'S3') return false;
  const p = event.payload || {};
  if (String(p.type || '').toUpperCase() !== 'PROGRESS') return false;
  if (Number(p.status) !== 0) return false;
  const srcIp = event.source_ip || nodes.attacker;
  return autoMit.active_blocklist.some((b) => b.ip === srcIp);
}

const INITIAL_DEFENSE: DefenseLayersState = {
  l1_network: false,
  l2_os: false,
  l3_app: null,
  l3_subflags: { rate_limit: false },
};

const INITIAL_NODES: NodesMap = {
  client: '--.--.--.--',
  target: '--.--.--.--',
  attacker: '--.--.--.--',
  monitor: '--.--.--.--',
};

const INITIAL_NETWORK: NetworkState = {
  mitm_active: false,
  spoofed_mac: null,
  arp_table: [],
  sniffed_packets: [],
  mitm_packets: [],
  arp_defense: null,
};

const INITIAL_SSH_SECURITY: SshSecuritySnapshot = {
  sessions: [],
  authorized_keys: [],
  authorized_keys_backup_active: false,
  l2_ssh_policy_active: false,
  last_backdoor_scan: null,
  whitelist_ips: [],
  work_hours: { start_hour: 8, end_hour: 18 },
  evaluation: {},
  updated_at: null,
};

const INITIAL_OS_L7: OsL7State = {
  pstree: [],
  reverse_shell: { active: false },
  l7_alerts: [],
  l7_counters: { heavy_dos_count: 0 },
  l7_risk: null,
};

function normalizeNetworkState(raw?: Partial<NetworkState> | null): NetworkState {
  const packets = Array.isArray(raw?.sniffed_packets)
    ? raw.sniffed_packets
    : Array.isArray(raw?.mitm_packets)
      ? raw.mitm_packets
      : [];
  return {
    mitm_active: Boolean(raw?.mitm_active),
    spoofed_mac: raw?.spoofed_mac ?? null,
    arp_table: Array.isArray(raw?.arp_table) ? raw.arp_table : [],
    sniffed_packets: packets,
    mitm_packets: packets,
    arp_defense: raw?.arp_defense ?? null,
  };
}

function normalizeSshSecurity(raw?: Partial<SshSecuritySnapshot> | null): SshSecuritySnapshot {
  return {
    sessions: Array.isArray(raw?.sessions) ? raw.sessions : [],
    authorized_keys: Array.isArray(raw?.authorized_keys) ? raw.authorized_keys : [],
    authorized_keys_backup_active: Boolean(raw?.authorized_keys_backup_active),
    l2_ssh_policy_active: Boolean(raw?.l2_ssh_policy_active),
    last_backdoor_scan: raw?.last_backdoor_scan ?? null,
    whitelist_ips: Array.isArray(raw?.whitelist_ips) ? raw.whitelist_ips : [],
    work_hours: raw?.work_hours ?? { start_hour: 8, end_hour: 18 },
    evaluation: raw?.evaluation ?? {},
    updated_at: raw?.updated_at ?? null,
  };
}

function normalizeOsL7State(raw?: Partial<OsL7State> | null): OsL7State {
  return {
    pstree: Array.isArray(raw?.pstree) ? raw.pstree : [],
    reverse_shell: raw?.reverse_shell ? { ...raw.reverse_shell } : { active: false },
    l7_alerts: Array.isArray(raw?.l7_alerts) ? raw.l7_alerts : [],
    l7_counters: raw?.l7_counters ?? { heavy_dos_count: 0 },
    l7_risk: raw?.l7_risk ?? null,
  };
}

function normalizeAutoMit(raw?: Partial<AutoMitigationState> | null): AutoMitigationState {
  return {
    enabled: Boolean(raw?.enabled),
    auto_block_ip: raw?.auto_block_ip ?? true,
    auto_enable_shield: raw?.auto_enable_shield ?? true,
    active_blocklist: Array.isArray(raw?.active_blocklist) ? raw.active_blocklist : [],
    metrics: raw?.metrics ?? {},
  };
}

const INITIAL_AUTO_MIT: AutoMitigationState = {
  enabled: false,
  auto_block_ip: true,
  auto_enable_shield: true,
  active_blocklist: [],
  metrics: {},
};

export interface WarningBannerState {
  visible: boolean;
  text: string;
}

export interface ResetToastState {
  visible: boolean;
  title: string;
  detail: string;
}

export function useGodViewStore() {
  const [connected, setConnected] = useState(false);
  const [nodes, setNodes] = useState<NodesMap>(INITIAL_NODES);
  const [defense, setDefense] = useState<DefenseLayersState>(INITIAL_DEFENSE);
  const [defenseError, setDefenseError] = useState('');
  const [metrics, setMetrics] = useState<SocketMetrics>({ established: 0, time_wait: 0 });
  const [networkState, setNetworkState] = useState<NetworkState>(INITIAL_NETWORK);
  const [osL7State, setOsL7State] = useState<OsL7State>(INITIAL_OS_L7);
  const [sshSecurity, setSshSecurity] = useState<SshSecuritySnapshot>(INITIAL_SSH_SECURITY);
  const [logs, setLogs] = useState<TelemetryLog[]>([]);
  const [ruleHits, setRuleHits] = useState<RuleHit[]>([]);
  const [detectionRules, setDetectionRules] = useState<DetectionRule[]>([]);
  const [ruleStats, setRuleStats] = useState<RuleStats>({});
  const [packetStats, setPacketStats] = useState<PacketStats>({});
  const [autoMitigation, setAutoMitigation] = useState<AutoMitigationState>(INITIAL_AUTO_MIT);
  const [incidents, setIncidents] = useState<CorrelationIncident[]>([]);
  const [correlationSummary, setCorrelationSummary] = useState<CorrelationSummary>({
    total_incidents: 0,
    escalated_count: 0,
    max_risk_score: 0,
  });
  const [lanConfig, setLanConfig] = useState<LanConfig | null>(null);
  const [lanHeartbeat, setLanHeartbeat] = useState<LanHeartbeatSnapshot | null>(null);
  const [detectedMonitorIps, setDetectedMonitorIps] = useState<string[]>([]);
  const [timeline, setTimeline] = useState<number[]>(EMPTY_TIMELINE);
  const [trafficTimeline, setTrafficTimeline] = useState<TrafficActionBucket[]>(
    EMPTY_TRAFFIC_TIMELINE,
  );
  const [arpAnomalyTimelines, setArpAnomalyTimelines] = useState<Record<string, number[]>>({});
  const [l7RiskTimelines, setL7RiskTimelines] = useState<Record<string, number[]>>({});
  const [warning, setWarning] = useState<WarningBannerState>({ visible: false, text: '' });
  const [resetToast, setResetToast] = useState<ResetToastState>({
    visible: false,
    title: '',
    detail: '',
  });
  const [clearParticlesSignal, setClearParticlesSignal] = useState(0);

  const socketRef = useRef<Socket | null>(null);
  const nodesRef = useRef(nodes);
  const defenseRef = useRef(defense);
  const autoMitRef = useRef(autoMitigation);
  const arpScoreByIpRef = useRef<Map<string, number>>(new Map());
  const l7RiskAnchorsRef = useRef<
    Map<string, { sig: string; score: number; receivedAt: number }>
  >(new Map());
  nodesRef.current = nodes;
  defenseRef.current = defense;
  autoMitRef.current = autoMitigation;

  const recordArpScore = useCallback((net: NetworkState) => {
    const ip = net.arp_defense?.monitored_ip || nodesRef.current.client || 'client';
    const score =
      typeof net.arp_defense?.anomaly_score === 'number'
        ? Math.max(0, Math.min(1, net.arp_defense.anomaly_score))
        : net.mitm_active
          ? 1
          : 0;
    arpScoreByIpRef.current.set(ip, Math.round(score * 100) / 100);
  }, []);

  const recordL7Risk = useCallback((os: OsL7State) => {
    const risk = os.l7_risk;
    if (!risk || !risk.client_ip) return;
    const sig = `${risk.updated_at || ''}|${risk.violation_count}|${risk.risk_score}`;
    const existing = l7RiskAnchorsRef.current.get(risk.client_ip);
    if (existing && existing.sig === sig) return;
    l7RiskAnchorsRef.current.set(risk.client_ip, {
      sig,
      score: risk.risk_score,
      receivedAt: Date.now(),
    });
  }, []);

  const packetSubscribersRef = useRef(new Set<(log: TelemetryLog) => void>());
  const currentSecPacketsRef = useRef(0);
  const currentSecTrafficRef = useRef<TrafficActionBucket>(EMPTY_TRAFFIC_BUCKET());
  const pendingLogsRef = useRef<TelemetryLog[]>([]);
  const flushRafRef = useRef<number | null>(null);
  const warningTimerRef = useRef<number | null>(null);
  const resetTimerRef = useRef<number | null>(null);

  const subscribePacket = useCallback((cb: (log: TelemetryLog) => void) => {
    packetSubscribersRef.current.add(cb);
    return () => {
      packetSubscribersRef.current.delete(cb);
    };
  }, []);

  const emitParticle = useCallback((log: TelemetryLog) => {
    for (const cb of packetSubscribersRef.current) cb(log);
  }, []);

  const scheduleLogFlush = useCallback(() => {
    if (flushRafRef.current !== null) return;
    flushRafRef.current = requestAnimationFrame(() => {
      flushRafRef.current = null;
      const batch = pendingLogsRef.current;
      if (batch.length === 0) return;
      pendingLogsRef.current = [];
      setLogs((prev) => [...prev, ...batch].slice(-MAX_LOGS));
    });
  }, []);

  const triggerWarning = useCallback((log: TelemetryLog) => {
    const tag = log.attack_tag || 'ATTACK';
    setWarning({
      visible: true,
      text: `${tag} từ ${log.client_ip || '--'} → ${log.endpoint || '--'} (${log.defense_action || 'detected'})`,
    });
    if (warningTimerRef.current) window.clearTimeout(warningTimerRef.current);
    warningTimerRef.current = window.setTimeout(() => {
      setWarning((prev) => ({ ...prev, visible: false }));
    }, 5500);
  }, []);

  // 1-second timeline ticker for Analytics traffic charts
  useEffect(() => {
    const id = window.setInterval(() => {
      const count = currentSecPacketsRef.current;
      currentSecPacketsRef.current = 0;
      setTimeline((prev) => [...prev.slice(1), count]);

      const trafficBucket = currentSecTrafficRef.current;
      currentSecTrafficRef.current = EMPTY_TRAFFIC_BUCKET();
      setTrafficTimeline((prev) => [...prev.slice(1), trafficBucket]);

      setArpAnomalyTimelines((prev) => {
        const keys = new Set<string>([...Object.keys(prev), ...arpScoreByIpRef.current.keys()]);
        if (keys.size === 0) return prev;
        const next: Record<string, number[]> = {};
        for (const ip of keys) {
          const val = arpScoreByIpRef.current.get(ip) ?? 0;
          next[ip] = [...(prev[ip] ?? EMPTY_TIMELINE()).slice(1), val];
        }
        return next;
      });

      const now = Date.now();
      setL7RiskTimelines((prev) => {
        const keys = new Set<string>([...Object.keys(prev), ...l7RiskAnchorsRef.current.keys()]);
        if (keys.size === 0) return prev;
        const next: Record<string, number[]> = {};
        for (const ip of keys) {
          const anchor = l7RiskAnchorsRef.current.get(ip);
          let liveScore = 0;
          let active = false;
          if (anchor) {
            const elapsedMs = Math.max(0, now - anchor.receivedAt);
            if (elapsedMs <= 30_000) {
              active = true;
              liveScore = Math.round(anchor.score * Math.pow(0.5, elapsedMs / 15_000) * 10) / 10;
            }
          }
          const series = [...(prev[ip] ?? EMPTY_TIMELINE()).slice(1), liveScore];
          if (active || series.some((v) => v > 0)) {
            next[ip] = series;
          }
        }
        return next;
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  const applyDefensePayload = useCallback(
    (l3State?: boolean | null, layers?: DefenseLayersState) => {
      setDefense((prev) => ({
        l1_network: typeof layers?.l1_network === 'boolean' ? layers.l1_network : prev.l1_network,
        l2_os: typeof layers?.l2_os === 'boolean' ? layers.l2_os : prev.l2_os,
        l3_app:
          typeof layers?.l3_app === 'boolean'
            ? layers.l3_app
            : typeof l3State === 'boolean'
              ? l3State
              : l3State === null
                ? null
                : prev.l3_app,
        l3_subflags: layers?.l3_subflags ?? prev.l3_subflags,
      }));
      setDefenseError('');
    },
    [],
  );

  useEffect(() => {
    const socket = io(window.location.origin, { transports: ['websocket', 'polling'] });
    socketRef.current = socket;

    socket.on('connect', () => setConnected(true));
    socket.on('disconnect', () => {
      setConnected(false);
      setDefense((prev) => ({ ...prev, l3_app: null }));
    });

    socket.on('INITIAL_STATE', (data: Record<string, unknown>) => {
      const nextNodes = (data.nodes as NodesMap) || nodesRef.current;
      const nextLayers = (data.defense_layers as DefenseLayersState) || defenseRef.current;
      const nextAutoMit = (data.auto_mitigation as AutoMitigationState) || autoMitRef.current;

      if (data.nodes) setNodes(nextNodes);
      applyDefensePayload(data.defense_l3_state as boolean | null | undefined, nextLayers);
      if (data.auto_mitigation) setAutoMitigation(normalizeAutoMit(nextAutoMit));
      if (data.lan_config) setLanConfig(data.lan_config as LanConfig);
      if (Array.isArray(data.detected_monitor_ips)) {
        setDetectedMonitorIps(data.detected_monitor_ips as string[]);
      }
      if (data.lan_heartbeat) setLanHeartbeat(data.lan_heartbeat as LanHeartbeatSnapshot);
      if (data.metrics) setMetrics(data.metrics as SocketMetrics);
      if (data.network_state) {
        const normNet = normalizeNetworkState(data.network_state as NetworkState);
        setNetworkState(normNet);
        recordArpScore(normNet);
      }
      if (data.os_l7_state) {
        const normOs = normalizeOsL7State(data.os_l7_state as OsL7State);
        setOsL7State(normOs);
        recordL7Risk(normOs);
      }
      if (data.ssh_security) setSshSecurity(normalizeSshSecurity(data.ssh_security as SshSecuritySnapshot));

      const snapshot = data.detection_snapshot as
        | {
            rules?: DetectionRule[];
            rule_hits?: RuleHit[];
            rule_stats?: RuleStats;
            packet_stats?: PacketStats;
          }
        | undefined;
      if (snapshot) {
        if (Array.isArray(snapshot.rules)) setDetectionRules(snapshot.rules);
        if (Array.isArray(snapshot.rule_hits)) setRuleHits(snapshot.rule_hits.slice(-200));
        if (snapshot.rule_stats) setRuleStats(snapshot.rule_stats);
        if (snapshot.packet_stats) setPacketStats(snapshot.packet_stats);
      }

      const rawInc = Array.isArray(data.incidents) ? (data.incidents as CorrelationIncident[]) : [];
      setIncidents(rawInc);
      const sum = data.correlation_summary as Partial<CorrelationSummary> | undefined;
      setCorrelationSummary({
        total_incidents: sum?.total_incidents ?? rawInc.length,
        escalated_count: sum?.escalated_count ?? rawInc.filter((i) => i.status === 'ESCALATED').length,
        max_risk_score:
          sum?.highest_risk_score ??
          sum?.max_risk_score ??
          rawInc.reduce((m, i) => Math.max(m, i.risk_score || 0), 0),
      });

      const baseLogs = (Array.isArray(data.history) ? (data.history as TelemetryLog[]) : []).filter(
        (l) => isVisibleAttackTag(l?.attack_tag),
      );
      const attackEvs = (
        Array.isArray(data.attack_events) ? (data.attack_events as AttackEvent[]) : []
      ).filter(isVisibleAttackEvent);
      const mapped = attackEvs
        .map((ev) => attackEventToTelemetryLog(ev, nextNodes, nextLayers, nextAutoMit))
        .filter((item): item is TelemetryLog => item !== null);
      const merged = [...baseLogs, ...mapped]
        .sort((a, b) => parseTimestampMs(a.timestamp) - parseTimestampMs(b.timestamp))
        .slice(-MAX_LOGS);
      setLogs(merged);

      const nowMs = Date.now();
      const seededTraffic = EMPTY_TRAFFIC_TIMELINE();
      for (const log of baseLogs) {
        const kind = classifyTrafficAction(log);
        if (!kind) continue;
        const ts = parseTimestampMs(log.timestamp);
        if (!ts) continue;
        const ageSec = Math.floor((nowMs - ts) / 1000);
        if (ageSec >= 0 && ageSec < 30) {
          seededTraffic[29 - ageSec][kind] += 1;
        }
      }
      for (const ev of attackEvs) {
        if (!isL1DroppedS3AttackEvent(ev, nextNodes, nextAutoMit)) continue;
        const ts = parseTimestampMs(ev.timestamp);
        if (!ts) continue;
        const ageSec = Math.floor((nowMs - ts) / 1000);
        if (ageSec >= 0 && ageSec < 30) {
          seededTraffic[29 - ageSec].blocked += 1;
        }
      }
      currentSecTrafficRef.current = EMPTY_TRAFFIC_BUCKET();
      setTrafficTimeline(seededTraffic);
    });

    socket.on('GOD_VIEW_UPDATE', (payload: { log?: TelemetryLog; metrics?: SocketMetrics; os_l7_state?: OsL7State }) => {
      if (payload?.metrics) setMetrics(payload.metrics);
      if (payload?.os_l7_state) {
        const normOs = normalizeOsL7State(payload.os_l7_state);
        setOsL7State(normOs);
        recordL7Risk(normOs);
      }
      if (payload?.log && isVisibleAttackTag(payload.log.attack_tag)) {
        const log = payload.log;
        currentSecPacketsRef.current += 1;
        const trafficKind = classifyTrafficAction(log);
        if (trafficKind) currentSecTrafficRef.current[trafficKind] += 1;
        emitParticle(log);
        if (log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL')) {
          triggerWarning(log);
        }
        pendingLogsRef.current.push(log);
        scheduleLogFlush();
      }
    });

    socket.on('ATTACK_EVENT', (event: AttackEvent) => {
      if (!isVisibleAttackEvent(event)) return;
      if (isL1DroppedS3AttackEvent(event, nodesRef.current, autoMitRef.current)) {
        currentSecTrafficRef.current.blocked += 1;
      }
      const mapped = attackEventToTelemetryLog(
        event,
        nodesRef.current,
        defenseRef.current,
        autoMitRef.current,
      );
      if (!mapped) return;
      currentSecPacketsRef.current += 1;
      emitParticle(mapped);
      triggerWarning(mapped);
      pendingLogsRef.current.push(mapped);
      scheduleLogFlush();
    });

    socket.on('PACKET_CAPTURE_UPDATE', (payload: { packets?: unknown[]; packet_stats?: PacketStats }) => {
      if (Array.isArray(payload?.packets)) {
        currentSecPacketsRef.current += payload.packets.length;
      }
      if (payload?.packet_stats) setPacketStats(payload.packet_stats);
    });

    socket.on('RULE_HIT_UPDATE', (payload: { hits?: RuleHit[]; rule_stats?: RuleStats }) => {
      if (Array.isArray(payload?.hits) && payload.hits.length > 0) {
        setRuleHits((prev) => [...prev, ...payload.hits!].slice(-200));
      }
      if (payload?.rule_stats) setRuleStats(payload.rule_stats);
    });

    socket.on('RULES_CATALOG_UPDATE', (payload: { rules?: DetectionRule[]; rule_stats?: RuleStats }) => {
      if (Array.isArray(payload?.rules)) setDetectionRules(payload.rules);
      if (payload?.rule_stats) setRuleStats(payload.rule_stats);
    });

    socket.on('NETWORK_STATE_UPDATE', (payload: { network_state?: NetworkState; metrics?: SocketMetrics }) => {
      if (payload?.metrics) setMetrics(payload.metrics);
      if (payload?.network_state) {
        const normNet = normalizeNetworkState(payload.network_state);
        setNetworkState(normNet);
        recordArpScore(normNet);
      }
    });

    socket.on('OS_L7_STATE_UPDATE', (payload: { os_l7_state?: OsL7State; metrics?: SocketMetrics }) => {
      if (payload?.metrics) setMetrics(payload.metrics);
      if (payload?.os_l7_state) {
        const normOs = normalizeOsL7State(payload.os_l7_state);
        setOsL7State(normOs);
        recordL7Risk(normOs);
      }
    });

    socket.on('DEFENSE_TOGGLED', (payload: { defense_l3_state?: boolean | null; defense_layers?: DefenseLayersState; ssh_security?: SshSecuritySnapshot }) => {
      applyDefensePayload(payload?.defense_l3_state, payload?.defense_layers);
      if (payload?.ssh_security) setSshSecurity(normalizeSshSecurity(payload.ssh_security));
    });

    socket.on('SSH_SECURITY_UPDATE', (payload: { ssh_security?: SshSecuritySnapshot }) => {
      if (payload?.ssh_security) setSshSecurity(normalizeSshSecurity(payload.ssh_security));
    });

    socket.on('DEFENSE_ERROR', (payload: { message?: string }) => {
      setDefenseError(payload?.message || 'Lỗi xác nhận trạng thái phòng thủ.');
    });

    socket.on('AUTO_MITIGATION_UPDATE', (payload: { auto_mitigation?: AutoMitigationState }) => {
      if (payload?.auto_mitigation) setAutoMitigation(normalizeAutoMit(payload.auto_mitigation));
    });

    socket.on('CORRELATION_UPDATE', (payload: { incidents?: CorrelationIncident[]; summary?: Partial<CorrelationSummary> }) => {
      const list = Array.isArray(payload?.incidents) ? payload.incidents : [];
      setIncidents(list);
      setCorrelationSummary({
        total_incidents: payload?.summary?.total_incidents ?? list.length,
        escalated_count:
          payload?.summary?.escalated_count ?? list.filter((i) => i.status === 'ESCALATED').length,
        max_risk_score:
          payload?.summary?.highest_risk_score ??
          payload?.summary?.max_risk_score ??
          list.reduce((m, i) => Math.max(m, i.risk_score || 0), 0),
      });
    });

    socket.on('LAN_CONFIG_UPDATE', (payload: { lan_config?: LanConfig; nodes?: NodesMap; detected_monitor_ips?: string[] }) => {
      if (payload?.lan_config) setLanConfig(payload.lan_config);
      if (payload?.nodes) setNodes(payload.nodes);
      if (Array.isArray(payload?.detected_monitor_ips)) {
        setDetectedMonitorIps(payload.detected_monitor_ips);
      }
    });

    socket.on('LAN_HEARTBEAT_UPDATE', (snapshot: LanHeartbeatSnapshot) => {
      setLanHeartbeat(snapshot);
    });

    socket.on('GOD_VIEW_RESET', (payload: Record<string, unknown>) => {
      pendingLogsRef.current = [];
      currentSecPacketsRef.current = 0;
      currentSecTrafficRef.current = EMPTY_TRAFFIC_BUCKET();
      setLogs([]);
      setTimeline(EMPTY_TIMELINE());
      setTrafficTimeline(EMPTY_TRAFFIC_TIMELINE());
      arpScoreByIpRef.current.clear();
      l7RiskAnchorsRef.current.clear();
      setArpAnomalyTimelines({});
      setL7RiskTimelines({});
      setWarning({ visible: false, text: '' });
      setClearParticlesSignal((n) => n + 1);
      if (payload?.metrics) setMetrics(payload.metrics as SocketMetrics);
      if (payload?.network_state) {
        const normNet = normalizeNetworkState(payload.network_state as NetworkState);
        setNetworkState(normNet);
        recordArpScore(normNet);
      }
      if (payload?.os_l7_state) setOsL7State(normalizeOsL7State(payload.os_l7_state as OsL7State));
      if (payload?.defense_layers) {
        applyDefensePayload(payload.defense_l3_state as boolean | null, payload.defense_layers as DefenseLayersState);
      }
      if (payload?.auto_mitigation) setAutoMitigation(normalizeAutoMit(payload.auto_mitigation as AutoMitigationState));
      if (payload?.ssh_security) setSshSecurity(normalizeSshSecurity(payload.ssh_security as SshSecuritySnapshot));
      const snap = payload?.detection_snapshot as
        | { rules?: DetectionRule[]; rule_hits?: RuleHit[]; rule_stats?: RuleStats; packet_stats?: PacketStats }
        | undefined;
      if (snap) {
        if (Array.isArray(snap.rules)) setDetectionRules(snap.rules);
        setRuleHits(Array.isArray(snap.rule_hits) ? snap.rule_hits : []);
        if (snap.rule_stats) setRuleStats(snap.rule_stats);
        if (snap.packet_stats) setPacketStats(snap.packet_stats);
      }
      setIncidents(Array.isArray(payload?.incidents) ? (payload.incidents as CorrelationIncident[]) : []);
      setCorrelationSummary({ total_incidents: 0, escalated_count: 0, max_risk_score: 0 });
      if (payload?.reset_summary) {
        setResetToast({
          visible: true,
          title: '1-TOUCH LAB RESET COMPLETED',
          detail: String(payload.message || 'Toàn bộ Mạng, HĐH, Target App & 3 Lớp Khiên đã về trạng thái sạch.'),
        });
        if (resetTimerRef.current) window.clearTimeout(resetTimerRef.current);
        resetTimerRef.current = window.setTimeout(() => {
          setResetToast((prev) => ({ ...prev, visible: false }));
        }, 6000);
      }
    });

    return () => {
      if (flushRafRef.current !== null) cancelAnimationFrame(flushRafRef.current);
      socket.disconnect();
    };
  }, [applyDefensePayload, emitParticle, recordArpScore, recordL7Risk, scheduleLogFlush, triggerWarning]);

  const toggleDefenseLayer = useCallback(async (layer: 'l1' | 'l2' | 'l3') => {
    setDefenseError('');
    try {
      const current = defenseRef.current;
      const enabled =
        layer === 'l1'
          ? !current.l1_network
          : layer === 'l2'
            ? !current.l2_os
            : typeof current.l3_app === 'boolean'
              ? !current.l3_app
              : true;

      const res = await fetch('/api/defense/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ layer, enabled }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Không thể cập nhật trạng thái khiên.');
      applyDefensePayload(data.defense_l3_app, data.defense_layers);
    } catch (err) {
      setDefenseError(err instanceof Error ? err.message : 'Lỗi kết nối Target.');
    }
  }, [applyDefensePayload]);

  const enableAllShields = useCallback(async () => {
    setDefenseError('');
    try {
      await Promise.all(
        (['l1', 'l2', 'l3'] as const).map((layer) =>
          fetch('/api/defense/toggle', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ layer, enabled: true }),
          }),
        ),
      );
      const st = await fetch('/api/defense/status').then((r) => r.json());
      if (st?.defense_layers) applyDefensePayload(st.defense_l3_app, st.defense_layers);
    } catch (err) {
      setDefenseError(err instanceof Error ? err.message : 'Lỗi bật đồng thời 3 khiên.');
    }
  }, [applyDefensePayload]);

  const resetLab = useCallback(async () => {
    await fetch('/api/lab/reset', { method: 'POST' });
  }, []);

  const clearLogsTable = useCallback(async () => {
    await fetch('/api/telemetry/clear', { method: 'DELETE' });
    currentSecPacketsRef.current = 0;
    currentSecTrafficRef.current = EMPTY_TRAFFIC_BUCKET();
    setLogs([]);
    setTimeline(EMPTY_TIMELINE());
    setTrafficTimeline(EMPTY_TRAFFIC_TIMELINE());
  }, []);

  const updateAutoMitigation = useCallback(async (patch: Partial<AutoMitigationState>) => {
    const res = await fetch('/api/defense/auto-mitigation', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    const data = await res.json();
    if (res.ok && data.auto_mitigation) setAutoMitigation(data.auto_mitigation);
    return { ok: res.ok, message: data.message as string | undefined };
  }, []);

  const blockIp = useCallback(async (ip: string, enforcement: string, reason = 'Manual IP block') => {
    const res = await fetch('/api/defense/blocklist/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, enforcement, reason }),
    });
    const data = await res.json();
    if (res.ok && data.auto_mitigation) setAutoMitigation(data.auto_mitigation);
    return { ok: res.ok, message: data.message as string | undefined };
  }, []);

  const unblockIp = useCallback(async (ip: string) => {
    const res = await fetch('/api/defense/blocklist/unblock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    });
    const data = await res.json();
    if (res.ok && data.auto_mitigation) setAutoMitigation(data.auto_mitigation);
  }, []);

  const clearBlocklist = useCallback(async () => {
    const res = await fetch('/api/defense/blocklist', { method: 'DELETE' });
    const data = await res.json();
    if (res.ok && data.auto_mitigation) setAutoMitigation(data.auto_mitigation);
  }, []);

  const probeLan = useCallback(async () => {
    const res = await fetch('/api/lan/probe', { method: 'POST' });
    const data = await res.json();
    if (res.ok && data.heartbeat) setLanHeartbeat(data.heartbeat);
    return res.ok;
  }, []);

  const saveLanConfig = useCallback(async (patch: Record<string, unknown>) => {
    const res = await fetch('/api/lan/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    const data = await res.json();
    if (!res.ok) return { ok: false, message: data.message || 'Cập nhật thất bại.' };
    if (data.lan_config) setLanConfig(data.lan_config);
    if (data.nodes) setNodes(data.nodes);
    await probeLan();
    return { ok: true, message: 'Đã lưu & áp dụng cấu hình IP LAN 3 máy.' };
  }, [probeLan]);

  const refreshSshOverview = useCallback(async () => {
    try {
      const res = await fetch('/api/ssh/overview');
      const data = await res.json();
      if (res.ok && data.ssh_security) {
        setSshSecurity(normalizeSshSecurity(data.ssh_security));
        return { ok: true, message: 'Đã đồng bộ trạng thái SSH từ Máy 1.' };
      }
      return { ok: false, message: (data.message as string) || 'Không thể đồng bộ trạng thái SSH.' };
    } catch (err) {
      return { ok: false, message: err instanceof Error ? err.message : 'Lỗi kết nối khi đồng bộ SSH.' };
    }
  }, []);

  const containSsh = useCallback(async (ip?: string) => {
    try {
      const targetIp = ip || nodesRef.current.attacker;
      const res = await fetch('/api/ssh/contain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: targetIp }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        return { ok: false, message: (data.message as string) || 'Không thể cô lập phiên SSH.' };
      }
      if (data.ssh_security) setSshSecurity(normalizeSshSecurity(data.ssh_security));
      return { ok: true, message: (data.message as string) || 'Đã cô lập phiên SSH.' };
    } catch (err) {
      return { ok: false, message: err instanceof Error ? err.message : 'Lỗi kết nối khi cô lập SSH.' };
    }
  }, []);

  const revokeSshKey = useCallback(async (fingerprint: string) => {
    try {
      const res = await fetch('/api/ssh/keys/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fingerprint }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        return { ok: false, message: (data.message as string) || 'Không thể thu hồi Public Key.' };
      }
      if (data.ssh_security) setSshSecurity(normalizeSshSecurity(data.ssh_security));
      return { ok: true, message: (data.message as string) || 'Đã thu hồi Public Key.' };
    } catch (err) {
      return { ok: false, message: err instanceof Error ? err.message : 'Lỗi kết nối khi thu hồi Public Key.' };
    }
  }, []);

  const addSshKey = useCallback(async (publicKey: string) => {
    try {
      const res = await fetch('/api/ssh/keys/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ public_key: publicKey }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        return { ok: false, message: (data.message as string) || 'Public Key không hợp lệ.' };
      }
      if (data.ssh_security) setSshSecurity(normalizeSshSecurity(data.ssh_security));
      return { ok: true, message: (data.message as string) || 'Đã nạp Public Key mới.' };
    } catch (err) {
      return { ok: false, message: err instanceof Error ? err.message : 'Lỗi kết nối khi nạp Public Key.' };
    }
  }, []);

  const runBackdoorScan = useCallback(async () => {
    try {
      const res = await fetch('/api/ssh/backdoor-scan', { method: 'POST' });
      const data = await res.json();
      if (!res.ok || !data.success) {
        return { ok: false, clean: false, message: (data.message as string) || 'Không thể chạy Backdoor Scan.' };
      }
      if (data.ssh_security) setSshSecurity(normalizeSshSecurity(data.ssh_security));
      return {
        ok: true,
        clean: data.report?.status === 'CLEAN',
        message: (data.message as string) || 'Đã quét Backdoor xong.',
      };
    } catch (err) {
      return { ok: false, clean: false, message: err instanceof Error ? err.message : 'Lỗi kết nối tới Target Agent.' };
    }
  }, []);

  return {
    connected,
    nodes,
    defense,
    defenseError,
    metrics,
    networkState,
    osL7State,
    sshSecurity,
    logs,
    maxLogs: MAX_LOGS,
    ruleHits,
    detectionRules,
    ruleStats,
    packetStats,
    autoMitigation,
    incidents,
    correlationSummary,
    lanConfig,
    lanHeartbeat,
    detectedMonitorIps,
    timeline,
    trafficTimeline,
    arpAnomalyTimelines,
    l7RiskTimelines,
    warning,
    dismissWarning: () => setWarning((prev) => ({ ...prev, visible: false })),
    resetToast,
    dismissResetToast: () => setResetToast((prev) => ({ ...prev, visible: false })),
    clearParticlesSignal,
    subscribePacket,
    toggleDefenseLayer,
    enableAllShields,
    resetLab,
    clearLogsTable,
    updateAutoMitigation,
    blockIp,
    unblockIp,
    clearBlocklist,
    probeLan,
    saveLanConfig,
    refreshSshOverview,
    containSsh,
    revokeSshKey,
    addSshKey,
    runBackdoorScan,
  };
}
