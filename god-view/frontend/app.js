/**
 * ==============================================================================
 * GOD-VIEW SIEM & FIREWALL MONITOR - CLIENT APP
 * Real-time WebSocket Ingestion, Canvas Particle Stream, Defense Controls
 * ==============================================================================
 */

// ==============================================================================
// LUCIDE OUTLINE SVG ICON HELPER (Consistent 1.5px stroke blueprint aesthetic)
// ==============================================================================
const UI_ICON_PATHS = {
  'shield-check': '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  'shield-alert': '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
  'shield-off': '<path d="m2 2 20 20"/><path d="M5 5a1 1 0 0 0-1 1v7c0 5 3.5 7.5 7.67 8.94a1 1 0 0 0 .67.01c2.35-.82 4.48-1.97 5.9-3.71"/><path d="M9.309 3.652A12.252 12.252 0 0 0 11.24 2.28a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1v7a9.784 9.784 0 0 1-.08 1.264"/>',
  'flame': '<path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z"/>',
  'zap': '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
  'zap-off': '<path d="M10.513 4.856 13.12 2.17a.5.5 0 0 1 .86.46l-1.377 4.317"/><path d="M15.656 10H20a1 1 0 0 1 .78 1.63l-1.72 1.773"/><path d="M16.273 16.273 10.88 21.83a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14H4a1 1 0 0 1-.78-1.63l4.507-4.643"/><path d="m2 2 20 20"/>',
  'ban': '<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>',
  'hand': '<path d="M18 11V6a2 2 0 0 0-2-2a2 2 0 0 0-2 2"/><path d="M14 10V4a2 2 0 0 0-2-2a2 2 0 0 0-2 2v2"/><path d="M10 10.5V6a2 2 0 0 0-2-2a2 2 0 0 0-2 2v8"/><path d="M18 8a2 2 0 1 1 4 0v6a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.86-5.99-2.34l-3.6-3.6a2 2 0 0 1 2.83-2.82L7 15"/>',
  'bot': '<path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/>',
  'play': '<polygon points="6 3 20 12 6 21 6 3"/>',
  'pause': '<rect x="14" y="4" width="4" height="16" rx="1"/><rect x="6" y="4" width="4" height="16" rx="1"/>',
  'list-video': '<path d="M12 12H3"/><path d="M16 6H3"/><path d="M12 18H3"/><path d="m16 12 5 3-5 3v-6Z"/>',
  'circle-dot': '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="2"/>',
  'circle-dashed': '<path d="M10.1 2.182a10 10 0 0 1 3.8 0"/><path d="M13.9 21.818a10 10 0 0 1-3.8 0"/><path d="M17.609 3.721a10 10 0 0 1 2.69 2.7"/><path d="M2.182 13.9a10 10 0 0 1 0-3.8"/><path d="M20.279 17.609a10 10 0 0 1-2.7 2.69"/><path d="M21.818 10.1a10 10 0 0 1 0 3.8"/><path d="M3.721 6.391a10 10 0 0 1 2.7-2.69"/><path d="M6.391 20.279a10 10 0 0 1-2.69-2.7"/>',
  'check-circle-2': '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
  'x-circle': '<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
  'loader-2': '<path d="M21 12a9 9 0 1 1-6.219-8.56"/>',
  'chevron-down': '<path d="m6 9 6 6 6-6"/>',
  'check': '<path d="M20 6 9 17l-5-5"/>',
  'x': '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  'rotate-ccw': '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>',
  'alert-triangle': '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
  'radio': '<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.1 19.1 19"/>',
  'key-round': '<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>',
  'power': '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>',
  'refresh-cw': '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
};

function uiIcon(name, size = 12, extraCls = '') {
  const body = UI_ICON_PATHS[name] || UI_ICON_PATHS['circle-dot'];
  const cls = extraCls ? `pe-svg-icon ${extraCls}` : 'pe-svg-icon';
  return `<svg class="${cls}" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

// ==============================================================================
// PHẠM VI DEMO CHỐT CHO HỘI ĐỒNG (3 CHÍNH + 3 BACKUP — ẨN HOÀN TOÀN DƯ THỪA TRÊN FE)
// ==============================================================================
const PRIMARY_RULE_IDS = new Set(['L1-SYN-001', 'L2-FD-001', 'L7-SQLI-001']);
const BACKUP_RULE_IDS = new Set(['L1-ARP-001', 'L1-SSH-001', 'L7-DOS-001']);
const VISIBLE_RULE_IDS = new Set([...PRIMARY_RULE_IDS, ...BACKUP_RULE_IDS]);
const HIDDEN_ATTACK_TAGS = new Set([
  'PATH_TRAVERSAL',
  'COMMAND_INJECTION',
  'REVERSE_SHELL',
  'BRUTE_FORCE',
  'DATA_EXFILTRATION',
  'FORK_BOMB',
]);
const DEMO_RULE_ORDER = [
  'L1-SYN-001',
  'L2-FD-001',
  'L7-SQLI-001',
  'L1-ARP-001',
  'L1-SSH-001',
  'L7-DOS-001',
];

function isVisibleRuleId(ruleId) {
  if (!ruleId) return true;
  return VISIBLE_RULE_IDS.has(ruleId);
}

function getDemoLayerForRule(rule) {
  if (!rule) return 'L3_APP';
  // S1 · Chuỗi SSH Lab (L1-SSH-001) thuộc nhóm BACKUP L2 OS trong kịch bản demo chốt
  if (rule.rule_id === 'L1-SSH-001') return 'L2_OS';
  return rule.defense_layer || 'L3_APP';
}

function isVisibleAttackTag(tag) {
  if (!tag) return true;
  return !HIDDEN_ATTACK_TAGS.has(String(tag).toUpperCase());
}

const ALLOWED_SCENARIO_IDS = new Set(['S1', 'S2', 'S3', 'S5', 'SQLI', 'HEAVY_DOS']);
const EDGE_CASE_LAYER_GROUPS = [
  { layer: 'L1_NETWORK', title: 'L1 · NETWORK', scenarios: ['S2', 'S5'], chipCls: 'l1' },
  { layer: 'L2_OS', title: 'L2 · OS KERNEL', scenarios: ['S3', 'S1'], chipCls: 'l2' },
  { layer: 'L3_APP', title: 'L3 · APPLICATION', scenarios: ['SQLI', 'HEAVY_DOS'], chipCls: 'l3' },
];

function isVisibleAttackEvent(event) {
  if (!event || !event.scenario) return false;
  return ALLOWED_SCENARIO_IDS.has(String(event.scenario).toUpperCase());
}

function isVisiblePacket(pkt) {
  if (!pkt) return false;
  if (pkt.matched_rule_id && !isVisibleRuleId(pkt.matched_rule_id)) return false;
  return true;
}

function parseTimestampMs(ts) {
  if (typeof ts === 'number' && Number.isFinite(ts)) return ts;
  if (typeof ts === 'string' && ts) {
    const parsed = Date.parse(ts);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

function createEmptyAnalyticsTimeline(len = 30) {
  return Array.from({ length: len }, () => ({ attack: 0, blocked: 0 }));
}

// State Management
const state = {
  logs: [],
  maxLogs: 300,
  defenseL1Active: false,
  defenseL2Active: false,
  defenseL3Active: null,
  defenseL3Subflags: {
    anti_sqli: false,
    rate_limit: false,
    input_sanitization: false,
  },
  attackEvents: [],
  autoScroll: true,
  filterTag: 'ALL',
  searchQuery: '',
  selectedLog: null,
  socket: null,
  rttLatency: null,
  rttInterval: null,
  warningTimer: null,
  warningFlushTimer: null,
  warningCount: 0,
  warningLastRenderAt: 0,
  warningLastTag: '',
  warningLastLog: null,
  hackerAlertTimer: null,
  serverAlertTimer: null,
  activeInspectorCard: 'syn-rst-card',
  activeRightTab: 'shield',
  blocklistFeedbackTimer: null,
  synPeak: 0,
  synPpsPeak: 0,
  nodes: {
    client: '--.--.--.--',
    target: '--.--.--.--',
    attacker: '--.--.--.--',
    monitor: '--.--.--.--',
  },
  lanConfig: null,
  lanHeartbeat: null,
  detectedMonitorIps: [],
  // F2-T1: Detection Rules Engine & Live Packet Inspector State
  detectionRules: [],
  ruleHits: [],
  ruleStats: {
    total_hits: 0,
    suppressed_hits: 0,
    mitigated_hits: 0,
    unmitigated_hits: 0,
    active_rules_count: 12,
    total_rules_count: 12,
    by_layer: { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 },
    mitigated_by_layer: { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 },
    unmitigated_by_layer: { L1_NETWORK: 0, L2_OS: 0, L3_APP: 0 },
    by_rule: {},
  },
  capturedPackets: [],
  packetStats: {
    total_packets: 0,
    observed_count: 0,
    flagged_count: 0,
    dropped_count: 0,
    pcap_agent_packets: 0,
    l7_derived_packets: 0,
    by_protocol: {},
  },
  packetFilters: {
    protocol: 'ALL',
    verdict: 'ALL',
    search: '',
    alertLayer: 'ALL',
    catalogLayer: 'ALL',
  },
  networkState: {
    mitm_active: false,
    arp_table: [],
    sniffed_packets: [],
    syn_history: Array(16).fill(0),
    syn_pps: 0,
    syn_pps_history: Array(16).fill(0),
    syn_dropped_pps: 0,
    syn_dropped_total: 0,
  },
  osL7State: {
    pstree: [
      {
        pid: 1,
        name: 'python3',
        cmd: 'python3 /app/target-entrypoint.py',
        user: 'root',
        suspicious: false,
        children: [
          { pid: 18, name: 'sshd', cmd: '/usr/sbin/sshd -D -e', user: 'root', suspicious: false },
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
    ],
    suspicious_processes: [],
    reverse_shell: {
      active: false,
      spawned_at: null,
      shell_cmd: null,
      server_ip: '--.--.--.--',
      hacker_ip: '--.--.--.--',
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
  },
  bruteForceCounter: 0,
  killChain: {
    active: false,
    current_stage: null,
    autoPlaying: false,
    stages: [
      { stage: 1, code: 'RECON_MITM', state: 'IDLE', blocked_by: null, summary: 'ARP Poisoning & HTTP Credential Sniffer' },
      { stage: 2, code: 'L7_AUTH_BYPASS', state: 'IDLE', blocked_by: null, summary: '1 req/s L1 Bypass & SQLi Admin Auth' },
      { stage: 3, code: 'OS_REVERSE_SHELL', state: 'IDLE', blocked_by: null, summary: 'Cmd Injection -> /bin/sh -> nc :4444' },
      { stage: 4, code: 'DATA_EXFILTRATION', state: 'IDLE', blocked_by: null, summary: 'Path Traversal /etc/passwd & R&D Flag' },
      { stage: 5, code: 'SYN_FD_IMPACT', state: 'IDLE', blocked_by: null, summary: 'SYN_RECV Flood & lsof EMFILE' },
    ],
  },
  // F3-T1: Auto-Mitigation & Active IP Blocklist State
  autoMitigation: {
    enabled: false,
    auto_block_ip: true,
    auto_enable_shield: true,
    whitelist_ips: ['127.0.0.1'],
    active_blocklist: [],
    updated_at: null,
    metrics: {
      last_reaction_ms: null,
      avg_reaction_ms: null,
      total_auto_actions: 0,
      auto_blocked_count: 0,
      manual_blocked_count: 0,
    },
  },
  // Dashboard Analytics Rolling 30s Traffic Timeline
  analytics: {
    timeline: createEmptyAnalyticsTimeline(30),
    currentSecondAttack: 0,
    currentSecondBlocked: 0,
  },
  // MIX-04: Mix Campaign Status Bar State
  mixCampaign: null,
  // CORR-04: Coordinated Multi-Layer Incidents State
  correlation: {
    incidents: [],
    summary: {
      total_incidents: 0,
      escalated_count: 0,
      max_risk_score: 0,
    },
    feedbackTimer: null,
  },
  isResettingLab: false,
  // EC-UI-02: Edge Case Lab 2-List State
  edgeCases: {
    loaded: false,
    loading: false,
    scenarios: [],
    totalScenarios: 0,
    totalCases: 0,
    selectedScenario: 'S2',
    runningCaseIds: new Set(),
    runningScenario: null,
    feedbackTimer: null,
  },
  // W6-T1, F4-T1 & MIX-05: rAF Event Batching & Throttling State (60 FPS dưới Concurrent Mix & Attack Loop)
  perf: {
    incomingLogQueue: [],
    incomingAttackEventQueue: [],
    pendingMetrics: null,
    pendingNetworkState: null,
    pendingOsL7State: null,
    pendingKillChain: null,
    pendingDefense: null,
    dirtyPackets: false,
    dirtyRules: false,
    dirtyCatalog: false,
    dirtyAutoMitigation: false,
    dirtyAnalytics: false,
    lastDetectionDomRender: 0,
    detectionThrottleTimer: null,
    rafScheduled: false,
    packetsThisSecond: 0,
    coalescedBursts: 0,
    currentFps: 60,
    frameCount: 0,
    lastFpsCheck: performance.now(),
  },
  resetToastTimer: null,
};

// ==========================================
// 1. INITIALIZATION & SOCKET.IO SETUP
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
  updateDefenseUI(null);
  updateNetworkStateUI(state.networkState);
  updateOsL7StateUI(state.osL7State);
  updateKillChainUI(state.killChain);
  initSocket();
  initCanvas();
  initEventListeners();
  startReverseShellBeaconLoop();
  startFpsAndThroughputMonitor();
  startAnalyticsTimelineTicker();
  renderAnalyticsDashboard();
  renderCorrelationIncidents();
  loadEdgeCasesCatalog(false);
});

function initSocket() {
  const socketUrl = window.location.origin;
  state.socket = io(socketUrl, {
    transports: ['websocket', 'polling'],
  });

  const led = document.getElementById('socket-led');
  const statusText = document.getElementById('socket-status-text');

  state.socket.on('connect', () => {
    led.className = 'pulse-led connected';
    statusText.textContent = `CONNECTED :${window.location.port || '4000'}`;
    startRttHeartbeat();
  });

  state.socket.on('disconnect', () => {
    led.className = 'pulse-led disconnected';
    statusText.textContent = 'DISCONNECTED';
    updateDefenseUI(null);
    document.getElementById('rtt-value').textContent = '-- ms';
  });

  // Nhận trạng thái ban đầu và lịch sử khi vừa tải trang
  state.socket.on('INITIAL_STATE', (data) => {
    updateDefenseUI(data.defense_l3_state, data.defense_layers, data.current_state);
    // Cập nhật nodes & auto_mitigation TRƯỚC khi map attackEvents để trạng thái blocklist/shield khớp 100% sau F5
    if (data.nodes) {
      applyNodesToTopology(data.nodes);
    }
    if (data.auto_mitigation) {
      updateAutoMitigationUI(data.auto_mitigation);
    }
    state.attackEvents = (Array.isArray(data.attack_events) ? data.attack_events : []).filter(
      isVisibleAttackEvent,
    );
    const baseLogs = (Array.isArray(data.history) ? data.history : []).filter((l) =>
      isVisibleAttackTag(l && l.attack_tag),
    );
    const mappedAttackLogs = state.attackEvents
      .map((ev) => attackEventToTelemetryLog(ev))
      .filter(Boolean);
    state.logs = [...baseLogs, ...mappedAttackLogs]
      .sort((a, b) => parseTimestampMs(a.timestamp) - parseTimestampMs(b.timestamp))
      .slice(-state.maxLogs);
    renderTable();
    updateBufferCount();
    renderAttackEvents();
    if (data.lan_config) {
      applyLanConfigUpdate({
        lan_config: data.lan_config,
        nodes: data.nodes,
        detected_monitor_ips: data.detected_monitor_ips,
      });
    }
    if (data.lan_heartbeat) {
      updateLanHeartbeatUI(data.lan_heartbeat);
    }
    if (data.metrics) {
      updateMetricsUI(data.metrics);
    }
    if (data.network_state) {
      updateNetworkStateUI(data.network_state, data.metrics);
    }
    if (data.os_l7_state) {
      updateOsL7StateUI(data.os_l7_state);
    }
    if (data.detection_snapshot) {
      applyDetectionSnapshot(data.detection_snapshot);
    }
    if (data.kill_chain) {
      updateKillChainUI(data.kill_chain);
    }
    if (data.mix_campaign) {
      updateMixCampaignUI(data.mix_campaign);
    }
    if (Array.isArray(data.incidents) || data.correlation_summary) {
      updateCorrelationUI(data.incidents, data.correlation_summary);
    }
    renderAnalyticsDashboard();
  });

  // MIX-04: Nhận cập nhật trạng thái chiến dịch Mix (Concurrent / Rotation)
  state.socket.on('MIX_CAMPAIGN_UPDATE', (payload) => {
    if (payload && payload.mix_campaign) {
      updateMixCampaignUI(payload.mix_campaign);
    }
  });

  // CORR-04: Nhận cập nhật sự cố phối hợp đa lớp
  state.socket.on('CORRELATION_UPDATE', (payload) => {
    if (payload) {
      updateCorrelationUI(payload.incidents, payload.summary);
    }
  });

  // Nhận cập nhật cấu hình động & Heartbeat 3 máy LAN thật (F1-T1)
  state.socket.on('LAN_CONFIG_UPDATE', (payload) => {
    applyLanConfigUpdate(payload);
  });

  state.socket.on('LAN_HEARTBEAT_UPDATE', (snapshot) => {
    updateLanHeartbeatUI(snapshot);
  });

  // F2-T1: Nhận luồng gói tin thật (Live Packet Inspector) & Rule Alerts thời gian thực
  state.socket.on('PACKET_CAPTURE_UPDATE', (payload) => {
    handlePacketCaptureUpdate(payload);
  });

  state.socket.on('RULE_HIT_UPDATE', (payload) => {
    handleRuleHitUpdate(payload);
  });

  state.socket.on('RULES_CATALOG_UPDATE', (payload) => {
    if (payload && Array.isArray(payload.rules)) {
      state.detectionRules = payload.rules;
    }
    if (payload && payload.rule_stats) {
      state.ruleStats = payload.rule_stats;
    }
    state.perf.dirtyCatalog = true;
    schedulePerfFlush();
  });

  // F3-T1: Nhận cập nhật công tắc Auto-Mitigation & bảng Active IP Blocklist (cập nhật ngay cả khi tab đang ở nền)
  state.socket.on('AUTO_MITIGATION_UPDATE', (payload) => {
    if (payload && payload.auto_mitigation) {
      updateAutoMitigationUI(payload.auto_mitigation);
    }
  });

  // Nhận bản tin Telemetry thời gian thực từ Target App (W6-T1: Gom nhóm sự kiện rAF Throttling chống đơ trình duyệt)
  state.socket.on('GOD_VIEW_UPDATE', (payload) => {
    enqueueTelemetryUpdate(payload);
  });

  // Nhận cập nhật trạng thái mạng L2/L4 trực tiếp (ARP, MitM, SYN)
  state.socket.on('NETWORK_STATE_UPDATE', (payload) => {
    if (payload.metrics) state.perf.pendingMetrics = payload.metrics;
    if (payload.network_state) state.perf.pendingNetworkState = payload.network_state;
    schedulePerfFlush();
  });

  // Nhận cập nhật trạng thái HĐH & Tầng L7 trực tiếp (W4-T1: pstree, reverse shell, lsof, SQLi/Brute-force)
  state.socket.on('OS_L7_STATE_UPDATE', (payload) => {
    if (payload.metrics) state.perf.pendingMetrics = payload.metrics;
    if (payload.os_l7_state) state.perf.pendingOsL7State = payload.os_l7_state;
    schedulePerfFlush();
  });

  // Nhận cập nhật tiến trình Kill Chain 5 giai đoạn (W6-ALL)
  state.socket.on('KILL_CHAIN_UPDATE', (payload) => {
    if (payload && payload.kill_chain) {
      updateKillChainUI(payload.kill_chain);
    }
    if (payload && payload.defense_layers) {
      updateDefenseUI(payload.defense_layers.l3_app, payload.defense_layers);
    }
  });

  // Nhận sự kiện đồng bộ khi khiên phòng thủ thay đổi (W5-T1: L1, L2, L3)
  state.socket.on('DEFENSE_TOGGLED', (payload) => {
    updateDefenseUI(payload.defense_l3_state, payload.defense_layers, payload.current_state);
  });

  // MIX-05: Đưa ATTACK_EVENT vào hàng đợi rAF batching thay vì thao tác DOM trực tiếp trên từng sự kiện
  state.socket.on('ATTACK_EVENT', (event) => {
    if (!isVisibleAttackEvent(event)) return;
    state.perf.incomingAttackEventQueue.push(event);
    if (state.perf.incomingAttackEventQueue.length > 300) {
      state.perf.incomingAttackEventQueue = state.perf.incomingAttackEventQueue.slice(-300);
    }
    state.perf.packetsThisSecond += 1;
    schedulePerfFlush();
  });
  state.socket.on('DEFENSE_ERROR', payload => {
    document.getElementById('defense-error').textContent = payload.message;
  });

  // Nhận sự kiện xóa rỗng bộ đệm & 1-Touch Lab Reset (W6-T1)
  state.socket.on('GOD_VIEW_RESET', (payload) => {
    state.logs = [];
    state.attackEvents = [];
    state.synPeak = 0;
    state.synPpsPeak = 0;
    state.bruteForceCounter = 0;
    state.perf.incomingLogQueue = [];
    state.perf.incomingAttackEventQueue = [];
    state.perf.pendingMetrics = null;
    state.perf.pendingNetworkState = null;
    state.perf.pendingOsL7State = null;
    state.perf.pendingKillChain = null;
    state.perf.pendingDefense = null;
    state.perf.dirtyPackets = false;
    state.perf.dirtyRules = false;
    state.perf.dirtyCatalog = false;
    state.perf.dirtyAutoMitigation = false;
    state.perf.dirtyAnalytics = false;
    if (state.perf.detectionThrottleTimer) {
      clearTimeout(state.perf.detectionThrottleTimer);
      state.perf.detectionThrottleTimer = null;
    }
    if (state.warningTimer) {
      clearTimeout(state.warningTimer);
      state.warningTimer = null;
    }
    if (state.warningFlushTimer) {
      clearTimeout(state.warningFlushTimer);
      state.warningFlushTimer = null;
    }
    state.warningCount = 0;
    state.warningLastRenderAt = 0;
    state.warningLastTag = '';
    state.warningLastLog = null;
    if (state.hackerAlertTimer) {
      clearTimeout(state.hackerAlertTimer);
      state.hackerAlertTimer = null;
    }
    if (state.serverAlertTimer) {
      clearTimeout(state.serverAlertTimer);
      state.serverAlertTimer = null;
    }
    if (state.correlation.feedbackTimer) {
      clearTimeout(state.correlation.feedbackTimer);
      state.correlation.feedbackTimer = null;
    }
    const corrFb = document.getElementById('corr-feedback');
    if (corrFb) corrFb.classList.add('hidden');
    const warnBanner = document.getElementById('warning-banner');
    if (warnBanner) warnBanner.classList.add('hidden');
    ['node-client', 'node-server', 'node-hacker'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.classList.remove('compromised', 'mitm-active');
    });
    state.analytics.timeline = createEmptyAnalyticsTimeline(30);
    state.analytics.currentSecondAttack = 0;
    state.analytics.currentSecondBlocked = 0;

    if (payload && payload.metrics) updateMetricsUI(payload.metrics);
    if (payload && payload.network_state) updateNetworkStateUI(payload.network_state, payload.metrics);
    if (payload && payload.os_l7_state) updateOsL7StateUI(payload.os_l7_state);
    if (payload && payload.defense_layers) {
      updateDefenseUI(payload.defense_l3_state, payload.defense_layers);
    }
    if (payload && payload.detection_snapshot) {
      applyDetectionSnapshot(payload.detection_snapshot);
    }
    if (payload && payload.kill_chain) updateKillChainUI(payload.kill_chain);
    if (payload && payload.auto_mitigation) {
      updateAutoMitigationUI(payload.auto_mitigation);
    }
    updateMixCampaignUI(payload && payload.mix_campaign ? payload.mix_campaign : { state: 'IDLE' });
    updateCorrelationUI(
      payload && Array.isArray(payload.incidents) ? payload.incidents : [],
      payload && payload.correlation_summary ? payload.correlation_summary : null,
    );
    if (payload && payload.reset_summary) {
      showResetToastBanner(payload.reset_summary, payload.message);
    }
    renderAttackEvents();
    renderTable();
    updateBufferCount();
    clearParticles();
    renderAnalyticsDashboard();
    if (state.edgeCases.loaded) {
      loadEdgeCasesCatalog(true);
    }
  });

  // Xử lý đo độ trễ RTT
  state.socket.on('pong_rtt', (data) => {
    const rtt = Date.now() - data.client_time;
    state.rttLatency = rtt;
    document.getElementById('rtt-value').textContent = `${rtt} ms`;
  });
}

function startRttHeartbeat() {
  if (state.rttInterval) {
    clearInterval(state.rttInterval);
    state.rttInterval = null;
  }
  state.rttInterval = setInterval(() => {
    if (state.socket && state.socket.connected) {
      state.socket.emit('ping_rtt', { client_time: Date.now() });
    }
  }, 2500);
}

// ==========================================
// 2. INCOMING TELEMETRY, rAF BATCH THROTTLING (W6-T1) & ALERT HANDLING
// ==========================================
const MAX_ACTIVE_PARTICLES = 180;
const MAX_SPARKS = 90;
const MAX_FLOATING_LABELS = 18;
const MAX_PARTICLE_SPAWNS_PER_FRAME = 10;

function enqueueTelemetryUpdate(payload) {
  if (!payload) return;
  const { log, metrics, network_state, os_l7_state, kill_chain, defense_l3_state, defense_layers } = payload;

  if (log && isVisibleAttackTag(log.attack_tag)) {
    state.perf.incomingLogQueue.push(log);
    // Giới hạn hàng đợi khi tab ở nền (rAF bị tạm dừng) để tránh phình RAM & treo UI khi quay lại tab
    if (state.perf.incomingLogQueue.length > state.maxLogs) {
      state.perf.incomingLogQueue = state.perf.incomingLogQueue.slice(-state.maxLogs);
    }
    state.perf.packetsThisSecond += 1;
  }
  if (metrics) state.perf.pendingMetrics = metrics;
  if (network_state) state.perf.pendingNetworkState = network_state;
  if (os_l7_state) state.perf.pendingOsL7State = os_l7_state;
  if (kill_chain) state.perf.pendingKillChain = kill_chain;
  if (defense_layers || defense_l3_state !== undefined) {
    state.perf.pendingDefense = { defense_l3_state, defense_layers };
  }

  schedulePerfFlush();
}

function schedulePerfFlush() {
  if (state.perf.rafScheduled) return;
  state.perf.rafScheduled = true;
  requestAnimationFrame(flushPerfFrame);
}

function flushPerfFrame() {
  state.perf.rafScheduled = false;

  // 1. Cập nhật các bảng trạng thái tổng hợp 1 lần duy nhất mỗi frame
  const latestMetrics = state.perf.pendingMetrics;
  state.perf.pendingMetrics = null;

  if (state.perf.pendingNetworkState) {
    const net = state.perf.pendingNetworkState;
    state.perf.pendingNetworkState = null;
    updateNetworkStateUI(net, latestMetrics);
  }
  if (state.perf.pendingOsL7State) {
    const osState = state.perf.pendingOsL7State;
    state.perf.pendingOsL7State = null;
    updateOsL7StateUI(osState);
  }
  if (state.perf.pendingKillChain) {
    const kc = state.perf.pendingKillChain;
    state.perf.pendingKillChain = null;
    updateKillChainUI(kc);
  }
  if (latestMetrics) {
    updateMetricsUI(latestMetrics);
  }
  if (state.perf.pendingDefense) {
    const def = state.perf.pendingDefense;
    state.perf.pendingDefense = null;
    updateDefenseUI(def.defense_l3_state, def.defense_layers);
  }
  if (state.perf.dirtyAutoMitigation) {
    state.perf.dirtyAutoMitigation = false;
    updateAutoMitigationUI(state.autoMitigation);
  }

  // F4-T1: Throttle cập nhật DOM của Packet Inspector & Rule Alerts ở chu kỳ >= 120ms để giữ mượt 60 FPS
  if (state.perf.dirtyPackets || state.perf.dirtyRules || state.perf.dirtyCatalog) {
    const nowPerf = performance.now();
    renderDetectionKpis();
    state.perf.dirtyAnalytics = true;
    const activeWs = document.body.getAttribute('data-active-workspace');
    const isPacketsVisible = activeWs === 'packets' || activeWs === 'all';
    if (isPacketsVisible && nowPerf - state.perf.lastDetectionDomRender >= 120) {
      state.perf.lastDetectionDomRender = nowPerf;
      if (state.perf.dirtyPackets) {
        state.perf.dirtyPackets = false;
        renderLivePacketInspector();
      }
      if (state.perf.dirtyRules) {
        state.perf.dirtyRules = false;
        renderRuleAlertsFeed();
        state.perf.dirtyCatalog = true;
      }
      if (state.perf.dirtyCatalog) {
        state.perf.dirtyCatalog = false;
        renderRulesCatalogTable();
      }
    } else if (isPacketsVisible && !state.perf.detectionThrottleTimer) {
      // Dùng 1 timer duy nhất thay vì tạo chồng nhiều setTimeout
      state.perf.detectionThrottleTimer = setTimeout(() => {
        state.perf.detectionThrottleTimer = null;
        schedulePerfFlush();
      }, 125);
    }
  }

  if (state.perf.dirtyAnalytics) {
    state.perf.dirtyAnalytics = false;
    renderAnalyticsDashboard();
    updateKillChainUI(state.killChain);
  }

  // 2. Gom nhóm (Batching) toàn bộ bản tin HTTP/Attack log & ATTACK_EVENT đến trong cùng 1 frame
  const logBatch = state.perf.incomingLogQueue;
  state.perf.incomingLogQueue = [];

  const attackEventBatch = state.perf.incomingAttackEventQueue;
  state.perf.incomingAttackEventQueue = [];

  if (logBatch.length === 0 && attackEventBatch.length === 0) return;

  if (logBatch.length + attackEventBatch.length > 1) {
    state.perf.coalescedBursts += 1;
  }

  let latestAttackLog = null;
  let batchAttackCount = 0;
  let particleBudgetRemaining = MAX_PARTICLE_SPAWNS_PER_FRAME;
  const rowsToAppend = [];

  // 2a. Xử lý batch Telemetry HTTP/Attack logs (MIX-05: chia đều ngân sách hạt nếu có cả attackEventBatch)
  if (logBatch.length > 0) {
    const logParticleBudget =
      attackEventBatch.length > 0
        ? Math.ceil(MAX_PARTICLE_SPAWNS_PER_FRAME / 2)
        : particleBudgetRemaining;
    let logParticlesSpawned = 0;
    const particleStride = Math.max(1, Math.ceil(logBatch.length / Math.max(1, logParticleBudget)));
    for (let i = 0; i < logBatch.length; i++) {
      const log = logBatch[i];
      state.logs.push(log);
      rowsToAppend.push(log);
      if (
        logParticlesSpawned < logParticleBudget &&
        particleBudgetRemaining > 0 &&
        (i % particleStride === 0 || i === logBatch.length - 1)
      ) {
        spawnPacketParticles(log);
        logParticlesSpawned += 1;
        particleBudgetRemaining -= 1;
      }
      const isAttack = Boolean(log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'));
      if (isAttack) {
        latestAttackLog = log;
        batchAttackCount += 1;
      }
    }
  }

  // 2b. MIX-05: Xử lý batch ATTACK_EVENT (dedupe event_id, renderAttackEvents 1 lần, append table batch 1 lần)
  if (attackEventBatch.length > 0) {
    const existingEventIds = new Set(state.attackEvents.map((item) => item.event_id));
    const existingLogIds = new Set(state.logs.map((item) => item && item.id).filter(Boolean));
    const scenarioTagMap = {
      S1: 'SSH_CHAIN',
      S2: 'SYN_FLOOD',
      S3: 'FD_EXHAUSTION',
      S5: 'ARP_SPOOF',
      SQLI: 'SQL_INJECTION',
      HEAVY_DOS: 'HEAVY_DOS',
    };
    const particleCandidates = [];
    let hasNewAttackEvents = false;

    for (let i = 0; i < attackEventBatch.length; i++) {
      const event = attackEventBatch[i];
      if (!event || !isVisibleAttackEvent(event)) continue;
      if (event.event_id && !existingEventIds.has(event.event_id)) {
        existingEventIds.add(event.event_id);
        state.attackEvents.push(event);
        hasNewAttackEvents = true;
      }

      const mappedLog = attackEventToTelemetryLog(event);
      if (mappedLog && (!mappedLog.id || !existingLogIds.has(mappedLog.id))) {
        if (mappedLog.id) existingLogIds.add(mappedLog.id);
        state.logs.push(mappedLog);
        rowsToAppend.push(mappedLog);
        latestAttackLog = mappedLog;
        batchAttackCount += 1;
      }

      const p = (event && event.payload) || {};
      // Không bắn hạt animation ở bước 'result' (báo cáo kết thúc phiên từ Attacker -> God-View)
      // để tránh tạo hiệu ứng đợt tấn công thứ 2 giả sau khi S3 đã đóng FD và hoàn tất.
      if (p.state === 'RUNNING' || p.type === 'progress') {
        const mappedTag = scenarioTagMap[event.scenario] || 'ATTACK';
        particleCandidates.push({
          is_suspicious: true,
          attack_tag: mappedTag,
          status_code: mappedLog
            ? mappedLog.status_code
            : p.result && p.result.outcome === 'BLOCKED'
              ? 403
              : 200,
          client_ip: event.source_ip || state.nodes.attacker || '--.--.--.--',
          endpoint: `[ATTACKER ${event.scenario}] ${p.stage || p.state || p.type || event.event_type}`,
        });
      }
    }

    if (hasNewAttackEvents) {
      if (state.attackEvents.length > 300) {
        state.attackEvents = state.attackEvents.slice(-300);
      }
      renderAttackEvents();
    }

    if (particleCandidates.length > 0 && particleBudgetRemaining > 0) {
      const attackParticleStride = Math.max(
        1,
        Math.ceil(particleCandidates.length / particleBudgetRemaining),
      );
      for (let i = 0; i < particleCandidates.length && particleBudgetRemaining > 0; i += attackParticleStride) {
        spawnPacketParticles(particleCandidates[i]);
        particleBudgetRemaining -= 1;
      }
    }
  }

  if (state.logs.length > state.maxLogs) {
    state.logs = state.logs.slice(-state.maxLogs);
  }

  if (rowsToAppend.length > 0) {
    updateBufferCount();
    appendTableRowBatch(rowsToAppend);
  }
  if (latestAttackLog) {
    triggerWarningBanner(latestAttackLog, batchAttackCount);
  }
}

const flushTelemetryQueue = flushPerfFrame;

function handleIncomingTelemetry(log) {
  enqueueTelemetryUpdate({ log });
}

function startFpsAndThroughputMonitor() {
  setInterval(() => {
    const badge = document.getElementById('fps-throttle-badge');
    if (!badge) return;
    const pps = state.perf.packetsThisSecond;
    state.perf.packetsThisSecond = 0;
    const fps = Math.min(60, Math.max(24, state.perf.currentFps || 60));
    if (pps > 15) {
      badge.textContent = `${fps} FPS · BATCHING (${pps} pkt/s)`;
      badge.style.color = '#D97706';
    } else {
      badge.textContent = `${fps} FPS · THROTTLED`;
      badge.style.color = '';
    }
  }, 1000);
}

function updateBufferCount() {
  document.getElementById('buffer-count-badge').textContent = `${state.logs.length} / ${state.maxLogs}`;
  document.getElementById('table-record-count').textContent = `${state.logs.length} entries`;
}

function triggerWarningBanner(log, increment = 1) {
  const banner = document.getElementById('warning-banner');
  const details = document.getElementById('warning-details');
  if (!banner || !details) return;

  const renderWarningText = (targetLog) => {
    const targetTag = (targetLog && targetLog.attack_tag) || 'SUSPICIOUS_ACTIVITY';
    const countSuffix = state.warningCount > 1 ? ` (×${state.warningCount})` : '';
    const ep = truncate(String((targetLog && targetLog.endpoint) || ''), 28);
    details.textContent = `[${targetTag}] ${targetLog.client_ip} -> ${ep} [${targetLog.status_code}]${countSuffix}`;
    state.warningLastRenderAt = Date.now();
    state.warningLastTag = targetTag;
  };

  const now = Date.now();
  const tag = log.attack_tag || 'SUSPICIOUS_ACTIVITY';
  const wasHidden = banner.classList.contains('hidden');
  const inc = Math.max(1, Number(increment) || 1);
  state.warningCount = wasHidden ? inc : (state.warningCount || 0) + inc;
  state.warningLastLog = log;

  const elapsed = now - state.warningLastRenderAt;
  if (wasHidden || tag !== state.warningLastTag || elapsed >= 600) {
    if (state.warningFlushTimer) {
      clearTimeout(state.warningFlushTimer);
      state.warningFlushTimer = null;
    }
    renderWarningText(log);
  } else if (!state.warningFlushTimer) {
    state.warningFlushTimer = setTimeout(() => {
      state.warningFlushTimer = null;
      if (!banner.classList.contains('hidden') && state.warningLastLog) {
        renderWarningText(state.warningLastLog);
      }
    }, Math.max(80, 600 - elapsed));
  }

  banner.classList.remove('hidden');

  if (state.warningTimer) clearTimeout(state.warningTimer);
  state.warningTimer = setTimeout(() => {
    banner.classList.add('hidden');
    if (state.warningFlushTimer) {
      clearTimeout(state.warningFlushTimer);
      state.warningFlushTimer = null;
    }
    state.warningCount = 0;
    state.warningLastTag = '';
    state.warningLastLog = null;
    state.warningTimer = null;
  }, 2000);
}

// ==========================================
// 3. W5-T1: 3-LAYER DEFENSE SHIELD & SYSTEM METRICS
// ==========================================
function updateDefenseUI(isL3Active, defenseLayers, currentState) {
  if (defenseLayers && typeof defenseLayers === 'object') {
    if (typeof defenseLayers.l1_network === 'boolean') state.defenseL1Active = defenseLayers.l1_network;
    if (typeof defenseLayers.l2_os === 'boolean') state.defenseL2Active = defenseLayers.l2_os;
    if (defenseLayers.l3_app !== undefined) state.defenseL3Active = defenseLayers.l3_app;
    if (defenseLayers.l3_subflags && typeof defenseLayers.l3_subflags === 'object') {
      state.defenseL3Subflags = { ...state.defenseL3Subflags, ...defenseLayers.l3_subflags };
    }
  }
  if (isL3Active !== undefined) {
    state.defenseL3Active = isL3Active;
  }
  if (currentState && typeof currentState === 'object') {
    state.defenseL3Subflags = {
      anti_sqli: Boolean(currentState.anti_sqli),
      rate_limit: Boolean(currentState.rate_limit),
      input_sanitization: Boolean(currentState.input_sanitization),
    };
  } else if (typeof state.defenseL3Active === 'boolean' && (!defenseLayers || !defenseLayers.l3_subflags)) {
    state.defenseL3Subflags = {
      anti_sqli: state.defenseL3Active,
      rate_limit: state.defenseL3Active,
      input_sanitization: state.defenseL3Active,
    };
  }

  // 1. Update Layer 1 (Network Shield) UI
  const l1Pill = document.getElementById('defense-l1-pill');
  const l1Btn = document.getElementById('btn-toggle-defense-l1');
  const l1BtnText = document.getElementById('defense-l1-btn-text');
  const l1Row = document.getElementById('shield-row-l1');
  const l1Aura = document.getElementById('shield-aura-l1');
  const l1Badge = document.getElementById('shield-l1-badge');

  if (state.defenseL1Active) {
    purgeMitmParticles();
    if (l1Pill) { l1Pill.innerHTML = uiIcon('shield-check', 12); l1Pill.title = 'L1 Status: ACTIVE'; l1Pill.className = 'pill-active pe-st-icon'; }
    if (l1Btn) { l1Btn.classList.add('active'); l1Btn.title = 'Disable L1 Network Shield'; }
    if (l1BtnText) l1BtnText.innerHTML = uiIcon('power', 13);
    if (l1Row) l1Row.classList.add('layer-active');
    if (l1Aura) l1Aura.classList.remove('inactive');
    if (l1Badge) { l1Badge.textContent = 'L1 NET: ON'; l1Badge.className = 'badge badge-shield'; }
  } else {
    if (l1Pill) { l1Pill.innerHTML = uiIcon('shield-off', 12); l1Pill.title = 'L1 Status: BYPASSED'; l1Pill.className = 'pill-inactive pe-st-icon'; }
    if (l1Btn) { l1Btn.classList.remove('active'); l1Btn.title = 'Enable L1 Network Shield'; }
    if (l1BtnText) l1BtnText.innerHTML = uiIcon('power', 13);
    if (l1Row) l1Row.classList.remove('layer-active');
    if (l1Aura) l1Aura.classList.add('inactive');
    if (l1Badge) { l1Badge.textContent = 'L1 NET: OFF'; l1Badge.className = 'badge badge-shield inactive'; }
  }

  // 2. Update Layer 2 (OS & Kernel Shield) UI
  const l2Pill = document.getElementById('defense-l2-pill');
  const l2Btn = document.getElementById('btn-toggle-defense-l2');
  const l2BtnText = document.getElementById('defense-l2-btn-text');
  const l2Row = document.getElementById('shield-row-l2');
  const l2Aura = document.getElementById('shield-aura-l2');
  const l2Badge = document.getElementById('shield-l2-badge');

  if (state.defenseL2Active) {
    purgeReverseShellParticles();
    if (l2Pill) { l2Pill.innerHTML = uiIcon('shield-check', 12); l2Pill.title = 'L2 Status: ACTIVE'; l2Pill.className = 'pill-active pe-st-icon'; }
    if (l2Btn) { l2Btn.classList.add('active'); l2Btn.title = 'Disable L2 OS Kernel Shield'; }
    if (l2BtnText) l2BtnText.innerHTML = uiIcon('power', 13);
    if (l2Row) l2Row.classList.add('layer-active');
    if (l2Aura) l2Aura.classList.remove('inactive');
    if (l2Badge) { l2Badge.textContent = 'L2 OS: ON'; l2Badge.className = 'badge badge-shield'; }
  } else {
    if (l2Pill) { l2Pill.innerHTML = uiIcon('shield-off', 12); l2Pill.title = 'L2 Status: BYPASSED'; l2Pill.className = 'pill-inactive pe-st-icon'; }
    if (l2Btn) { l2Btn.classList.remove('active'); l2Btn.title = 'Enable L2 OS Kernel Shield'; }
    if (l2BtnText) l2BtnText.innerHTML = uiIcon('power', 13);
    if (l2Row) l2Row.classList.remove('layer-active');
    if (l2Aura) l2Aura.classList.add('inactive');
    if (l2Badge) { l2Badge.textContent = 'L2 OS: OFF'; l2Badge.className = 'badge badge-shield inactive'; }
  }

  // 3. Update Layer 3 (Application Shield L7) UI
  const l3Pill = document.getElementById('defense-l3-pill');
  const btn = document.getElementById('btn-toggle-defense');
  const l3Row = document.getElementById('shield-row-l3');
  const shieldAura = document.getElementById('shield-aura');
  const shieldBadge = document.getElementById('shield-badge-indicator');
  const btnText = document.getElementById('defense-btn-text');

  const l3AnySubActive = Boolean(
    state.defenseL3Active ||
      (typeof state.defenseL3Active === 'boolean' &&
        (state.defenseL3Subflags.anti_sqli ||
          state.defenseL3Subflags.rate_limit ||
          state.defenseL3Subflags.input_sanitization)),
  );

  if (typeof state.defenseL3Active !== 'boolean') {
    if (l3Pill) { l3Pill.innerHTML = uiIcon('circle-dashed', 12); l3Pill.title = 'L3 Status: UNKNOWN'; l3Pill.className = 'pill-inactive pe-st-icon'; }
    if (btn) { btn.classList.remove('active'); btn.title = 'Check L3 App Shield state'; }
    if (btnText) btnText.innerHTML = uiIcon('refresh-cw', 13);
    if (l3Row) l3Row.classList.remove('layer-active');
    if (shieldAura) shieldAura.classList.add('inactive');
    if (shieldBadge) {
      shieldBadge.textContent = 'L3 APP: UNKNOWN';
      shieldBadge.className = 'badge badge-shield inactive';
    }
  } else {
    document.getElementById('defense-error').textContent = '';
    if (state.defenseL3Active) {
      if (l3Pill) { l3Pill.innerHTML = uiIcon('shield-check', 12); l3Pill.title = 'L3 Status: ACTIVE'; l3Pill.className = 'pill-active pe-st-icon'; }
      if (btn) { btn.classList.add('active'); btn.title = 'Disable L3 App Shield'; }
      if (btnText) btnText.innerHTML = uiIcon('power', 13);
      if (l3Row) l3Row.classList.add('layer-active');
      if (shieldAura) shieldAura.classList.remove('inactive');
      if (shieldBadge) {
        shieldBadge.textContent = 'L3 APP: ON';
        shieldBadge.className = 'badge badge-shield';
      }
    } else if (l3AnySubActive) {
      if (l3Pill) { l3Pill.innerHTML = uiIcon('shield-alert', 12); l3Pill.title = 'L3 Status: PARTIAL'; l3Pill.className = 'pill-active pe-st-icon'; }
      if (btn) { btn.classList.add('active'); btn.title = 'Enable all L3 sub-flags'; }
      if (btnText) btnText.innerHTML = uiIcon('power', 13);
      if (l3Row) l3Row.classList.add('layer-active');
      if (shieldAura) shieldAura.classList.remove('inactive');
      if (shieldBadge) {
        shieldBadge.textContent = 'L3 APP: PARTIAL';
        shieldBadge.className = 'badge badge-shield';
      }
    } else {
      if (l3Pill) { l3Pill.innerHTML = uiIcon('shield-off', 12); l3Pill.title = 'L3 Status: BYPASSED'; l3Pill.className = 'pill-inactive pe-st-icon'; }
      if (btn) { btn.classList.remove('active'); btn.title = 'Enable L3 App Shield'; }
      if (btnText) btnText.innerHTML = uiIcon('power', 13);
      if (l3Row) l3Row.classList.remove('layer-active');
      if (shieldAura) shieldAura.classList.add('inactive');
      if (shieldBadge) {
        shieldBadge.textContent = 'L3 APP: OFF';
        shieldBadge.className = 'badge badge-shield inactive';
      }
    }
  }

  // 4. Update L3 Sub-flag chips
  const sqliChip = document.getElementById('btn-subflag-sqli');
  const sqliVal = document.getElementById('subflag-sqli-val');
  const rlChip = document.getElementById('btn-subflag-ratelimit');
  const rlVal = document.getElementById('subflag-ratelimit-val');
  const sanChip = document.getElementById('btn-subflag-sanitize');
  const sanVal = document.getElementById('subflag-sanitize-val');

  const sqliOn = typeof state.defenseL3Active === 'boolean' && (state.defenseL3Active || state.defenseL3Subflags.anti_sqli);
  const rlOn = typeof state.defenseL3Active === 'boolean' && (state.defenseL3Active || state.defenseL3Subflags.rate_limit);
  const sanOn = typeof state.defenseL3Active === 'boolean' && (state.defenseL3Active || state.defenseL3Subflags.input_sanitization);

  if (sqliChip) sqliChip.classList.toggle('subflag-on', sqliOn);
  if (sqliVal) sqliVal.textContent = sqliOn ? 'ON' : 'OFF';
  if (rlChip) rlChip.classList.toggle('subflag-on', rlOn);
  if (rlVal) rlVal.textContent = rlOn ? 'ON' : 'OFF';
  if (sanChip) sanChip.classList.toggle('subflag-on', sanOn);
  if (sanVal) sanVal.textContent = sanOn ? 'ON' : 'OFF';

  // 5. Update Master Funnel Summary Pill & Badge
  const activeCount =
    (state.defenseL1Active ? 1 : 0) +
    (state.defenseL2Active ? 1 : 0) +
    (l3AnySubActive ? 1 : 0);
  const masterPill = document.getElementById('defense-state-pill');
  const funnelBadge = document.getElementById('funnel-active-count');
  if (funnelBadge) {
    funnelBadge.textContent = `${activeCount} / 3 SHIELDS`;
    funnelBadge.className = activeCount > 0 ? 'badge badge-shield' : 'badge badge-shield inactive';
  }
  if (masterPill) {
    if (activeCount === 3) {
      masterPill.textContent = 'FULL 3-LAYER';
      masterPill.className = 'pill-active';
    } else if (activeCount > 0) {
      masterPill.textContent = `${activeCount}/3 ACTIVE`;
      masterPill.className = 'pill-active';
    } else {
      masterPill.textContent = typeof state.defenseL3Active === 'boolean' ? 'BYPASSED' : 'UNKNOWN';
      masterPill.className = 'pill-inactive';
    }
  }
}

function updateMetricsUI(metrics) {
  if (!metrics || typeof metrics !== 'object') return;
  const est = Number(metrics.established) || 0;
  const syn = Number(metrics.syn_recv) || 0;
  const tw = Number(metrics.time_wait) || 0;

  const estEl = document.getElementById('metric-established');
  const synEl = document.getElementById('metric-syn-recv');
  const twEl = document.getElementById('metric-time-wait');
  const estFill = document.getElementById('meter-established-fill');
  const synFill = document.getElementById('meter-syn-recv-fill');
  const twFill = document.getElementById('meter-time-wait-fill');
  const box = document.getElementById('sockets-box');

  if (estEl) estEl.textContent = String(est);
  if (synEl) synEl.textContent = String(syn);
  if (twEl) twEl.textContent = String(tw);

  if (estFill) estFill.style.width = `${Math.min(100, Math.max(est > 0 ? 4 : 0, (est / Math.max(40, est)) * 100))}%`;
  if (synFill) synFill.style.width = `${Math.min(100, Math.max(syn > 0 ? 4 : 0, (syn / Math.max(100, syn)) * 100))}%`;
  if (twFill) twFill.style.width = `${Math.min(100, Math.max(tw > 0 ? 4 : 0, (tw / Math.max(80, tw)) * 100))}%`;
  if (box && metrics.source) {
    box.title = `TCP socket telemetry (${metrics.source}${metrics.last_updated ? ' · ' + metrics.last_updated : ''})`;
  }

  if (syn > state.synPeak) {
    state.synPeak = syn;
  }
  renderSynBarChart(state.networkState.syn_history, syn);
}

// ==========================================
// 3B. W3-T1: L2/L4 NETWORK ATTACK VISUALIZATION (ARP, MITM, SYN CHART)
// ==========================================
function updateNetworkStateUI(netState, metrics) {
  if (!netState) return;
  state.networkState = {
    ...state.networkState,
    ...netState,
  };

  const mitmBadge = document.getElementById('mitm-badge-indicator');
  const hackerNode = document.getElementById('node-hacker');
  const hackerStatus = document.getElementById('hacker-status');

  if (state.networkState.mitm_active && !state.defenseL1Active) {
    mitmBadge.classList.remove('hidden');
    hackerNode.classList.add('mitm-active');
    hackerStatus.textContent = 'MITM INTERCEPTING';
  } else {
    purgeMitmParticles();
    mitmBadge.classList.add('hidden');
    hackerNode.classList.remove('mitm-active');
    hackerStatus.textContent = formatAttackerStatusLabel();
  }

  renderArpCacheTable(state.networkState.arp_table, state.networkState.mitm_active);
  renderMitmSnifferWindow(state.networkState.sniffed_packets, state.networkState.mitm_active);
  const currentSyn = metrics && typeof metrics.syn_recv === 'number'
    ? metrics.syn_recv
    : (state.networkState.syn_history[state.networkState.syn_history.length - 1] || 0);
  if (currentSyn > state.synPeak) state.synPeak = currentSyn;
  renderSynBarChart(state.networkState.syn_history, currentSyn);
}

function renderArpCacheTable(arpTable, mitmActive) {
  const tbody = document.getElementById('arp-table-body');
  const card = document.getElementById('arp-cache-card');
  const badge = document.getElementById('arp-status-badge');
  const alertBox = document.getElementById('arp-poison-alert');
  const detailEl = document.getElementById('arp-poison-detail');
  if (!tbody) return;

  const spoofedEntries = Array.isArray(arpTable) ? arpTable.filter((e) => Boolean(e && e.spoofed)) : [];
  const hasSpoof = Boolean(mitmActive || spoofedEntries.length > 0);
  setInspectorDot('arp-cache-card', hasSpoof ? 'alert' : '');
  setInspectorDot('mitm-sniffer-card', mitmActive ? 'alert' : '');
  if (hasSpoof) {
    card.classList.add('card-alert-red');
    badge.className = 'badge badge-attack pe-pill-icon';
    badge.innerHTML = `${uiIcon('alert-triangle', 10)}<span>MAC SPOOFED</span>`;
    alertBox.classList.remove('hidden');
    if (detailEl) {
      const first = spoofedEntries[0];
      if (first) {
        const expectedPart = first.expected_mac && first.expected_mac !== first.mac
          ? ` (real: <code>${escapeHtml(first.expected_mac)}</code>)`
          : '';
        detailEl.innerHTML = `<code>${escapeHtml(first.ip || 'unknown')}</code> -> <code id="spoofed-mac-value">${escapeHtml(first.mac || 'unknown')}</code>${expectedPart}`;
      } else {
        detailEl.textContent = 'ARP MitM active';
      }
    }
  } else {
    card.classList.remove('card-alert-red');
    badge.className = 'badge badge-normal';
    badge.textContent = 'ARP: VERIFIED';
    alertBox.classList.add('hidden');
  }

  tbody.innerHTML = '';
  for (const entry of arpTable || []) {
    const tr = document.createElement('tr');
    if (entry.spoofed) tr.className = 'arp-row-spoofed';
    const expectedInfo = entry.spoofed && entry.expected_mac && entry.expected_mac !== entry.mac
      ? `<span class="mac-expected">Real: ${escapeHtml(entry.expected_mac)}</span>`
      : '';
    const statusBadge = entry.spoofed
      ? `<span class="badge badge-attack pe-pill-icon" title="MAC poisoned">${uiIcon('alert-triangle', 10)}<span>SPOOF</span></span>`
      : '<span class="badge badge-normal" title="Dynamic ARP verified">OK</span>';

    tr.innerHTML = `
      <td><strong>${escapeHtml(entry.role)}</strong><div class="arp-sub-ip">${escapeHtml(entry.ip)}</div></td>
      <td><code>${escapeHtml(entry.ip)}</code></td>
      <td class="mac-cell"><code>${escapeHtml(entry.mac)}</code>${expectedInfo}</td>
      <td>${escapeHtml(entry.iface || 'eth0')}</td>
      <td>${statusBadge}</td>
    `;
    tbody.appendChild(tr);
  }
}

function renderMitmSnifferWindow(packets, mitmActive) {
  const listEl = document.getElementById('mitm-sniffer-list');
  const countBadge = document.getElementById('sniffer-count-badge');
  const statusBadge = document.getElementById('sniffer-status-badge');
  if (!listEl) return;

  const list = Array.isArray(packets) ? packets : [];
  countBadge.textContent = `${list.length} captured`;

  if (mitmActive) {
    statusBadge.className = 'badge badge-attack pe-pill-icon';
    statusBadge.innerHTML = `${uiIcon('radio', 10)}<span>INTERCEPTING HTTP</span>`;
  } else {
    statusBadge.className = 'badge badge-shield inactive';
    statusBadge.textContent = 'STANDBY';
  }

  if (list.length === 0) {
    listEl.innerHTML = mitmActive
      ? '<div class="sniffer-empty">ARP MitM active · Listening for plaintext HTTP traffic…</div>'
      : '<div class="sniffer-empty">Standby · Waiting for ARP MitM</div>';
    return;
  }

  listEl.innerHTML = '';
  for (const pkt of list.slice(-15).reverse()) {
    const item = document.createElement('div');
    item.className = 'sniffer-entry';
    const timeStr = pkt.timestamp ? new Date(pkt.timestamp).toTimeString().split(' ')[0] : '--:--:--';
    item.innerHTML = `
      <div class="sniffer-entry-top">
        <span>[${escapeHtml(timeStr)}] ${escapeHtml(pkt.src_ip)} &rarr; [MITM] &rarr; ${escapeHtml(pkt.dst_ip)}</span>
        <span>${escapeHtml(pkt.method)} ${escapeHtml(pkt.endpoint)}</span>
      </div>
      <div class="sniffer-creds">
        ${uiIcon('key-round', 11)} USER: <code>${escapeHtml(pkt.username || 'N/A')}</code> | PASS: <code>${escapeHtml(pkt.password || 'N/A')}</code>
      </div>
      <div class="sniffer-token" title="${escapeHtml(pkt.token_preview || pkt.raw_preview)}">
        TOKEN: ${escapeHtml(pkt.token_preview || pkt.raw_preview)}
      </div>
    `;
    listEl.appendChild(item);
  }
}

function renderSynBarChart(history, currentVal) {
  const chartEl = document.getElementById('syn-bar-chart');
  const ppsEl = document.getElementById('syn-pps-current');
  const currentEl = document.getElementById('syn-chart-current');
  const peakEl = document.getElementById('syn-chart-peak');
  const badgeEl = document.getElementById('syn-backlog-badge');
  const cardEl = document.getElementById('syn-rst-card');
  const hintEl = document.getElementById('syn-metric-source-hint');
  if (!chartEl) return;

  const recvSeries = Array.isArray(history) && history.length > 0 ? history : Array(16).fill(0);
  const ppsSeries =
    Array.isArray(state.networkState.syn_pps_history) && state.networkState.syn_pps_history.length > 0
      ? state.networkState.syn_pps_history
      : Array(16).fill(0);
  const latestRecv = typeof currentVal === 'number' ? currentVal : (recvSeries[recvSeries.length - 1] || 0);
  const latestPps = typeof state.networkState.syn_pps === 'number'
    ? state.networkState.syn_pps
    : (ppsSeries[ppsSeries.length - 1] || 0);
  const droppedTotal = typeof state.networkState.syn_dropped_total === 'number'
    ? state.networkState.syn_dropped_total
    : 0;

  const peakRecv = Math.max(state.synPeak, latestRecv, ...recvSeries.map((v) => (typeof v === 'number' ? v : 0)));
  const peakPps = Math.max(state.synPpsPeak, latestPps, ...ppsSeries.map((v) => (typeof v === 'number' ? v : 0)));
  state.synPeak = peakRecv;
  state.synPpsPeak = peakPps;

  // Ưu tiên vẽ chuỗi tốc độ SYN/s thật từ PCAP khi có lưu lượng bắt được; nếu không thì vẽ SYN_RECV thật từ kernel
  const usePpsMode = latestPps > 0 || ppsSeries.some((v) => v > 0) || !(latestRecv > 0 || recvSeries.some((v) => v > 0));
  const series = usePpsMode ? ppsSeries : recvSeries;
  const latest = usePpsMode ? latestPps : latestRecv;
  const peakVal = usePpsMode ? peakPps : peakRecv;
  const warnThreshold = usePpsMode ? 15 : 20;
  const criticalThreshold = usePpsMode ? 40 : 80;

  if (ppsEl) ppsEl.textContent = String(latestPps);
  if (currentEl) currentEl.textContent = String(latestRecv);
  if (peakEl) peakEl.textContent = usePpsMode ? `${peakVal}/s` : String(peakVal);

  if (hintEl) {
    const droppedSummary = droppedTotal > 0 ? ` · Dropped: <code>${droppedTotal}</code>` : '';
    hintEl.innerHTML = `<code>SYN/s</code> (PCAP) · <code>SYN_RECV</code> (Host)${droppedSummary}`;
  }

  if (latest >= criticalThreshold) {
    setInspectorDot('syn-rst-card', 'alert');
    badgeEl.className = 'badge badge-attack pe-pill-icon';
    badgeEl.innerHTML = `${uiIcon('flame', 10)}<span>${usePpsMode ? `SYN FLOOD: ${latest}/s` : 'BACKLOG: FLOODED'}</span>`;
    cardEl.classList.add('card-alert-red');
  } else if (latest >= warnThreshold) {
    setInspectorDot('syn-rst-card', 'warn');
    badgeEl.className = 'badge badge-mitm pe-pill-icon';
    badgeEl.innerHTML = `${uiIcon('alert-triangle', 10)}<span>${usePpsMode ? `SYN RATE: ${latest}/s` : 'BACKLOG: ELEVATED'}</span>`;
    cardEl.classList.remove('card-alert-red');
  } else {
    setInspectorDot('syn-rst-card', '');
    badgeEl.className = 'badge badge-normal';
    badgeEl.textContent = 'BACKLOG: STABLE';
    cardEl.classList.remove('card-alert-red');
  }

  chartEl.innerHTML = '';
  const maxScale = usePpsMode ? Math.max(100, peakVal) : Math.max(250, peakVal);
  for (const val of series) {
    const col = document.createElement('div');
    col.className = 'syn-bar-col';

    const pct = Math.min(100, Math.max(4, Math.round((val / maxScale) * 100)));
    let colorClass = '';
    if (val >= criticalThreshold) colorClass = 'syn-critical';
    else if (val >= warnThreshold) colorClass = 'syn-warn';

    col.innerHTML = `
      <span class="syn-bar-val">${val > 0 ? val : ''}</span>
      <div class="syn-bar-fill ${colorClass}" style="height: ${pct}%;"></div>
    `;
    chartEl.appendChild(col);
  }
}

// ==========================================
// 3C. W4-T1: OS & APPLICATION L7 VISUALIZATION (PSTREE, REVERSE SHELL, LSOF FD GAUGE, SQLI/BRUTE-FORCE)
// ==========================================
function isSshChainSession(revShell) {
  return Boolean(
    revShell &&
      (revShell.kind === 'ssh_chain' ||
        (typeof revShell.shell_cmd === 'string' && revShell.shell_cmd.includes('ssh_chain'))),
  );
}

function updateOsL7StateUI(osState) {
  if (!osState) return;
  state.osL7State = {
    ...state.osL7State,
    ...osState,
  };

  const revShell = state.osL7State.reverse_shell || {};
  const revBadge = document.getElementById('revshell-badge-indicator');
  const serverNode = document.getElementById('node-server');
  const serverStatus = document.getElementById('server-status');

  if (revShell.active && !state.defenseL2Active) {
    const isSshChain = isSshChainSession(revShell);
    if (isSshChain) purgeReverseShellParticles();
    if (revBadge) revBadge.classList.remove('hidden');
    if (serverNode) serverNode.classList.add('compromised');
    if (serverStatus) {
      serverStatus.textContent = isSshChain
        ? `🔐 SSH CHAIN :${revShell.hacker_port || 22} ← ${revShell.hacker_ip || state.nodes.attacker}`
        : `🐚 REVERSE SHELL -> ${revShell.hacker_ip || state.nodes.attacker}:${revShell.hacker_port || 4444}`;
    }
  } else {
    purgeReverseShellParticles();
    if (revBadge) revBadge.classList.add('hidden');
    if (serverNode) serverNode.classList.remove('compromised');
    if (serverStatus) serverStatus.textContent = formatTargetOnlineLabel();
  }

  renderProcessTree(state.osL7State.pstree, revShell);
  renderFdGauge(state.osL7State.fd_metrics);
  renderL7AlertsTable(state.osL7State.l7_alerts, state.osL7State.l7_counters);
}

function renderProcessTree(pstree, revShell) {
  const container = document.getElementById('pstree-view');
  const card = document.getElementById('pstree-card');
  const statusBadge = document.getElementById('pstree-status-badge');
  const countBadge = document.getElementById('pstree-proc-count-badge');
  const alertBox = document.getElementById('revshell-alert-box');
  const titleEl = document.getElementById('revshell-alert-title');
  const cmdEl = document.getElementById('revshell-cmd-value');
  if (!container) return;

  const nodes = Array.isArray(pstree) ? pstree : [];
  const isSshChainActive = Boolean(revShell && revShell.active && isSshChainSession(revShell));
  let totalProcs = 0;
  let hasMalicious = Boolean(revShell && revShell.active);
  let hasSshChildSession = false;
  const detectedMalProcs = [];

  function buildTreeHtml(list, isRoot = false, parentName = '', inSshSubtree = false) {
    const ulClass = isRoot ? 'pstree-root' : 'pstree-branch';
    let html = `<ul class="${ulClass}">`;
    for (const proc of list) {
      totalProcs += 1;
      const procName = String(proc.name || '');
      const procCmd = typeof proc.cmd === 'string' ? proc.cmd : procName;
      const isShellProc =
        procName === '/bin/sh' ||
        procName === 'sh' ||
        procName === 'bash' ||
        procCmd.includes('/bin/sh');
      const isUnderSshd =
        inSshSubtree ||
        parentName === 'sshd' ||
        parentName.startsWith('sshd-');
      // Shell sinh ra bởi sshd (ví dụ S3 FD Exhaustion dùng SSH exec_command)
      // hoặc docker-init không tự động bị gắn nhầm là S1 SSH Chain / Reverse Shell nếu revShell.active = false
      const isBenignSshOrInitShell =
        isShellProc && !proc.suspicious && !isSshChainActive && (isUnderSshd || parentName === 'docker-init');
      if (isUnderSshd) {
        hasSshChildSession = true;
      }

      const isMal = Boolean(
        proc.suspicious ||
          (isSshChainActive && isUnderSshd) ||
          procName === 'nc' ||
          procCmd.includes('nc -e') ||
          (isShellProc && !isBenignSshOrInitShell),
      );
      if (isMal) {
        hasMalicious = true;
        detectedMalProcs.push(`[PID ${proc.pid}] ${procCmd}`);
      }

      const rowClass = isMal ? 'pstree-node-row pstree-node-malicious' : 'pstree-node-row';
      const icon = isMal
        ? uiIcon('shield-alert', 11)
        : proc.pid === 1
          ? uiIcon('circle-dot', 10)
          : uiIcon('circle-dashed', 9);
      html += `<li class="pstree-item">`;
      html += `<div class="${rowClass}">`;
      html += `<span class="pstree-ico">${icon}</span>`;
      html += `<span class="pstree-pid">[PID ${escapeHtml(proc.pid)}]</span>`;
      html += `<span class="pstree-user">(${escapeHtml(proc.user || 'node')})</span>`;
      html += `<code class="pstree-cmd">${escapeHtml(procCmd)}</code>`;
      html += `</div>`;
      if (Array.isArray(proc.children) && proc.children.length > 0) {
        html += buildTreeHtml(proc.children, false, procName, isUnderSshd);
      }
      html += `</li>`;
    }
    html += `</ul>`;
    return html;
  }

  container.innerHTML = buildTreeHtml(nodes, true, '', false);
  if (countBadge) countBadge.textContent = `${totalProcs} procs`;

  if (hasMalicious) {
    setInspectorDot('pstree-card', 'alert');
    const isSshChain = Boolean(
      revShell &&
        revShell.active &&
        (revShell.kind === 'ssh_chain' ||
          (typeof revShell.shell_cmd === 'string' && revShell.shell_cmd.includes('ssh_chain'))),
    );
    const isRevShell = Boolean(revShell && revShell.active && !isSshChain);

    card.classList.add('card-alert-red');
    statusBadge.className = 'badge badge-attack pe-pill-icon';
    if (isSshChain) {
      statusBadge.innerHTML = `${uiIcon('shield-alert', 10)}<span>S1 SSH CHAIN ACTIVE</span>`;
      if (titleEl) titleEl.textContent = 'S1 SSH CHAIN DETECTED!';
      if (cmdEl) cmdEl.textContent = revShell.shell_cmd || 'ssh_chain -> remote command execution';
    } else if (isRevShell) {
      statusBadge.innerHTML = `${uiIcon('shield-alert', 10)}<span>SHELL SPAWNED (/bin/sh)</span>`;
      if (titleEl) titleEl.textContent = 'REVERSE SHELL / COMMAND INJECTION!';
      if (cmdEl) cmdEl.textContent = revShell.shell_cmd || detectedMalProcs[0] || '/bin/sh';
    } else {
      statusBadge.innerHTML = `${uiIcon('shield-alert', 10)}<span>ANOMALOUS PROCESS</span>`;
      if (titleEl) titleEl.textContent = 'ANOMALOUS PROCESS DETECTED!';
      if (cmdEl) cmdEl.textContent = detectedMalProcs.slice(0, 2).join(' -> ') || 'suspicious child process';
    }
    alertBox.classList.remove('hidden');
  } else if (hasSshChildSession) {
    setInspectorDot('pstree-card', 'warn');
    card.classList.remove('card-alert-red');
    statusBadge.className = 'badge badge-shield';
    statusBadge.textContent = 'SSH SESSION ACTIVE';
    alertBox.classList.add('hidden');
  } else {
    setInspectorDot('pstree-card', '');
    card.classList.remove('card-alert-red');
    statusBadge.className = 'badge badge-normal';
    statusBadge.textContent = 'OS: CLEAN';
    alertBox.classList.add('hidden');
  }
}

function renderFdGauge(fdMetrics) {
  if (!fdMetrics) return;
  const openFds = typeof fdMetrics.open_fds === 'number' ? fdMetrics.open_fds : 42;
  const maxFds = typeof fdMetrics.max_fds === 'number' && fdMetrics.max_fds > 0 ? fdMetrics.max_fds : 1024;
  const peakFds = typeof fdMetrics.peak_fds === 'number' ? fdMetrics.peak_fds : openFds;
  const procCount = typeof fdMetrics.process_count === 'number' ? fdMetrics.process_count : 4;

  const ratio = Math.min(1, Math.max(0, openFds / maxFds));
  const pct = Math.round(ratio * 100);

  // Arc length of semicircle R=55 is PI * 55 ≈ 172.8
  const arcTotal = 173;
  const dashOffset = Math.round(arcTotal * (1 - ratio));

  const arcEl = document.getElementById('fd-arc-fill');
  const pctEl = document.getElementById('fd-gauge-percent');
  const openEl = document.getElementById('fd-open-count');
  const maxEl = document.getElementById('fd-max-limit');
  const statOpen = document.getElementById('fd-stat-open');
  const statMax = document.getElementById('fd-stat-max');
  const statPeak = document.getElementById('fd-stat-peak');
  const statProcs = document.getElementById('fd-stat-procs');
  const linearFill = document.getElementById('fd-linear-fill');
  const statusBadge = document.getElementById('fd-status-badge');
  const card = document.getElementById('fd-gauge-card');
  const filesListEl = document.getElementById('fd-files-list');

  if (arcEl) arcEl.setAttribute('stroke-dashoffset', String(dashOffset));
  if (pctEl) pctEl.textContent = `${pct}%`;
  if (openEl) openEl.textContent = String(openFds);
  if (maxEl) maxEl.textContent = String(maxFds);
  if (statOpen) statOpen.textContent = String(openFds);
  if (statMax) statMax.textContent = String(maxFds);
  if (statPeak) statPeak.textContent = String(peakFds);
  if (statProcs) statProcs.textContent = String(procCount);
  if (linearFill) linearFill.style.width = `${Math.max(4, pct)}%`;

  if (pct >= 85 || fdMetrics.status === 'EXHAUSTED') {
    setInspectorDot('fd-gauge-card', 'alert');
    if (arcEl) arcEl.setAttribute('class', 'fd-arc-fill fd-critical');
    if (linearFill) linearFill.className = 'meter-fill fill-red';
    if (statusBadge) {
      statusBadge.className = 'badge badge-attack pe-pill-icon';
      statusBadge.innerHTML = `${uiIcon('flame', 10)}<span>EMFILE: FD EXHAUSTED</span>`;
    }
    if (card) card.classList.add('card-alert-red');
  } else if (pct >= 55 || fdMetrics.status === 'WARNING') {
    setInspectorDot('fd-gauge-card', 'warn');
    if (arcEl) arcEl.setAttribute('class', 'fd-arc-fill fd-warn');
    if (linearFill) linearFill.className = 'meter-fill fill-yellow';
    if (statusBadge) {
      statusBadge.className = 'badge badge-mitm pe-pill-icon';
      statusBadge.innerHTML = `${uiIcon('alert-triangle', 10)}<span>FD: ELEVATED</span>`;
    }
    if (card) card.classList.remove('card-alert-red');
  } else {
    setInspectorDot('fd-gauge-card', '');
    if (arcEl) arcEl.setAttribute('class', 'fd-arc-fill');
    if (linearFill) linearFill.className = 'meter-fill fill-green';
    if (statusBadge) {
      statusBadge.className = 'badge badge-normal';
      statusBadge.textContent = 'FD: NORMAL';
    }
    if (card) card.classList.remove('card-alert-red');
  }

  if (filesListEl) {
    const files = (Array.isArray(fdMetrics.suspicious_files) ? fdMetrics.suspicious_files : []).filter(
      (f) => !/\/etc\/passwd|\/proc\/self\/environ|reverse-shell/i.test(String(f)),
    );
    if (files.length > 0) {
      filesListEl.textContent = files.join(' | ');
      filesListEl.style.color = '#DC2626';
    } else {
      filesListEl.textContent = 'Standard sockets & SQLite WAL descriptors healthy';
      filesListEl.style.color = 'var(--text-navy)';
    }
  }
}

function renderL7AlertsTable(alerts, counters) {
  const listEl = document.getElementById('l7-alerts-list');
  const totalBadge = document.getElementById('l7-alert-total-badge');
  const card = document.getElementById('l7-alerts-card');
  const cntSqli = document.getElementById('cnt-sqli');
  const cntHeavyDos = document.getElementById('cnt-heavydos');
  if (!listEl) return;

  const c = counters || {};
  if (cntSqli) cntSqli.textContent = String(c.sqli_count || 0);
  if (cntHeavyDos) cntHeavyDos.textContent = String(c.heavy_dos_count || 0);

  // Hiển thị toàn bộ cảnh báo L7 thực tế nhận từ backend (tránh ẩn nhầm khi có Brute-Force / CMDi / Traversal)
  const list = (Array.isArray(alerts) ? alerts : []).filter((a) => Boolean(a && a.category));
  if (totalBadge) {
    totalBadge.textContent = `${list.length} alerts`;
    totalBadge.className = list.length > 0 ? 'badge badge-attack' : 'badge badge-normal';
  }
  if (card) {
    card.classList.toggle('card-alert-red', list.some((a) => !a.blocked));
  }
  setInspectorDot('l7-alerts-card', list.some((a) => !a.blocked) ? 'alert' : list.length > 0 ? 'warn' : '');

  if (list.length === 0) {
    listEl.innerHTML = '<div class="sniffer-empty">Standby · Waiting for L7 SQLi / DoS</div>';
    return;
  }

  listEl.innerHTML = '';
  for (const item of list.slice(-15).reverse()) {
    const div = document.createElement('div');
    div.className = item.blocked ? 'l7-alert-item alert-blocked' : 'l7-alert-item';
    const timeStr = item.timestamp ? new Date(item.timestamp).toTimeString().split(' ')[0] : '--:--:--';
    const stateLabel = item.blocked
      ? `<span class="badge badge-shield pe-pill-icon">${uiIcon('shield-check', 10)}<span>BLOCKED (${escapeHtml(item.status_code)})</span></span>`
      : `<span class="badge badge-attack pe-pill-icon">${uiIcon('flame', 10)}<span>EXPLOITED (${escapeHtml(item.status_code)})</span></span>`;

    div.innerHTML = `
      <div class="l7-alert-top">
        <span class="l7-alert-cat">[${escapeHtml(timeStr)}] ${escapeHtml(item.category)}</span>
        ${stateLabel}
      </div>
      <div class="l7-alert-top">
        <span>SRC: <code>${escapeHtml(item.client_ip)}</code> &rarr; <strong>${escapeHtml(item.endpoint)}</strong></span>
      </div>
      <div class="l7-alert-payload" title="${escapeHtml(item.payload_preview)}">
        Payload: <code>${escapeHtml(item.payload_preview)}</code>
      </div>
    `;
    listEl.appendChild(div);
  }
}

// ==========================================
// 4. CANVAS TOPOLOGY PARTICLE ENGINE & W5-T1 3-LAYER SHIELD COLLISION
// ==========================================
let canvas, ctx;
let particles = [];
let shieldImpactSparks = [];
let floatingLabels = [];

// Bán kính va chạm của 3 Lớp Khiên Chắn đồng tâm quanh Target Server (Task W5-T1)
const SHIELD_RADII = {
  L1_NETWORK: 148, // Vòng ngoài cùng (Emerald #10B981): Static ARP + iptables SYN Filter
  L2_OS: 115,      // Vòng giữa (Amber #D97706): tcp_syncookies=1 + ulimit/cgroups + nologin
  L3_APP: 84,      // Vòng trong cùng (Cobalt #0B3AA8): Prepared SQL + Token Bucket + Input Sanitizer
};

function getIsoShieldMetrics(h) {
  const safeH = h || canvasLogicalH || 360;
  const scale = Math.min(1, Math.max(0.72, (safeH * 0.41) / 84));
  return {
    L1: {
      rx: Math.round(SHIELD_RADII.L1_NETWORK * scale),
      ry: Math.round(78 * scale),
      color: '#10B981',
      fill: 'rgba(16, 185, 129, 0.075)',
      offStroke: 'rgba(16, 185, 129, 0.22)',
      pillAngle: Math.PI * 1.18,
      tag: 'L1',
    },
    L2: {
      rx: Math.round(SHIELD_RADII.L2_OS * scale),
      ry: Math.round(61 * scale),
      color: '#D97706',
      fill: 'rgba(217, 119, 6, 0.08)',
      offStroke: 'rgba(217, 119, 6, 0.22)',
      pillAngle: Math.PI * 1.02,
      tag: 'L2',
    },
    L3: {
      rx: Math.round(SHIELD_RADII.L3_APP * scale),
      ry: Math.round(45 * scale),
      color: '#0B3AA8',
      fill: 'rgba(11, 58, 168, 0.085)',
      offStroke: 'rgba(11, 58, 168, 0.22)',
      pillAngle: Math.PI * 0.85,
      tag: 'L3',
    },
  };
}

/**
 * Xác định lớp khiên nào sẽ chặn đòn tấn công này (Phễu Phòng thủ 3 Lớp - Task W5-T1)
 * Trả về null nếu không có lớp khiên tương ứng nào đang bật (gói tin lọt qua phễu và đánh trúng đích!)
 */
function resolveBlockingShieldLayer(tag) {
  // 1. Tấn công Mạng L2/L4: ARP Spoofing -> Chặn tại Khiên Mạng L1
  if (tag === 'ARP_SPOOF') {
    if (state.defenseL1Active) {
      return {
        layer: 'L1',
        radius: SHIELD_RADII.L1_NETWORK,
        color: '#10B981',
        label: 'BLOCKED [L1: STATIC ARP]',
      };
    }
    return null;
  }

  // 2. TCP SYN Flood (L4): Chặn ở Vòng ngoài L1 (iptables limit) HOẶC Vòng giữa L2 (Kernel tcp_syncookies=1)
  if (tag === 'SYN_FLOOD') {
    if (state.defenseL1Active) {
      return {
        layer: 'L1',
        radius: SHIELD_RADII.L1_NETWORK,
        color: '#10B981',
        label: 'DROPPED [L1: IPTABLES SYN]',
      };
    }
    if (state.defenseL2Active) {
      return {
        layer: 'L2',
        radius: SHIELD_RADII.L2_OS,
        color: '#D97706',
        label: 'MITIGATED [L2: SYNCOOKIES]',
      };
    }
    return null;
  }

  // 3. Tấn công Tài nguyên Hệ điều hành: FD Exhaustion (S3 Chính) & SSH Chain (S1 Backup) -> Chặn tại Vòng giữa L2
  if (tag === 'FD_EXHAUSTION' || tag === 'FORK_BOMB') {
    if (state.defenseL2Active) {
      return {
        layer: 'L2',
        radius: SHIELD_RADII.L2_OS,
        color: '#D97706',
        label: 'CONTAINED [L2: ULIMIT]',
      };
    }
    return null;
  }

  if (tag === 'SSH_CHAIN') {
    if (state.defenseL2Active) {
      return {
        layer: 'L2',
        radius: SHIELD_RADII.L2_OS,
        color: '#D97706',
        label: 'BLOCKED [L2: SSH POLICY]',
      };
    }
    return null;
  }

  // 4. OS Command Injection & Reverse Shell
  if (tag === 'COMMAND_INJECTION' || tag === 'REVERSE_SHELL') {
    const l3SanitizerOn = Boolean(
      state.defenseL3Active || (typeof state.defenseL3Active === 'boolean' && state.defenseL3Subflags.input_sanitization),
    );
    if (l3SanitizerOn && tag !== 'REVERSE_SHELL') {
      return {
        layer: 'L3',
        radius: SHIELD_RADII.L3_APP,
        color: '#0B3AA8',
        label: 'BLOCKED [L3: SANITIZER]',
      };
    }
    if (state.defenseL2Active) {
      return {
        layer: 'L2',
        radius: SHIELD_RADII.L2_OS,
        color: '#D97706',
        label: 'SHELL KILLED [L2: CGROUPS]',
      };
    }
    return null;
  }

  // 5. Tấn công Tầng Ứng dụng L7
  if (tag === 'SQL_INJECTION') {
    const l3SqliOn = Boolean(
      state.defenseL3Active || (typeof state.defenseL3Active === 'boolean' && state.defenseL3Subflags.anti_sqli),
    );
    if (l3SqliOn) {
      return {
        layer: 'L3',
        radius: SHIELD_RADII.L3_APP,
        color: '#0B3AA8',
        label: 'BLOCKED [L3: PREPARED SQL]',
      };
    }
    return null;
  }

  if (tag === 'BRUTE_FORCE' || tag === 'HEAVY_DOS') {
    const l3RateLimitOn = Boolean(
      state.defenseL3Active || (typeof state.defenseL3Active === 'boolean' && state.defenseL3Subflags.rate_limit),
    );
    if (l3RateLimitOn) {
      return {
        layer: 'L3',
        radius: SHIELD_RADII.L3_APP,
        color: '#0B3AA8',
        label: '429 BLOCKED [L3: RATE LIMIT]',
      };
    }
    return null;
  }

  if (tag === 'PATH_TRAVERSAL') {
    const l3SanitizerOn = Boolean(
      state.defenseL3Active || (typeof state.defenseL3Active === 'boolean' && state.defenseL3Subflags.input_sanitization),
    );
    if (l3SanitizerOn) {
      return {
        layer: 'L3',
        radius: SHIELD_RADII.L3_APP,
        color: '#0B3AA8',
        label: 'BLOCKED [L3: PATH SANITIZER]',
      };
    }
    return null;
  }

  if (state.defenseL3Active) {
    return {
      layer: 'L3',
      radius: SHIELD_RADII.L3_APP,
      color: '#0B3AA8',
      label: 'BLOCKED [L3: APP SHIELD]',
    };
  }
  return null;
}

let bgCacheCanvas = null;
let cachedTopologyLayout = null;
let canvasLogicalW = 0;
let canvasLogicalH = 0;
let canvasDpr = 1;

function rebuildBlueprintBackgroundCache(w, h) {
  if (!w || !h) return;
  if (!bgCacheCanvas) {
    bgCacheCanvas = document.createElement('canvas');
  }
  bgCacheCanvas.width = Math.round(w * canvasDpr);
  bgCacheCanvas.height = Math.round(h * canvasDpr);
  const bctx = bgCacheCanvas.getContext('2d');
  if (!bctx) return;
  bctx.setTransform(canvasDpr, 0, 0, canvasDpr, 0, 0);

  // 1. Clean #F8FAFC base + soft white radial spotlight so 3D blocks pop cleanly
  bctx.save();
  bctx.fillStyle = '#F8FAFC';
  bctx.fillRect(0, 0, w, h);

  const centerGlow = bctx.createRadialGradient(w * 0.5, h * 0.48, 12, w * 0.5, h * 0.48, Math.max(w, h) * 0.6);
  centerGlow.addColorStop(0, 'rgba(255, 255, 255, 0.90)');
  centerGlow.addColorStop(0.65, 'rgba(255, 255, 255, 0.45)');
  centerGlow.addColorStop(1, 'rgba(248, 250, 252, 0)');
  bctx.fillStyle = centerGlow;
  bctx.fillRect(0, 0, w, h);

  // 2. Single ultra-subtle 2:1 isometric diagonal lattice (56 x 28, zero double-grid clutter)
  const isoW = 56;
  const isoH = 28;
  bctx.beginPath();
  bctx.strokeStyle = 'rgba(203, 213, 225, 0.34)';
  bctx.lineWidth = 0.9;
  const cols = Math.ceil(w / isoW) + 3;
  const rows = Math.ceil(h / isoH) + 3;
  for (let r = -2; r < rows; r++) {
    for (let c = -2; c < cols; c++) {
      const x0 = c * isoW;
      const y0 = r * isoH;
      bctx.moveTo(x0, y0);
      bctx.lineTo(x0 + isoW, y0 + isoH);
      bctx.moveTo(x0 + isoW, y0);
      bctx.lineTo(x0, y0 + isoH);
    }
  }
  bctx.stroke();

  // 3. Soft radial edge vignette dissolving grid gently toward panel frame
  const edgeFade = bctx.createRadialGradient(
    w * 0.5,
    h * 0.5,
    Math.min(w, h) * 0.28,
    w * 0.5,
    h * 0.5,
    Math.max(w, h) * 0.72,
  );
  edgeFade.addColorStop(0, 'rgba(248, 250, 252, 0)');
  edgeFade.addColorStop(0.72, 'rgba(248, 250, 252, 0.28)');
  edgeFade.addColorStop(1, 'rgba(248, 250, 252, 0.92)');
  bctx.fillStyle = edgeFade;
  bctx.fillRect(0, 0, w, h);
  bctx.restore();
}

function refreshTopologyLayoutCache() {
  const clientNode = document.getElementById('node-client');
  const serverNode = document.getElementById('node-server');
  const hackerNode = document.getElementById('node-hacker');
  const wrapper = document.getElementById('canvas-wrapper');
  if (!clientNode || !serverNode || !hackerNode || !wrapper) return null;

  const wrapRect = wrapper.getBoundingClientRect();
  if (wrapRect.width === 0 || wrapRect.height === 0) {
    cachedTopologyLayout = null;
    return null;
  }
  const cR = clientNode.getBoundingClientRect();
  const sR = serverNode.getBoundingClientRect();
  const hR = hackerNode.getBoundingClientRect();
  cachedTopologyLayout = {
    clientPos: {
      x: cR.left - wrapRect.left + cR.width / 2,
      y: cR.top - wrapRect.top + cR.height / 2,
    },
    serverPos: {
      x: sR.left - wrapRect.left + sR.width / 2,
      y: sR.top - wrapRect.top + sR.height / 2,
    },
    hackerPos: {
      x: hR.left - wrapRect.left + hR.width / 2,
      y: hR.top - wrapRect.top + hR.height / 2,
    },
    wallX: sR.left - wrapRect.left - 18,
  };
  return cachedTopologyLayout;
}

let topologyRenderMode = '2d';

function isTopology3DActive() {
  return Boolean(topologyRenderMode === '3d' && window.CyberTopology3D && window.CyberTopology3D.active);
}

function updateTopologyModeButtons() {
  const btn3d = document.getElementById('btn-topo-mode-3d');
  const btn2d = document.getElementById('btn-topo-mode-2d');
  const is3d = isTopology3DActive();
  if (btn3d) {
    btn3d.classList.toggle('is-active', is3d);
    btn3d.disabled = Boolean(window.CyberTopology3D && window.CyberTopology3D.initialized && !window.CyberTopology3D.supported);
  }
  if (btn2d) btn2d.classList.toggle('is-active', !is3d);
}

function setTopologyRenderMode(mode) {
  const want3d = mode === '3d';
  const engine = window.CyberTopology3D;
  if (want3d && engine && engine.supported) {
    topologyRenderMode = '3d';
    engine.setActive(true);
    try { localStorage.setItem('cyber_topology_mode', '3d'); } catch (_e) {}
  } else {
    topologyRenderMode = '2d';
    if (engine) engine.setActive(false);
    try { localStorage.setItem('cyber_topology_mode', '2d'); } catch (_e) {}
    resizeCanvas();
  }
  updateTopologyModeButtons();
}

function initTopology3DIfReady() {
  const wrapper = document.getElementById('canvas-wrapper');
  const engine = window.CyberTopology3D;
  if (!wrapper || !engine || engine.initialized) return;

  const ok = engine.init(wrapper, {
    getState: () => {
      const serverEl = document.getElementById('node-server');
      const hackerEl = document.getElementById('node-hacker');
      const revShell = state.osL7State ? state.osL7State.reverse_shell : null;
      return {
        defenseL1Active: Boolean(state.defenseL1Active),
        defenseL2Active: Boolean(state.defenseL2Active),
        defenseL3Active: Boolean(state.defenseL3Active),
        defenseL3Subflags: state.defenseL3Subflags || {},
        mitmActive: Boolean(state.networkState && state.networkState.mitm_active && !state.defenseL1Active),
        reverseShell: revShell,
        isSshChain: Boolean(revShell && isSshChainSession(revShell)),
        serverCompromised: Boolean(serverEl && serverEl.classList.contains('compromised')),
        hackerActive: Boolean(hackerEl && hackerEl.classList.contains('compromised')),
        fdRatio: state.osL7State
          ? (state.osL7State.open_fds || 0) / Math.max(1, state.osL7State.max_fds || 512)
          : 0,
        synRecv: state.networkState ? state.networkState.syn_recv || 0 : 0,
      };
    },
    resolveBlockingShieldLayer: (tag) => resolveBlockingShieldLayer(tag),
    isVisibleAttackTag: (tag) => isVisibleAttackTag(tag),
    triggerServerCompromisedVisual: () => triggerServerCompromisedVisual(),
    pulseHackerAlert: () => {
      const hackerNode = document.getElementById('node-hacker');
      if (!hackerNode) return;
      hackerNode.classList.add('compromised');
      if (state.hackerAlertTimer) clearTimeout(state.hackerAlertTimer);
      state.hackerAlertTimer = setTimeout(() => {
        hackerNode.classList.remove('compromised');
        state.hackerAlertTimer = null;
      }, 1200);
    },
    reportFps: (fps) => {
      state.perf.currentFps = fps;
    },
  });

  if (ok) {
    let saved = '3d';
    try { saved = localStorage.getItem('cyber_topology_mode') || '3d'; } catch (_e) {}
    setTopologyRenderMode(saved === '2d' ? '2d' : '3d');
  } else {
    setTopologyRenderMode('2d');
  }
}

function initCanvas() {
  canvas = document.getElementById('topology-canvas');
  ctx = canvas.getContext('2d');

  const btn3d = document.getElementById('btn-topo-mode-3d');
  const btn2d = document.getElementById('btn-topo-mode-2d');
  if (btn3d) btn3d.addEventListener('click', () => setTopologyRenderMode('3d'));
  if (btn2d) btn2d.addEventListener('click', () => setTopologyRenderMode('2d'));

  if (window.CyberTopology3D) {
    initTopology3DIfReady();
  } else {
    window.addEventListener('cyber-topology-3d-ready', initTopology3DIfReady, { once: true });
  }

  resizeCanvas();
  window.addEventListener('resize', resizeCanvas);

  const wrapper = document.getElementById('canvas-wrapper');
  if (wrapper && typeof ResizeObserver !== 'undefined') {
    const ro = new ResizeObserver(() => resizeCanvas());
    ro.observe(wrapper);
  }

  // Vòng lặp animation 60 FPS (chỉ vẽ 2D khi ở chế độ 2D)
  requestAnimationFrame(renderCanvasLoop);
}

function resizeCanvas() {
  const wrapper = document.getElementById('canvas-wrapper');
  if (!wrapper || !canvas || !ctx) return;
  if (window.CyberTopology3D && window.CyberTopology3D.supported) {
    window.CyberTopology3D.resize();
  }
  const nextW = wrapper.clientWidth;
  const nextH = wrapper.clientHeight;
  canvasDpr = Math.min(window.devicePixelRatio || 1, 2);
  canvasLogicalW = nextW;
  canvasLogicalH = nextH;
  canvas.width = Math.round(nextW * canvasDpr);
  canvas.height = Math.round(nextH * canvasDpr);
  ctx.setTransform(canvasDpr, 0, 0, canvasDpr, 0, 0);
  if (nextW > 0 && nextH > 0) {
    rebuildBlueprintBackgroundCache(nextW, nextH);
    if (!isTopology3DActive()) {
      refreshTopologyLayoutCache();
    }
  } else {
    cachedTopologyLayout = null;
  }
}

function clearParticles() {
  particles = [];
  shieldImpactSparks = [];
  floatingLabels = [];
  if (window.CyberTopology3D && window.CyberTopology3D.supported) {
    window.CyberTopology3D.clearParticles();
  }
}

function purgeReverseShellParticles() {
  for (let i = particles.length - 1; i >= 0; i--) {
    if (particles[i].type === 'REVERSE_SHELL') {
      particles.splice(i, 1);
    }
  }
  if (window.CyberTopology3D && window.CyberTopology3D.supported) {
    window.CyberTopology3D.purgeReverseShellParticles();
  }
}

function purgeMitmParticles() {
  for (let i = particles.length - 1; i >= 0; i--) {
    if (particles[i].mitmRelay) {
      particles.splice(i, 1);
    }
  }
  if (window.CyberTopology3D && window.CyberTopology3D.supported) {
    window.CyberTopology3D.purgeMitmParticles();
  }
}

/**
 * Tạo hạt di chuyển dựa trên bản tin Telemetry
 */
function spawnPacketParticles(log) {
  if (isTopology3DActive()) {
    window.CyberTopology3D.spawnPacketParticles(log);
    return;
  }
  // Không tạo hạt khi tab ẩn hoặc Canvas Topology đang thu gọn (width/height = 0)
  if (document.hidden || !canvas || canvas.width === 0 || canvas.height === 0) return;
  const layout = cachedTopologyLayout || refreshTopologyLayoutCache();
  if (!layout) return;

  const isAttack = Boolean(log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'));
  const hackerNode = document.getElementById('node-hacker');
  const { clientPos, serverPos, hackerPos } = layout;

  if (log.attack_tag === 'ARP_SPOOF') {
    // Hacker phát gói ARP Reply giả mạo sang cả Client và Server
    const targets = [clientPos, serverPos];
    for (const tPos of targets) {
      for (let i = 0; i < 6; i++) {
        particles.push({
          x: hackerPos.x,
          y: hackerPos.y,
          targetX: tPos.x,
          targetY: tPos.y,
          startX: hackerPos.x,
          startY: hackerPos.y,
          progress: 0,
          speed: 0.018 + Math.random() * 0.012,
          type: 'ARP_SPOOF',
          color: '#EF4444',
          size: 3.5 + Math.random() * 1.8,
          tag: 'ARP_SPOOF',
          spread: (Math.random() - 0.5) * 25,
        });
      }
    }
    floatingLabels.push({
      x: hackerPos.x - 75,
      y: hackerPos.y - 25,
      text: state.defenseL1Active ? '🛡️ ARP SPOOF -> BLOCKED BY L1 STATIC ARP!' : '⚠️ ARP REPLY: SPOOFED MAC!',
      alpha: 1,
      color: state.defenseL1Active ? '#1D4ED8' : '#D97706',
    });
    // Nếu Khiên Mạng L1 tắt -> luồng gói tin Client bị bẻ góc đi vòng qua Hacker -> Server
    // Nếu Khiên Mạng L1 bật -> Static ARP bảo vệ luồng Client -> Server đi thẳng xanh ngọc bình thường!
    if (!state.defenseL1Active) {
      spawnMitmBentParticles(clientPos, hackerPos, serverPos);
    } else {
      for (let i = 0; i < 4; i++) {
        particles.push({
          x: clientPos.x,
          y: clientPos.y + (Math.random() * 14 - 7),
          targetX: serverPos.x,
          targetY: serverPos.y + (Math.random() * 14 - 7),
          startX: clientPos.x,
          startY: clientPos.y,
          progress: 0,
          speed: 0.014 + Math.random() * 0.008,
          type: 'NORMAL',
          color: '#10B981',
          size: 3.2,
          tag: 'NORMAL',
          spread: (Math.random() - 0.5) * 20,
        });
      }
    }
    return;
  }

  if (!isVisibleAttackTag(log.attack_tag)) return;

  if (log.attack_tag === 'COMMAND_INJECTION' || log.attack_tag === 'REVERSE_SHELL') {
    const l3SanitizerOn = Boolean(
      state.defenseL3Active || (typeof state.defenseL3Active === 'boolean' && state.defenseL3Subflags.input_sanitization),
    );
    const isBlockedByL3 = Boolean(
      log.attack_tag !== 'REVERSE_SHELL' &&
        (l3SanitizerOn ||
          log.defense_action === 'blocked' ||
          log.defense_action === 'sanitized' ||
          (typeof log.status_code === 'number' && log.status_code >= 400)),
    );
    const isBlockedByL2 = Boolean(state.defenseL2Active);
    // 1. Hacker gửi payload Command Injection lên Server
    for (let i = 0; i < 8; i++) {
      particles.push({
        x: hackerPos.x,
        y: hackerPos.y,
        targetX: serverPos.x,
        targetY: serverPos.y,
        startX: hackerPos.x,
        startY: hackerPos.y,
        progress: 0,
        speed: 0.018 + Math.random() * 0.012,
        type: 'ATTACK',
        color: '#EF4444',
        size: 3.5 + Math.random() * 1.8,
        tag: log.attack_tag,
        spread: (Math.random() - 0.5) * 28,
      });
    }
    // 2. Nếu cả Khiên L3 và Khiên HĐH L2 đều TẮT -> Server mở kết nối Reverse Shell NGƯỢC về Hacker (Server -> Hacker)
    if (!isBlockedByL3 && !isBlockedByL2) {
      spawnReverseShellOutboundParticles(serverPos, hackerPos, 14);
      floatingLabels.push({
        x: (serverPos.x + hackerPos.x) / 2 - 55,
        y: (serverPos.y + hackerPos.y) / 2 - 15,
        text: '🐚 REVERSE SHELL: /bin/sh -> HACKER:4444',
        alpha: 1,
        color: '#DC2626',
      });
    }
    return;
  }

  if (isAttack) {
    // Kẻ tấn công bắn hạt đỏ #EF4444 từ Hacker đến Server
    const isSynFlood = log.attack_tag === 'SYN_FLOOD';
    const particleCount = isSynFlood ? 24 : log.attack_tag === 'HEAVY_DOS' ? 18 : 8;
    for (let i = 0; i < particleCount; i++) {
      particles.push({
        x: hackerPos.x,
        y: hackerPos.y + (Math.random() * 20 - 10),
        targetX: serverPos.x,
        targetY: serverPos.y + (Math.random() * 20 - 10),
        startX: hackerPos.x,
        startY: hackerPos.y,
        progress: 0,
        speed: 0.015 + Math.random() * 0.018,
        type: 'ATTACK',
        color: '#EF4444',
        size: 3.2 + Math.random() * 2.0,
        tag: log.attack_tag || 'ATTACK',
        spread: (Math.random() - 0.5) * 45,
      });
    }
    if (isSynFlood) {
      floatingLabels.push({
        x: (hackerPos.x + serverPos.x) / 2 - 40,
        y: (hackerPos.y + serverPos.y) / 2,
        text: '🌊 SYN FLOOD (+SYN_RECV)',
        alpha: 1,
        color: '#DC2626',
      });
    }

    // Debounce 1200ms chống nhấp nháy liên tục khi bão gói tin
    hackerNode.classList.add('compromised');
    if (state.hackerAlertTimer) clearTimeout(state.hackerAlertTimer);
    state.hackerAlertTimer = setTimeout(() => {
      hackerNode.classList.remove('compromised');
      state.hackerAlertTimer = null;
    }, 1200);
  } else {
    // Lưu lượng Client bình thường:
    // Nếu đang bị ARP Spoofing (MitM), gói tin bị bẻ góc đi vòng qua Node Hacker (Client -> Hacker -> Server)
    if (state.networkState.mitm_active && !state.defenseL1Active) {
      spawnMitmBentParticles(clientPos, hackerPos, serverPos);
    } else {
      // Đường truyền thẳng bình thường Client -> Server (Chấm tròn xanh ngọc #10B981)
      for (let i = 0; i < 4; i++) {
        particles.push({
          x: clientPos.x,
          y: clientPos.y + (Math.random() * 16 - 8),
          targetX: serverPos.x,
          targetY: serverPos.y + (Math.random() * 16 - 8),
          startX: clientPos.x,
          startY: clientPos.y,
          progress: 0,
          speed: 0.012 + Math.random() * 0.01,
          type: 'NORMAL',
          color: '#10B981',
          size: 3.2 + Math.random() * 1.6,
          tag: 'NORMAL',
          spread: (Math.random() - 0.5) * 24,
        });
      }
    }
  }
}

/**
 * Tạo hạt di chuyển theo đường gấp khúc bẻ góc qua Node Hacker:
 * Chặng 1: Client -> Hacker (màu xanh ngọc #10B981)
 * Chặng 2: Hacker -> Target Server (đổi sang màu cam #D97706 báo hiệu đã bị Sniff!)
 */
function spawnMitmBentParticles(clientPos, hackerPos, serverPos) {
  if (state.defenseL1Active) return;
  for (let i = 0; i < 5; i++) {
    particles.push({
      x: clientPos.x,
      y: clientPos.y,
      startX: clientPos.x,
      startY: clientPos.y,
      targetX: hackerPos.x,
      targetY: hackerPos.y,
      finalTargetX: serverPos.x,
      finalTargetY: serverPos.y,
      mitmRelay: true,
      leg: 1,
      progress: 0,
      speed: 0.016 + Math.random() * 0.01,
      type: 'NORMAL',
      color: '#10B981',
      size: 3.2 + Math.random() * 1.5,
      tag: 'MITM_SNIFFED',
      spread: (Math.random() - 0.5) * 14,
    });
  }
}

/**
 * W4-T1: Tạo luồng hạt Reverse Shell đi NGƯỢC từ Target Server (.20) về Hacker (.66)
 */
function spawnReverseShellOutboundParticles(serverPos, hackerPos, count = 6) {
  if (state.defenseL2Active) return;
  for (let i = 0; i < count; i++) {
    particles.push({
      x: serverPos.x,
      y: serverPos.y,
      startX: serverPos.x,
      startY: serverPos.y,
      targetX: hackerPos.x,
      targetY: hackerPos.y,
      progress: 0,
      speed: 0.015 + Math.random() * 0.012,
      type: 'REVERSE_SHELL',
      color: i % 2 === 0 ? '#EF4444' : '#D97706',
      size: 3.5 + Math.random() * 1.6,
      tag: 'REVERSE_SHELL',
      spread: (Math.random() - 0.5) * 22,
    });
  }
}

function startReverseShellBeaconLoop() {
  setInterval(() => {
    if (state.defenseL2Active) return;
    if (!state.osL7State || !state.osL7State.reverse_shell || !state.osL7State.reverse_shell.active) return;
    // S1 (SSH Chain) là kết nối SSH đi VÀO (Attacker -> Target:22), không phải Reverse Shell gọi ngược ra ngoài
    if (isSshChainSession(state.osL7State.reverse_shell)) return;
    if (isTopology3DActive()) {
      window.CyberTopology3D.spawnReverseShellOutboundParticles(4);
      return;
    }
    if (document.hidden || !canvas || canvas.width === 0 || canvas.height === 0) return;
    const serverNode = document.getElementById('node-server');
    const hackerNode = document.getElementById('node-hacker');
    const wrapper = document.getElementById('canvas-wrapper');
    if (!serverNode || !hackerNode || !wrapper) return;

    const wrapRect = wrapper.getBoundingClientRect();
    const sR = serverNode.getBoundingClientRect();
    const hR = hackerNode.getBoundingClientRect();
    const serverPos = {
      x: sR.left - wrapRect.left + sR.width / 2,
      y: sR.top - wrapRect.top + sR.height / 2,
    };
    const hackerPos = {
      x: hR.left - wrapRect.left + hR.width / 2,
      y: hR.top - wrapRect.top + hR.height / 2,
    };
    spawnReverseShellOutboundParticles(serverPos, hackerPos, 4);
  }, 1400);
}

function renderCanvasLoop() {
  if (isTopology3DActive()) {
    requestAnimationFrame(renderCanvasLoop);
    return;
  }
  state.perf.frameCount += 1;
  const now = performance.now();
  if (now - state.perf.lastFpsCheck >= 1000) {
    state.perf.currentFps = Math.min(60, Math.round((state.perf.frameCount * 1000) / (now - state.perf.lastFpsCheck)));
    state.perf.frameCount = 0;
    state.perf.lastFpsCheck = now;
  }

  // W6-T1: Cắt tỉa hạt nếu vượt ngưỡng trần MAX_ACTIVE_PARTICLES để chống lag khi bắn SYN Flood
  if (particles.length > MAX_ACTIVE_PARTICLES) {
    particles.splice(0, particles.length - MAX_ACTIVE_PARTICLES);
  }
  if (shieldImpactSparks.length > MAX_SPARKS) {
    shieldImpactSparks.splice(0, shieldImpactSparks.length - MAX_SPARKS);
  }
  if (floatingLabels.length > MAX_FLOATING_LABELS) {
    floatingLabels.splice(0, floatingLabels.length - MAX_FLOATING_LABELS);
  }

  // Vẽ nền trắng tinh #FFFFFF kèm lưới tọa độ kỹ thuật mờ #F1F5F9 trực tiếp trên Canvas
  drawBlueprintCanvasBackground();

  // Vẽ các đường mạch kết nối (Circuit Connection Paths) & bức tường chắn Cobalt #1D4ED8
  drawNetworkLinks();

  // Cập nhật và vẽ các hạt di chuyển
  updateAndDrawParticles();

  // Cập nhật và vẽ tia lửa va chạm khiên
  updateAndDrawSparks();

  // Cập nhật text nổi (+BLOCKED L3)
  updateAndDrawFloatingLabels();

  requestAnimationFrame(renderCanvasLoop);
}

function drawBlueprintCanvasBackground() {
  const w = canvasLogicalW;
  const h = canvasLogicalH;
  if (!w || !h || !canvas.width || !canvas.height) return;
  if (!bgCacheCanvas || bgCacheCanvas.width !== canvas.width || bgCacheCanvas.height !== canvas.height) {
    rebuildBlueprintBackgroundCache(w, h);
  }
  if (bgCacheCanvas) {
    ctx.drawImage(bgCacheCanvas, 0, 0, w, h);
  }
}

function drawCanvasPillTag(cx, cy, text, borderColor = '#1E293B', textColor = '#1E293B', fontSize = 9) {
  ctx.save();
  ctx.font = `700 ${fontSize}px "JetBrains Mono", monospace`;
  const textW = ctx.measureText(text).width;
  const padX = 6;
  const w = textW + padX * 2;
  const h = fontSize + 7;
  const x = cx - w / 2;
  const y = cy - h / 2;
  const r = h / 2;

  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.lineTo(x + w - r, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + r);
  ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  ctx.lineTo(x + r, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + r);
  ctx.quadraticCurveTo(x, y, x + r, y);
  ctx.closePath();

  ctx.fillStyle = '#FFFFFF';
  ctx.fill();
  ctx.lineWidth = 1.25;
  ctx.strokeStyle = borderColor;
  ctx.stroke();

  ctx.fillStyle = textColor;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText(text, cx, cy + 0.5);
  ctx.restore();
}

function drawSharpArrowhead(ex, ey, angle, color = '#1E293B', headLen = 7.5) {
  ctx.save();
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.moveTo(ex, ey);
  ctx.lineTo(ex - headLen * Math.cos(angle - Math.PI / 6.2), ey - headLen * Math.sin(angle - Math.PI / 6.2));
  ctx.lineTo(ex - headLen * Math.cos(angle + Math.PI / 6.2), ey - headLen * Math.sin(angle + Math.PI / 6.2));
  ctx.closePath();
  ctx.fill();
  ctx.restore();
}

function drawDirectionalLane(x1, y1, x2, y2, strokeColor = '#94A3B8', lineDash = [], lineWidth = 1.5, arrowColor = '#1E293B') {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const dist = Math.hypot(dx, dy);
  if (dist < 40) return;

  const padStart = 70;
  const padEnd = 78;
  if (dist <= padStart + padEnd) return;

  const ux = dx / dist;
  const uy = dy / dist;
  const sx = x1 + ux * padStart;
  const sy = y1 + uy * padStart;
  const ex = x2 - ux * padEnd;
  const ey = y2 - uy * padEnd;

  ctx.save();
  ctx.beginPath();
  ctx.strokeStyle = strokeColor;
  ctx.lineWidth = lineWidth;
  ctx.lineCap = 'round';
  ctx.setLineDash(lineDash);
  ctx.moveTo(sx, sy);
  ctx.lineTo(ex, ey);
  ctx.stroke();
  ctx.restore();

  const angle = Math.atan2(ey - sy, ex - sx);
  drawSharpArrowhead(ex, ey, angle, arrowColor || strokeColor, 7.5);
}

function drawIsometricElbowLane(x1, y1, x2, y2, strokeColor = '#94A3B8', lineWidth = 1.5, arrowColor = '#1E293B') {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const dist = Math.hypot(dx, dy);
  if (dist < 90) {
    drawDirectionalLane(x1, y1, x2, y2, strokeColor, [], lineWidth, arrowColor);
    return;
  }

  // Smooth rounded isometric elbow bend from Hacker up-right toward Target
  const sx = x1 + 52;
  const sy = y1 - 24;
  const ex = x2 - 74;
  const ey = y2 + 24;
  const elbowX = sx + (ex - sx) * 0.56;
  const elbowY = sy - (sy - ey) * 0.28;

  ctx.save();
  ctx.beginPath();
  ctx.strokeStyle = strokeColor;
  ctx.lineWidth = lineWidth;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  ctx.setLineDash([]);
  ctx.moveTo(sx, sy);
  ctx.quadraticCurveTo(elbowX, elbowY, ex, ey);
  ctx.stroke();
  ctx.restore();

  const endAngle = Math.atan2(ey - elbowY, ex - elbowX);
  drawSharpArrowhead(ex, ey, endAngle, arrowColor || strokeColor, 7.5);
}

function drawIsometricShieldPlanes(sX, sY) {
  const l3AnyActive = Boolean(
    state.defenseL3Active ||
      (typeof state.defenseL3Active === 'boolean' &&
        (state.defenseL3Subflags.anti_sqli ||
          state.defenseL3Subflags.rate_limit ||
          state.defenseL3Subflags.input_sanitization)),
  );

  const metrics = getIsoShieldMetrics(canvasLogicalH);
  const shieldCy = sY - 4;
  const layers = [
    { key: 'L1', active: Boolean(state.defenseL1Active), ...metrics.L1 },
    { key: 'L2', active: Boolean(state.defenseL2Active), ...metrics.L2 },
    { key: 'L3', active: l3AnyActive, ...metrics.L3 },
  ];

  // Draw outer-to-inner concentric 2:1 isometric ground ellipses around Target Server
  for (const layer of layers) {
    ctx.save();
    ctx.beginPath();
    ctx.ellipse(sX, shieldCy, layer.rx, layer.ry, 0, 0, Math.PI * 2);
    if (layer.active) {
      ctx.fillStyle = layer.fill;
      ctx.fill();
      ctx.lineWidth = 1.75;
      ctx.strokeStyle = layer.color;
      ctx.setLineDash([]);
      ctx.stroke();
    } else {
      ctx.lineWidth = 1.1;
      ctx.strokeStyle = layer.offStroke;
      ctx.setLineDash([4, 4]);
      ctx.stroke();
    }
    ctx.restore();
  }

  // Draw staggered crisp mini capsule pills (L1 / L2 / L3) for active layers along left perimeter
  for (const layer of layers) {
    if (!layer.active) continue;
    const px = sX + Math.cos(layer.pillAngle) * layer.rx;
    const py = shieldCy + Math.sin(layer.pillAngle) * layer.ry;
    drawCanvasPillTag(px, py, layer.tag, layer.color, '#1E293B', 8.5);
  }
}

function drawGlossyBead(x, y, radius, fillColor, alpha = 1) {
  const r = Math.max(3.6, Math.min(5.5, radius));
  ctx.save();
  ctx.globalAlpha = Math.max(0, Math.min(1, alpha));
  ctx.beginPath();
  ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.fillStyle = fillColor;
  ctx.fill();
  ctx.lineWidth = 1.3;
  ctx.strokeStyle = '#1E293B';
  ctx.stroke();

  // Tactile specular glint top-left
  ctx.beginPath();
  ctx.arc(x - r * 0.3, y - r * 0.3, r * 0.28, 0, Math.PI * 2);
  ctx.fillStyle = 'rgba(255, 255, 255, 0.78)';
  ctx.fill();
  ctx.restore();
}

function drawNetworkLinks() {
  const layout = cachedTopologyLayout || refreshTopologyLayoutCache();
  if (!layout) return;

  const cX = layout.clientPos.x;
  const cY = layout.clientPos.y;
  const sX = layout.serverPos.x;
  const sY = layout.serverPos.y;
  const hX = layout.hackerPos.x;
  const hY = layout.hackerPos.y;

  // 1. Draw 3 concentric 2:1 isometric 3D shield ground planes under/around ElectroShop
  drawIsometricShieldPlanes(sX, sY);

  // 2. Clean Solid Isometric Connectors (or MitM Amber Bent Relay)
  if (state.networkState.mitm_active && !state.defenseL1Active) {
    drawDirectionalLane(cX, cY, sX, sY, '#CBD5E1', [4, 5], 1.25, '#94A3B8');
    drawCanvasPillTag((cX + sX) / 2, (cY + sY) / 2 - 14, '✕ DIRECT LINK BYPASSED', '#DC2626', '#991B1B', 8.5);

    drawDirectionalLane(cX, cY, hX, hY, '#D97706', [], 2.0, '#92400E');
    drawDirectionalLane(hX, hY, sX, sY, '#D97706', [], 2.0, '#92400E');
    drawCanvasPillTag((cX + hX) / 2 - 22, (cY + hY) / 2 + 12, '① MITM INTERCEPT', '#D97706', '#92400E', 8.5);
    drawCanvasPillTag((hX + sX) / 2 + 24, (hY + sY) / 2 + 12, '② RELAY TO TARGET', '#D97706', '#92400E', 8.5);
  } else {
    // Primary Client <-> Target solid rails (crisp solid lines + sharp #1E293B arrowheads)
    drawDirectionalLane(cX, cY - 6, sX, sY - 6, '#64748B', [], 1.5, '#1E293B');
    drawDirectionalLane(sX, sY + 8, cX, cY + 8, '#CBD5E1', [], 1.25, '#64748B');

    // Attacker -> Target clean rounded isometric elbow connector
    drawIsometricElbowLane(hX, hY, sX, sY, '#94A3B8', 1.5, '#1E293B');
  }

  // 3. Active Shell Curve: SSH Chain đi VÀO (Hacker -> Server :22) hoặc Reverse Shell đi NGƯỢC (Server -> Hacker :4444)
  if (!state.defenseL2Active && state.osL7State && state.osL7State.reverse_shell && state.osL7State.reverse_shell.active) {
    const isSshChain = isSshChainSession(state.osL7State.reverse_shell);
    ctx.save();
    ctx.beginPath();
    ctx.strokeStyle = '#DC2626';
    ctx.lineWidth = 2.0;
    ctx.setLineDash([]);
    const ctrlX = (sX + hX) / 2 + 45;
    const ctrlY = (sY + hY) / 2 + 28;
    if (isSshChain) {
      ctx.moveTo(hX + 36, hY + 6);
      ctx.quadraticCurveTo(ctrlX, ctrlY, sX - 24, sY + 24);
    } else {
      ctx.moveTo(sX - 24, sY + 24);
      ctx.quadraticCurveTo(ctrlX, ctrlY, hX + 36, hY + 6);
    }
    ctx.stroke();
    ctx.restore();

    const midX = 0.25 * sX + 0.5 * ctrlX + 0.25 * hX;
    const midY = 0.25 * sY + 0.5 * ctrlY + 0.25 * hY;
    const angle = isSshChain
      ? Math.atan2(sY - hY, sX - hX)
      : Math.atan2(hY - sY, hX - sX);
    drawSharpArrowhead(midX, midY, angle, '#DC2626', 8);

    const port = state.osL7State.reverse_shell.hacker_port || (isSshChain ? 22 : 4444);
    const pillText = isSshChain ? `SSH CHAIN :${port}` : `REVERSE SHELL :${port}`;
    drawCanvasPillTag(midX + 26, midY + 18, pillText, '#DC2626', '#991B1B', 8.5);
  }
}

function updateAndDrawParticles() {
  const isoShields = getIsoShieldMetrics(canvasLogicalH);

  for (let i = particles.length - 1; i >= 0; i--) {
    const p = particles[i];
    p.progress += p.speed;

    if (p.recoil) {
      // Bounce-Back Recoil bead deflected cleanly off the isometric shield perimeter
      const t = Math.min(1, p.progress);
      p.x = p.startX + (p.targetX - p.startX) * t;
      p.y = p.startY + (p.targetY - p.startY) * t - Math.sin(t * Math.PI) * 18;
      if (p.progress >= 1) {
        particles.splice(i, 1);
        continue;
      }
      drawGlossyBead(p.x, p.y, 3.8, p.color, Math.max(0.12, 1 - t * 0.88));
      continue;
    }

    if (p.mitmRelay) {
      const t = Math.min(1, p.progress);
      p.x = p.startX + (p.targetX - p.startX) * t;
      p.y = p.startY + (p.targetY - p.startY) * t + Math.sin(t * Math.PI) * p.spread;
    } else {
      const cpY = (p.startY + p.targetY) / 2 - 18 + p.spread;
      const cpX = (p.startX + p.targetX) / 2;
      const t = p.progress;
      p.x = (1 - t) * (1 - t) * p.startX + 2 * (1 - t) * t * cpX + t * t * p.targetX;
      p.y = (1 - t) * (1 - t) * p.startY + 2 * (1 - t) * t * cpY + t * t * p.targetY;
    }

    // Elliptical collision check against the exact 2:1 isometric shield plane (L1 / L2 / L3)
    const isMaliciousParticle = p.type === 'ATTACK' || p.type === 'ARP_SPOOF';
    if (isMaliciousParticle) {
      const shieldMatch = resolveBlockingShieldLayer(p.tag);
      if (shieldMatch) {
        const spec = isoShields[shieldMatch.layer] || isoShields.L3;
        const nx = (p.x - p.targetX) / spec.rx;
        const ny = (p.y - (p.targetY - 4)) / spec.ry;
        if (nx * nx + ny * ny <= 1) {
          spawnShieldDeflection(p.x, p.y, shieldMatch.color, shieldMatch.label, {
            x: p.startX,
            y: p.startY,
          });
          particles.splice(i, 1);
          continue;
        }
      }
    }

    if (p.type === 'REVERSE_SHELL' && state.defenseL2Active) {
      const shieldMatch = resolveBlockingShieldLayer('REVERSE_SHELL');
      if (shieldMatch) {
        const spec = isoShields.L2;
        const nx = (p.x - p.startX) / spec.rx;
        const ny = (p.y - (p.startY - 4)) / spec.ry;
        if (nx * nx + ny * ny >= 1 || p.progress >= 0.95) {
          spawnShieldDeflection(p.x, p.y, shieldMatch.color, shieldMatch.label, {
            x: p.startX,
            y: p.startY,
          });
          particles.splice(i, 1);
          continue;
        }
      }
    }

    if (p.progress >= 1) {
      if (p.mitmRelay && p.leg === 1) {
        if (state.defenseL1Active || !state.networkState.mitm_active) {
          particles.splice(i, 1);
          continue;
        }
        p.leg = 2;
        p.progress = 0;
        p.startX = p.targetX;
        p.startY = p.targetY;
        p.targetX = p.finalTargetX;
        p.targetY = p.finalTargetY;
        p.color = '#F59E0B';
        if (Math.random() > 0.55) {
          floatingLabels.push({
            x: p.startX,
            y: p.startY - 22,
            text: 'SNIFFED CREDENTIALS',
            alpha: 1,
            color: '#D97706',
          });
        }
        continue;
      }

      if (isMaliciousParticle && !resolveBlockingShieldLayer(p.tag)) {
        triggerServerCompromisedVisual();
      }
      particles.splice(i, 1);
      continue;
    }

    // Tactile Glossy Circular Bead (4.6-5.4px + 1.3px #1E293B stroke + specular glint)
    drawGlossyBead(p.x, p.y, Math.max(4.6, Math.min(5.4, p.size + 1.1)), p.color, 1);
  }
}

function spawnShieldDeflection(x, y, customColor = '#0B3AA8', customText = 'BLOCKED [L3]', bounceBackTarget = null) {
  for (let i = 0; i < 8; i++) {
    shieldImpactSparks.push({
      x,
      y,
      vx: (Math.random() - 0.5) * 5.5,
      vy: (Math.random() - 0.5) * 5.5,
      color: i % 2 === 0 ? customColor : '#EF4444',
      alpha: 1,
      size: Math.random() * 2.0 + 1.6,
    });
  }

  if (bounceBackTarget && Math.random() > 0.25) {
    const bounceX = x + (bounceBackTarget.x - x) * (0.45 + Math.random() * 0.35) + (Math.random() - 0.5) * 40;
    const bounceY = y + (bounceBackTarget.y - y) * (0.45 + Math.random() * 0.35) + (Math.random() - 0.5) * 30;
    particles.push({
      x,
      y,
      startX: x,
      startY: y,
      targetX: bounceX,
      targetY: bounceY,
      progress: 0,
      speed: 0.032 + Math.random() * 0.018,
      type: 'RECOIL',
      recoil: true,
      color: '#2563EB',
      size: 3.8,
      tag: 'DEFLECTED',
      spread: 0,
    });
  }

  if (Math.random() > 0.32) {
    floatingLabels.push({
      x,
      y: y - 14,
      text: customText,
      alpha: 1,
      color: customColor,
    });
  }
}

function triggerServerCompromisedVisual() {
  const server = document.getElementById('node-server');
  if (!server) return;
  server.classList.add('compromised');
  if (state.serverAlertTimer) clearTimeout(state.serverAlertTimer);
  state.serverAlertTimer = setTimeout(() => {
    const revActive = Boolean(
      !state.defenseL2Active &&
        state.osL7State &&
        state.osL7State.reverse_shell &&
        state.osL7State.reverse_shell.active,
    );
    if (!revActive) {
      server.classList.remove('compromised');
    }
    state.serverAlertTimer = null;
  }, 1200);
}

function updateAndDrawSparks() {
  for (let i = shieldImpactSparks.length - 1; i >= 0; i--) {
    const s = shieldImpactSparks[i];
    s.x += s.vx;
    s.y += s.vy;
    s.alpha -= 0.045;

    if (s.alpha <= 0) {
      shieldImpactSparks.splice(i, 1);
      continue;
    }

    const col = s.color || '#0B3AA8';
    ctx.save();
    ctx.globalAlpha = Math.max(0, s.alpha);
    ctx.beginPath();
    ctx.arc(s.x, s.y, s.size, 0, Math.PI * 2);
    ctx.fillStyle = col;
    ctx.fill();
    ctx.lineWidth = 0.8;
    ctx.strokeStyle = '#1E293B';
    ctx.stroke();
    ctx.restore();
  }
}

function updateAndDrawFloatingLabels() {
  for (let i = floatingLabels.length - 1; i >= 0; i--) {
    const l = floatingLabels[i];
    l.y -= 0.7;
    l.alpha -= 0.018;

    if (l.alpha <= 0) {
      floatingLabels.splice(i, 1);
      continue;
    }

    const col = l.color || '#0B3AA8';
    ctx.save();
    ctx.globalAlpha = Math.max(0, l.alpha);
    drawCanvasPillTag(l.x, l.y, l.text, col, '#1E293B', 9);
    ctx.restore();
  }
}

// ==========================================
// 5. PACKET TABLE RENDERING & FILTERING
// ==========================================
function renderTable() {
  const tbody = document.getElementById('packet-table-body');
  tbody.innerHTML = '';

  const filtered = state.logs.filter((log) => matchFilter(log));

  if (filtered.length === 0) {
    tbody.innerHTML = `
      <tr class="empty-row">
        <td colspan="9">No packets match current filter (${state.filterTag}).</td>
      </tr>
    `;
    return;
  }

  // Duyệt từ mới nhất tới cũ nhất
  for (let i = filtered.length - 1; i >= 0; i--) {
    const tr = createTableRow(filtered[i]);
    tbody.appendChild(tr);
  }
}

function appendTableRow(log) {
  appendTableRowBatch([log]);
}

function appendTableRowBatch(logs) {
  if (!Array.isArray(logs) || logs.length === 0) return;
  const matching = logs.filter((log) => matchFilter(log));
  if (matching.length === 0) return;

  const tbody = document.getElementById('packet-table-body');
  if (!tbody) return;
  const emptyRow = tbody.querySelector('.empty-row');
  if (emptyRow) emptyRow.remove();

  // Dùng DocumentFragment để gom toàn bộ các dòng trong 1 frame vào 1 thao tác DOM duy nhất (W6-T1)
  const fragment = document.createDocumentFragment();
  for (let i = matching.length - 1; i >= 0; i--) {
    fragment.appendChild(createTableRow(matching[i]));
  }
  tbody.insertBefore(fragment, tbody.firstChild);

  // Giới hạn số hàng trên DOM để tránh lag khi chạy bão SYN Flood
  while (tbody.children.length > state.maxLogs) {
    tbody.removeChild(tbody.lastChild);
  }

  // Tự động cuộn lên đầu nếu Auto-scroll bật
  if (state.autoScroll) {
    const container = document.getElementById('table-scroll-container');
    if (container) container.scrollTop = 0;
  }
}

function createTableRow(log) {
  const tr = document.createElement('tr');
  const isAttack = Boolean(log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'));
  if (isAttack) {
    tr.className = 'attack-row';
  }

  // Định dạng thời gian
  let timeStr = '--:--:--';
  if (log.timestamp) {
    const d = new Date(log.timestamp);
    timeStr = d.toTimeString().split(' ')[0] + '.' + String(d.getMilliseconds()).padStart(3, '0');
  }

  // Class cho HTTP Status
  let statusClass = 'status-2xx';
  if (log.status_code >= 500) statusClass = 'status-5xx';
  else if (log.status_code >= 400) statusClass = 'status-4xx';
  else if (log.status_code >= 300) statusClass = 'status-3xx';

  // Định dạng tóm tắt payload
  let payloadStr = '{}';
  if (typeof log.payload_summary === 'object' && log.payload_summary !== null) {
    payloadStr = JSON.stringify(log.payload_summary);
  } else if (typeof log.payload_summary === 'string') {
    payloadStr = log.payload_summary;
  }

  const tag = log.attack_tag || (isAttack ? 'ATTACK' : 'NORMAL');

  tr.innerHTML = `
    <td>${timeStr}</td>
    <td><span class="method-badge method-${escapeHtml(log.method)}">${escapeHtml(log.method)}</span></td>
    <td title="${escapeHtml(log.endpoint)}"><strong>${escapeHtml(log.endpoint)}</strong></td>
    <td><span class="status-badge ${statusClass}">${escapeHtml(log.status_code)}</span></td>
    <td>${escapeHtml(log.response_time)} ms</td>
    <td><code>${escapeHtml(log.client_ip)}</code></td>
    <td><span class="tag-badge tag-${escapeHtml(tag)}">${escapeHtml(tag)}</span></td>
    <td>${escapeHtml(log.defense_action || 'unknown')}</td>
    <td title="${escapeHtml(payloadStr)}">${escapeHtml(truncate(payloadStr, 36))}</td>
  `;

  // Nhấp vào hàng để xem JSON đầy đủ
  tr.addEventListener('click', () => {
    openInspectorModal(log);
  });

  return tr;
}

function matchFilter(log) {
  const isAttack = Boolean(log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'));
  const tag = log.attack_tag || (isAttack ? 'ATTACK' : 'NORMAL');

  // Ẩn hoàn toàn các tag tấn công dư thừa khỏi PACKET FLOW trên FE
  if (!isVisibleAttackTag(tag)) return false;

  // Lọc theo dropdown tag
  if (state.filterTag === 'ATTACK_ONLY' && !isAttack) return false;
  if (state.filterTag === 'NORMAL' && isAttack) return false;
  if (state.filterTag !== 'ALL' && state.filterTag !== 'ATTACK_ONLY' && tag !== state.filterTag) return false;

  // Lọc theo từ khóa tìm kiếm
  if (state.searchQuery) {
    const q = state.searchQuery.toLowerCase();
    const str = `${log.endpoint} ${log.method} ${log.client_ip} ${tag} ${log.status_code}`.toLowerCase();
    return str.includes(q);
  }

  return true;
}

// ==========================================
// 6. EVENT LISTENERS & USER ACTIONS
// ==========================================
function initEventListeners() {
  // W5-T1: Nút Toggle 3 Lớp Khiên Chắn (L1 Network, L2 OS, L3 App & L7 Sub-flags)
  const l1Btn = document.getElementById('btn-toggle-defense-l1');
  if (l1Btn) l1Btn.addEventListener('click', () => toggleDefenseLayer('l1'));
  const l2Btn = document.getElementById('btn-toggle-defense-l2');
  if (l2Btn) l2Btn.addEventListener('click', () => toggleDefenseLayer('l2'));
  document.getElementById('btn-toggle-defense').addEventListener('click', () => {
    toggleDefense();
  });

  const sqliChip = document.getElementById('btn-subflag-sqli');
  if (sqliChip) sqliChip.addEventListener('click', () => toggleDefenseSubFlag('anti_sqli'));
  const rlChip = document.getElementById('btn-subflag-ratelimit');
  if (rlChip) rlChip.addEventListener('click', () => toggleDefenseSubFlag('rate_limit'));
  const sanChip = document.getElementById('btn-subflag-sanitize');
  if (sanChip) sanChip.addEventListener('click', () => toggleDefenseSubFlag('input_sanitization'));

  // W6-T1: Nút "Reset Lab 1-Chạm" (1-Touch Reset Lab)
  document.getElementById('btn-reset-state').addEventListener('click', () => {
    triggerOneTouchLabReset();
  });

  const dismissResetBtn = document.getElementById('btn-dismiss-reset-toast');
  if (dismissResetBtn) {
    dismissResetBtn.addEventListener('click', () => {
      document.getElementById('reset-toast-banner').classList.add('hidden');
    });
  }

  // W6-ALL & W6-T1: Nút bật nhanh 3 Lớp Khiên Chắn
  const enableAllShieldsBtn = document.getElementById('btn-enable-all-shields');
  if (enableAllShieldsBtn) enableAllShieldsBtn.addEventListener('click', () => enableAllThreeShields());

  // Nút Auto-scroll
  const autoScrollBtn = document.getElementById('btn-toggle-autoscroll');
  autoScrollBtn.addEventListener('click', () => {
    state.autoScroll = !state.autoScroll;
    autoScrollBtn.innerHTML = `${uiIcon(state.autoScroll ? 'play' : 'pause', 11)}<span>${state.autoScroll ? 'AUTO' : 'PAUSED'}</span>`;
    autoScrollBtn.title = state.autoScroll ? 'Auto-scroll ON (click to pause)' : 'Auto-scroll PAUSED (click to resume)';
    autoScrollBtn.classList.toggle('active', state.autoScroll);
  });

  // Nút Clear Table (View Only)
  document.getElementById('btn-clear-table').addEventListener('click', () => {
    document.getElementById('packet-table-body').innerHTML = `
      <tr class="empty-row">
        <td colspan="9">View cleared. New incoming packets will be appended.</td>
      </tr>
    `;
  });

  // Ô tìm kiếm
  document.getElementById('log-search-input').addEventListener('input', (e) => {
    state.searchQuery = e.target.value.trim();
    renderTable();
  });

  // Dropdown lọc Tag
  document.getElementById('log-filter-tag').addEventListener('change', (e) => {
    state.filterTag = e.target.value;
    renderTable();
  });

  // Tắt Warning banner
  document.getElementById('btn-dismiss-warning').addEventListener('click', () => {
    document.getElementById('warning-banner').classList.add('hidden');
    state.warningCount = 0;
    state.warningLastTag = '';
    state.warningLastLog = null;
    if (state.warningTimer) {
      clearTimeout(state.warningTimer);
      state.warningTimer = null;
    }
    if (state.warningFlushTimer) {
      clearTimeout(state.warningFlushTimer);
      state.warningFlushTimer = null;
    }
  });

  // Đóng Modal Inspector
  document.getElementById('btn-close-modal').addEventListener('click', closeModal);
  const inspectorBackdrop = document.querySelector('#inspector-modal .modal-backdrop');
  if (inspectorBackdrop) inspectorBackdrop.addEventListener('click', closeModal);

  // F1-T1: Sự kiện thanh LAN Heartbeat & Modal Cấu hình Động 3 Máy LAN
  const openLanCfgBtn = document.getElementById('btn-open-lan-config');
  if (openLanCfgBtn) openLanCfgBtn.addEventListener('click', openLanConfigModal);

  ['lan-pill-target', 'lan-pill-attacker', 'lan-pill-monitor'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('click', openLanConfigModal);
  });

  const closeLanBtn = document.getElementById('btn-close-lan-modal');
  if (closeLanBtn) closeLanBtn.addEventListener('click', closeLanConfigModal);
  const lanBackdrop = document.querySelector('#lan-config-modal .modal-backdrop');
  if (lanBackdrop) lanBackdrop.addEventListener('click', closeLanConfigModal);

  const probeBtn = document.getElementById('btn-lan-probe');
  if (probeBtn) probeBtn.addEventListener('click', triggerLanProbe);
  const modalProbeBtn = document.getElementById('btn-lan-modal-probe');
  if (modalProbeBtn) modalProbeBtn.addEventListener('click', triggerLanProbe);

  const lanForm = document.getElementById('lan-config-form');
  if (lanForm) lanForm.addEventListener('submit', submitLanConfigForm);

  // Đồng bộ nhanh URL khi người dùng sửa IP Target / Attacker trong form
  const targetIpInput = document.getElementById('lan-input-target-ip');
  if (targetIpInput) {
    targetIpInput.addEventListener('blur', () => {
      syncHostIntoUrlInput('lan-input-target-ip', 'lan-input-target-url', 18000);
      syncHostIntoUrlInput('lan-input-target-ip', 'lan-input-target-agent-url', 18080);
    });
  }
  const attackerIpInput = document.getElementById('lan-input-attacker-ip');
  if (attackerIpInput) {
    attackerIpInput.addEventListener('blur', () => {
      syncHostIntoUrlInput('lan-input-attacker-ip', 'lan-input-attacker-url', 19090);
    });
  }

  // F2-T1: Bộ lọc Live Packet Inspector, Rule Alerts & Rules Catalog
  const pktSearch = document.getElementById('pr-packet-search');
  if (pktSearch) {
    pktSearch.addEventListener('input', (e) => {
      state.packetFilters.search = e.target.value.trim().toLowerCase();
      renderLivePacketInspector();
    });
  }
  const pktProto = document.getElementById('pr-filter-proto');
  if (pktProto) {
    pktProto.addEventListener('change', (e) => {
      state.packetFilters.protocol = e.target.value;
      renderLivePacketInspector();
    });
  }
  const pktVerdict = document.getElementById('pr-filter-verdict');
  if (pktVerdict) {
    pktVerdict.addEventListener('change', (e) => {
      state.packetFilters.verdict = e.target.value;
      renderLivePacketInspector();
    });
  }
  const alertLayer = document.getElementById('pr-filter-alert-layer');
  if (alertLayer) {
    alertLayer.addEventListener('change', (e) => {
      state.packetFilters.alertLayer = e.target.value;
      renderRuleAlertsFeed();
    });
  }
  const catalogLayer = document.getElementById('pr-filter-catalog-layer');
  if (catalogLayer) {
    catalogLayer.addEventListener('change', (e) => {
      state.packetFilters.catalogLayer = e.target.value;
      renderRulesCatalogTable();
    });
  }

  // F3-T1: Sự kiện Auto-Mitigation & Active IP Blocklist (Tự động vs Thủ công)
  const autoMitBtn = document.getElementById('btn-toggle-auto-mit');
  if (autoMitBtn) {
    autoMitBtn.addEventListener('click', () => {
      submitAutoMitigationUpdate({ enabled: !state.autoMitigation.enabled });
    });
  }
  const chkAutoBlock = document.getElementById('chk-auto-block-ip');
  if (chkAutoBlock) {
    chkAutoBlock.addEventListener('change', (e) => {
      submitAutoMitigationUpdate({
        enabled: state.autoMitigation.enabled,
        auto_block_ip: e.target.checked,
      });
    });
  }
  const chkAutoShield = document.getElementById('chk-auto-enable-shield');
  if (chkAutoShield) {
    chkAutoShield.addEventListener('change', (e) => {
      submitAutoMitigationUpdate({
        enabled: state.autoMitigation.enabled,
        auto_enable_shield: e.target.checked,
      });
    });
  }
  const manualBlockForm = document.getElementById('manual-block-form');
  if (manualBlockForm) {
    manualBlockForm.addEventListener('submit', submitManualBlockIp);
  }
  const clearBlBtn = document.getElementById('btn-clear-blocklist');
  if (clearBlBtn) {
    clearBlBtn.addEventListener('click', clearAllBlockedIps);
  }

  // Export Snapshot JSON / CSV
  const exportJsonBtn = document.getElementById('btn-export-json');
  if (exportJsonBtn) exportJsonBtn.addEventListener('click', exportSessionJson);
  const exportCsvBtn = document.getElementById('btn-export-csv');
  if (exportCsvBtn) exportCsvBtn.addEventListener('click', exportSessionCsv);

  // Khi người dùng quay lại tab God-View từ tab nền (Attacker / ElectroShop) -> flush ngay toàn bộ state đang đợi
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
      resizeCanvas();
      schedulePerfFlush();
      renderAnalyticsDashboard();
    }
  });

  // EC-UI-02: Sự kiện Edge Case Lab (Tải lại, Chạy tất cả case kịch bản đang chọn, Reset Lab)
  const ecRefreshBtn = document.getElementById('btn-ec-refresh');
  if (ecRefreshBtn) {
    ecRefreshBtn.addEventListener('click', () => loadEdgeCasesCatalog(true));
  }
  const ecRunScenarioBtn = document.getElementById('btn-ec-run-scenario');
  if (ecRunScenarioBtn) {
    ecRunScenarioBtn.addEventListener('click', () => {
      if (state.edgeCases.selectedScenario) {
        runEdgeCase(state.edgeCases.selectedScenario, null);
      }
    });
  }
  const ecResetLabBtn = document.getElementById('btn-ec-reset-lab');
  if (ecResetLabBtn) {
    ecResetLabBtn.addEventListener('click', () => triggerOneTouchLabReset());
  }

  // Chuyển đổi Center Workspace Views (topology | packets | edgecases | analytics)
  document.querySelectorAll('.pe-ws-tab[data-ws-target]').forEach((tab) => {
    tab.addEventListener('click', () => {
      const target = tab.getAttribute('data-ws-target');
      if (target) switchWorkspaceView(target);
    });
  });

  initProtocolExplorerShellControls();
}

function setInspectorDot(cardId, level) {
  const dot = document.getElementById(`dot-${cardId}`);
  if (!dot) return;
  dot.classList.toggle('is-alert', level === 'alert');
  dot.classList.toggle('is-warn', level === 'warn');
}

function setRightPanelTab() {
  // 3-column split layout: both Shield (left) and Inspector (right) stay visible.
  const shieldPane = document.getElementById('pe-right-pane-shield');
  const inspPane = document.getElementById('pe-right-pane-inspector');
  if (shieldPane) shieldPane.classList.remove('is-hidden');
  if (inspPane) inspPane.classList.remove('is-hidden');
  state.activeRightTab = 'inspector';
}

function selectActiveInspectorCard(cardId, openInspectorTab = true) {
  const cards = document.querySelectorAll('.pe-insp-card');
  if (!cards.length) return;
  const exists = Array.from(cards).some((c) => c.id === cardId);
  const nextId = exists ? cardId : 'syn-rst-card';
  state.activeInspectorCard = nextId;

  cards.forEach((c) => {
    c.classList.toggle('is-hidden', c.id !== nextId);
  });
  document.querySelectorAll('[data-inspect-target]').forEach((el) => {
    el.classList.toggle('is-active', el.getAttribute('data-inspect-target') === nextId);
  });

  if (openInspectorTab) {
    setRightPanelTab('inspector');
  }
}

function initProtocolExplorerShellControls() {
  // Sidebar collapse buttons (Left Shield | Right Inspector)
  const shell = document.querySelector('.pe-app-shell');
  const leftBtn = document.getElementById('btn-toggle-left-panel');
  const rightBtn = document.getElementById('btn-toggle-right-panel');
  const triggerCanvasResize = () => {
    requestAnimationFrame(() => window.dispatchEvent(new Event('resize')));
    setTimeout(() => window.dispatchEvent(new Event('resize')), 180);
  };
  if (leftBtn && shell) {
    leftBtn.addEventListener('click', () => {
      shell.classList.toggle('is-left-collapsed');
      triggerCanvasResize();
    });
  }
  if (rightBtn && shell) {
    rightBtn.addEventListener('click', () => {
      shell.classList.toggle('is-right-collapsed');
      triggerCanvasResize();
    });
  }

  // 1. Left Explorer Filter Pills (ALL | ATTACKS | INSPECT)
  document.querySelectorAll('.pe-filter-pill[data-explorer-filter]').forEach((pill) => {
    pill.addEventListener('click', () => {
      const mode = pill.getAttribute('data-explorer-filter') || 'all';
      document.querySelectorAll('.pe-filter-pill[data-explorer-filter]').forEach((p) => {
        p.classList.toggle('is-active', p === pill);
      });
      document.querySelectorAll('.pe-explorer-section[data-explorer-group]').forEach((sec) => {
        const grp = sec.getAttribute('data-explorer-group');
        sec.classList.toggle('is-hidden', mode !== 'all' && grp !== mode);
      });
    });
  });

  // 2. Left Single-Open Accordion (L1 / L2 / L3) + Sync Inspector Card
  document.querySelectorAll('.pe-acc-item .pe-acc-trigger').forEach((trigger) => {
    trigger.addEventListener('click', () => {
      const item = trigger.closest('.pe-acc-item');
      if (!item) return;
      const wasOpen = item.classList.contains('is-expanded');
      document.querySelectorAll('.pe-acc-item').forEach((other) => {
        other.classList.remove('is-expanded');
        const btn = other.querySelector('.pe-acc-trigger');
        if (btn) btn.setAttribute('aria-expanded', 'false');
      });
      if (!wasOpen) {
        item.classList.add('is-expanded');
        trigger.setAttribute('aria-expanded', 'true');
        const syncCard = item.getAttribute('data-sync-inspector');
        if (syncCard && state.activeRightTab === 'inspector') {
          selectActiveInspectorCard(syncCard, false);
        }
      }
    });
  });

  // 3. Left 6 Inspector Rows & Right Quickbar -> Switch Right Panel to INSPECTOR
  document.querySelectorAll('[data-inspect-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-inspect-target');
      if (targetId) selectActiveInspectorCard(targetId, true);
    });
  });

  // 4. Right Panel Tab Switcher (SHIELD | INSPECTOR)
  document.querySelectorAll('.pe-right-tab[data-right-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tabName = btn.getAttribute('data-right-tab');
      if (tabName) setRightPanelTab(tabName);
    });
  });

  // 5. Top Bar M1·M2·M3 LAN Popover Toggle + Outside Click / Escape Close
  const popBtn = document.getElementById('btn-lan-popover-toggle');
  const popEl = document.getElementById('lan-heartbeat-bar');
  if (popBtn && popEl) {
    const closePopover = () => {
      popEl.classList.add('is-hidden');
      popBtn.setAttribute('aria-expanded', 'false');
    };
    popBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const willOpen = popEl.classList.contains('is-hidden');
      popEl.classList.toggle('is-hidden', !willOpen);
      popBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    });
    document.addEventListener('click', (e) => {
      if (!popEl.classList.contains('is-hidden') && !popEl.contains(e.target) && !popBtn.contains(e.target)) {
        closePopover();
      }
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closePopover();
    });
    const openCfgBtn = document.getElementById('btn-open-lan-config');
    if (openCfgBtn) openCfgBtn.addEventListener('click', closePopover);
  }
}

function switchWorkspaceView(target) {
  const allowedViews = new Set(['topology', 'telemetry', 'packets', 'edgecases', 'analytics', 'all']);
  const nextView = allowedViews.has(target) ? target : 'topology';
  document.body.setAttribute('data-active-workspace', nextView);

  const tabs = document.querySelectorAll('.pe-ws-tab[data-ws-target]');
  tabs.forEach((t) => {
    const active = t.getAttribute('data-ws-target') === nextView;
    t.classList.toggle('is-active', active);
    t.setAttribute('aria-selected', active ? 'true' : 'false');
  });

  if (nextView === 'packets' || nextView === 'all') {
    state.perf.dirtyPackets = false;
    state.perf.dirtyRules = false;
    state.perf.dirtyCatalog = false;
    state.perf.lastDetectionDomRender = performance.now();
    renderDetectionKpis();
    renderLivePacketInspector();
    renderRuleAlertsFeed();
    renderRulesCatalogTable();
  }
  if (nextView === 'edgecases' || nextView === 'all') {
    if (!state.edgeCases.loaded && !state.edgeCases.loading) {
      loadEdgeCasesCatalog(false);
    } else {
      renderEdgeCaseScenarioList();
      renderEdgeCaseItemsList();
    }
  }
  if (nextView === 'analytics') {
    requestAnimationFrame(() => renderAnalyticsDashboard());
  }
  if (nextView === 'topology' || nextView === 'telemetry' || nextView === 'all') {
    requestAnimationFrame(() => {
      resizeCanvas();
      renderCorrelationIncidents();
    });
  }
  window.dispatchEvent(new Event('resize'));
}

async function restoreCleanOs() {
  try {
    await fetch('/api/telemetry/os', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'reset_os' }),
    });
  } catch {
    updateOsL7StateUI({
      ...state.osL7State,
      pstree: [
        {
          pid: 1,
          name: 'python3',
          cmd: 'python3 /app/target-entrypoint.py',
          user: 'root',
          suspicious: false,
          children: [
            { pid: 18, name: 'sshd', cmd: '/usr/sbin/sshd -D -e', user: 'root', suspicious: false },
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
      ],
      suspicious_processes: [],
      reverse_shell: { ...state.osL7State.reverse_shell, active: false, shell_cmd: null, pid: null },
      fd_metrics: { ...state.osL7State.fd_metrics, open_fds: 42, peak_fds: 42, status: 'NORMAL', suspicious_files: [], process_count: 4 },
    });
  }
}

async function restoreCleanArp() {
  try {
    await fetch('/api/telemetry/network', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'reset_arp' }),
    });
  } catch {
    updateNetworkStateUI({
      ...state.networkState,
      mitm_active: false,
      arp_table: state.networkState.arp_table.map((e) => ({ ...e, mac: e.expected_mac || e.mac, spoofed: false })),
    });
  }
}

async function toggleDefenseLayer(layer) {
  const btnId = layer === 'l1' ? 'btn-toggle-defense-l1' : 'btn-toggle-defense-l2';
  const button = document.getElementById(btnId);
  if (button) button.disabled = true;
  try {
    const currentVal = layer === 'l1' ? state.defenseL1Active : state.defenseL2Active;
    const res = await fetch('/api/defense/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer, enabled: !currentVal }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || `Không thể đổi trạng thái khiên ${layer.toUpperCase()}.`);
    updateDefenseUI(data.defense_l3_app, data.defense_layers, data.current_state);
  } catch (error) {
    document.getElementById('defense-error').textContent = error.message;
  } finally {
    if (button) button.disabled = false;
  }
}

async function toggleDefenseSubFlag(flag) {
  try {
    const res = await fetch('/api/defense/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l3', flag }),
    });
    const data = await res.json();
    if (!res.ok || typeof data.defense_l3_app !== 'boolean') {
      throw new Error(data.message || 'Target chưa xác nhận trạng thái cờ con L7.');
    }
    updateDefenseUI(data.defense_l3_app, data.defense_layers, data.current_state);
  } catch (error) {
    document.getElementById('defense-error').textContent = error.message;
  }
}

async function toggleDefense() {
  const button = document.getElementById('btn-toggle-defense');
  button.disabled = true;
  try {
    const unknown = typeof state.defenseL3Active !== 'boolean';
    const res = await fetch(unknown ? '/api/defense/status' : '/api/defense/toggle', unknown ? {} : {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layer: 'l3', enabled: !state.defenseL3Active }),
    });
    const data = await res.json();
    if (!res.ok || typeof data.defense_l3_app !== 'boolean') throw new Error(data.message || 'Target chưa xác nhận trạng thái.');
    updateDefenseUI(data.defense_l3_app, data.defense_layers, data.current_state);
  } catch (error) {
    updateDefenseUI(null);
    document.getElementById('defense-error').textContent = error.message;
  } finally {
    button.disabled = false;
  }
}

function attackEventToTelemetryLog(event) {
  if (!event || !event.scenario || !isVisibleAttackEvent(event)) return null;
  const p = event.payload || {};
  const step = String(p.state || p.type || event.event_type || '').toUpperCase();
  const visibleSteps = new Set([
    'STARTING',
    'RUNNING',
    'PROGRESS',
    'RESULT',
    'COMPLETED',
    'FAILED',
    'STOPPED',
  ]);
  if (!visibleSteps.has(step)) return null;

  const scenarioTagMap = {
    S1: 'SSH_CHAIN',
    S2: 'SYN_FLOOD',
    S3: 'FD_EXHAUSTION',
    S5: 'ARP_SPOOF',
    SQLI: 'SQL_INJECTION',
    HEAVY_DOS: 'HEAVY_DOS',
  };
  const tag = scenarioTagMap[event.scenario] || 'ATTACK';
  const resultObj = p.result && typeof p.result === 'object' ? p.result : {};
  const srcIp = event.source_ip || state.nodes.attacker || '172.30.44.66';
  const isIpBlocked = Array.isArray(state.autoMitigation?.active_blocklist) &&
    state.autoMitigation.active_blocklist.some((b) => b.ip === srcIp);
  const shieldActive =
    (event.scenario === 'S1' && Boolean(state.defenseL2Active)) ||
    (event.scenario === 'S2' && Boolean(state.defenseL1Active || state.defenseL2Active)) ||
    (event.scenario === 'S3' && Boolean(state.defenseL2Active)) ||
    (event.scenario === 'S5' && Boolean(state.defenseL1Active)) ||
    (event.scenario === 'SQLI' && Boolean(state.defenseL3Active || state.defenseL3Subflags.anti_sqli)) ||
    (event.scenario === 'HEAVY_DOS' && Boolean(state.defenseL3Active || state.defenseL3Subflags.rate_limit));
  const isBlocked = Boolean(resultObj.outcome === 'BLOCKED' || isIpBlocked || shieldActive);
  const stageInfo = p.stage ? `${p.stage} (${step})` : step;

  return {
    id: `atk-${event.event_id}`,
    timestamp: event.timestamp || new Date().toISOString(),
    method: event.scenario,
    endpoint: `[ATTACKER ${event.scenario}] ${stageInfo}`,
    status_code: isBlocked ? 403 : step === 'FAILED' ? 500 : 200,
    response_time: 0,
    client_ip: srcIp,
    server_ip: event.target_ip || state.nodes.target || '--',
    attack_tag: tag,
    is_suspicious: true,
    defense_action: isBlocked ? 'blocked' : 'detected',
    payload_summary: {
      run_id: event.run_id,
      step,
      outcome: resultObj.outcome || null,
      summary: resultObj.summary || `${event.scenario} ${stageInfo}`,
    },
    raw_attack_event: event,
  };
}

function renderAttackEvents() {
  const container = document.getElementById('attack-events');
  const countBadge = document.getElementById('attack-events-count-badge');
  const visibleEvents = (state.attackEvents || []).filter(isVisibleAttackEvent);
  if (countBadge) {
    const n = visibleEvents.length;
    countBadge.innerHTML = `${n} EVENT${n === 1 ? '' : 'S'} ${uiIcon('chevron-down', 10)}`;
    countBadge.title = 'Expand / collapse Attacker Run Events drawer';
    countBadge.className = n > 0 ? 'badge badge-attack pe-pill-icon' : 'badge badge-shield inactive pe-pill-icon';
  }
  if (!container) return;
  container.replaceChildren();
  if (!visibleEvents.length) {
    container.textContent = 'Chưa nhận sự kiện Attacker (S2, S3, S5, S1). Chạy kịch bản từ Attacker Lab để xem sự kiện.';
    return;
  }
  for (const event of visibleEvents.slice(-50).reverse()) {
    const details = document.createElement('details');
    const summary = document.createElement('summary');
    const step = event.payload.state || event.payload.stage || event.payload.type || event.event_type;
    summary.textContent = `${event.timestamp} | ${event.scenario} | ${step} | run ${event.run_id}`;
    const evidence = document.createElement('pre');
    evidence.textContent = JSON.stringify(event, null, 2);
    details.append(summary, evidence);
    container.append(details);
  }
}

// Modal Inspector
function openInspectorModal(log) {
  document.getElementById('modal-json-content').textContent = JSON.stringify(log, null, 2);
  document.getElementById('inspector-modal').classList.remove('hidden');
}

function closeModal() {
  document.getElementById('inspector-modal').classList.add('hidden');
}

// Utility Helpers
function truncate(str, max) {
  if (!str) return '';
  return str.length > max ? str.substring(0, max) + '...' : str;
}

function escapeHtml(str) {
  return String(str ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// ==========================================
// 7. W6-T1 & W6-ALL: 1-TOUCH LAB RESET & 3-LAYER DEMO MATRIX STEPPER
// ==========================================
function updateKillChainUI(kcState) {
  if (kcState && Array.isArray(kcState.stages)) {
    state.killChain = {
      ...state.killChain,
      ...kcState,
    };
  }

  const badge = document.getElementById('killchain-status-badge');
  const visibleHits = (state.ruleHits || []).filter((h) => isVisibleRuleId(h.rule_id));

  // Tổng hợp trạng thái thực cho từng lớp phòng thủ (L1: S2/S5 | L2: S3/S1 | L3: SQLi/Heavy DoS)
  const layerConfigs = [
    { id: 'l1', code: 'L1_NETWORK', ruleIds: new Set(['L1-SYN-001', 'L1-ARP-001']), kcStages: [1, 5], shield: 'L1' },
    { id: 'l2', code: 'L2_OS', ruleIds: new Set(['L2-FD-001', 'L1-SSH-001']), kcStages: [3, 5], shield: 'L2' },
    { id: 'l3', code: 'L3_APP', ruleIds: new Set(['L7-SQLI-001', 'L7-DOS-001']), kcStages: [2], shield: 'L3' },
  ];

  let compromisedCount = 0;
  let blockedCount = 0;

  for (const cfg of layerConfigs) {
    const stageEl = document.getElementById(`kc-stage-${cfg.id}`);
    const pillEl = document.getElementById(`kc-pill-${cfg.id}`);
    if (!stageEl || !pillEl) continue;

    // Ưu tiên lấy Rule Hit gần nhất thuộc lớp này (chính xác theo 6 kịch bản chốt)
    let latestHit = null;
    for (let i = visibleHits.length - 1; i >= 0; i--) {
      if (cfg.ruleIds.has(visibleHits[i].rule_id)) {
        latestHit = visibleHits[i];
        break;
      }
    }

    let derivedState = 'IDLE';
    let blockedBy = cfg.shield;
    if (latestHit) {
      if (latestHit.mitigation_applied && latestHit.mitigation_applied !== 'NONE') {
        derivedState = 'BLOCKED';
        blockedBy = latestHit.mitigation_applied === 'AUTO_BLOCKED' ? 'AUTO' : cfg.shield;
      } else {
        derivedState = 'COMPROMISED';
      }
    } else if (Array.isArray(state.killChain.stages)) {
      // Fallback theo killChain backend nếu chưa có rule hit trực tiếp
      const matchedKc = state.killChain.stages.find((s) => {
        if (!cfg.kcStages.includes(s.stage) || s.state === 'IDLE') return false;
        // Không để stage 5 bị nhầm giữa L1 (SYN) và L2 (FD_EXHAUSTION), kể cả khi chưa bật khiên (blocked_by = null)
        if (s.stage === 5) {
          if (cfg.id === 'l2' && (s.blocked_by === 'L1_NETWORK_SHIELD' || s.last_tag === 'SYN_FLOOD')) {
            return false;
          }
          if (cfg.id === 'l1' && (s.blocked_by === 'L2_OS_KERNEL_SHIELD' || s.last_tag === 'FD_EXHAUSTION')) {
            return false;
          }
        }
        return true;
      });
      if (matchedKc) {
        derivedState = matchedKc.state;
        if (matchedKc.blocked_by) blockedBy = matchedKc.blocked_by.split('_')[0];
      }
    }

    stageEl.classList.remove('kc-running', 'kc-compromised', 'kc-blocked');
    if (derivedState === 'COMPROMISED') {
      compromisedCount += 1;
      stageEl.classList.add('kc-compromised');
      pillEl.innerHTML = uiIcon('shield-alert', 11);
      pillEl.title = 'Layer exploited — active attack detected';
    } else if (derivedState === 'BLOCKED') {
      blockedCount += 1;
      stageEl.classList.add('kc-blocked');
      pillEl.innerHTML = `${uiIcon('shield-check', 11)}<span>${escapeHtml(blockedBy || 'OK')}</span>`;
      pillEl.title = `Blocked by ${blockedBy || 'shield'}`;
    } else {
      pillEl.innerHTML = uiIcon('circle-dot', 11);
      pillEl.title = 'Layer idle — no active exploit';
    }
  }

  if (badge) {
    if (compromisedCount > 0 && blockedCount === 0) {
      badge.className = 'badge badge-attack pe-pill-icon';
      badge.innerHTML = `${uiIcon('flame', 11)}<span>${compromisedCount}/3 EXPLOITED</span>`;
      badge.title = `${compromisedCount} of 3 defense layers currently exploited`;
    } else if (blockedCount > 0 && compromisedCount === 0) {
      badge.className = 'badge badge-shield pe-pill-icon';
      badge.innerHTML = `${uiIcon('shield-check', 11)}<span>${blockedCount}/3 DEFENDED</span>`;
      badge.title = `${blockedCount} of 3 defense layers actively defending`;
    } else if (compromisedCount > 0 || blockedCount > 0) {
      badge.className = 'badge badge-mitm pe-pill-icon';
      badge.innerHTML = `${uiIcon('zap', 11)}<span>${blockedCount} BLK / ${compromisedCount} EXP</span>`;
      badge.title = `${blockedCount} blocked, ${compromisedCount} exploited`;
    } else {
      badge.className = 'badge badge-normal pe-pill-icon';
      badge.innerHTML = `${uiIcon('circle-dot', 11)}<span>STANDBY</span>`;
      badge.title = '3-layer defense standby';
    }
  }
}

async function enableAllThreeShields() {
  const btn = document.getElementById('btn-enable-all-shields');
  if (btn) btn.disabled = true;
  try {
    await Promise.all([
      fetch('/api/defense/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ layer: 'l1', enabled: true }),
      }),
      fetch('/api/defense/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ layer: 'l2', enabled: true }),
      }),
      fetch('/api/defense/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ layer: 'l3', enabled: true }),
      }),
    ]);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/**
 * W6-T1: Nút bấm "Reset Lab 1-Chạm" (1-Touch Clean State Reset)
 */
async function triggerOneTouchLabReset() {
  if (state.isResettingLab) return;
  if (state.edgeCases.runningCaseIds.size > 0 || state.edgeCases.runningScenario) {
    showEdgeCaseFeedback('Đang chạy Edge Case — vui lòng đợi hoàn tất trước khi Reset Lab.', true);
    return;
  }

  state.isResettingLab = true;
  const btn = document.getElementById('btn-reset-state');
  const ecResetBtn = document.getElementById('btn-ec-reset-lab');
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span class="btn-glow"></span>${uiIcon('loader-2', 14, 'pe-spin')}`;
    btn.title = 'Resetting lab state...';
    btn.setAttribute('aria-label', 'Resetting lab');
  }
  if (ecResetBtn) {
    ecResetBtn.disabled = true;
    ecResetBtn.innerHTML = uiIcon('loader-2', 13, 'pe-spin');
    ecResetBtn.title = 'Resetting lab state...';
    ecResetBtn.setAttribute('aria-label', 'Resetting lab');
  }
  try {
    const res = await fetch('/api/lab/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await res.json();
    if (res.ok && data.reset_summary) {
      showResetToastBanner(data.reset_summary, data.message);
    }
  } catch {
    fetch('/api/telemetry/clear', { method: 'DELETE' }).catch(() => {});
  } finally {
    state.isResettingLab = false;
    const anyCaseRunning =
      state.edgeCases.runningCaseIds.size > 0 || Boolean(state.edgeCases.runningScenario);
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = `<span class="btn-glow"></span>${uiIcon('rotate-ccw', 14)}`;
      btn.title = 'Reset lab state, counters, and active shields';
      btn.setAttribute('aria-label', 'Reset lab');
    }
    if (ecResetBtn) {
      ecResetBtn.disabled = anyCaseRunning;
      ecResetBtn.innerHTML = uiIcon('rotate-ccw', 13);
      ecResetBtn.title = 'Reset lab and clear edge-case results';
      ecResetBtn.setAttribute('aria-label', 'Reset lab');
    }
  }
}

function showResetToastBanner(summary, message) {
  const banner = document.getElementById('reset-toast-banner');
  const titleEl = document.getElementById('reset-toast-title');
  const detailsEl = document.getElementById('reset-toast-details');
  if (!banner) return;

  const elapsed = summary && typeof summary.elapsed_ms === 'number' ? summary.elapsed_ms : 15;
  const slaLabel = elapsed <= 3000 ? `PASS (<3s SLA: ${elapsed}ms)` : `${elapsed}ms`;
  const m1Status = summary && summary.target_app_reset ? 'Máy 1 Target ✓' : 'Máy 1 Target (Local)';
  const m1Agent = summary && summary.target_agent_reset ? ' · Agent L1/L2 ✓' : '';
  const m2Status = summary && summary.attacker_reset ? ' · Máy 2 Attacker ✓' : '';

  if (titleEl) {
    titleEl.textContent = `3-MACHINE 1-TOUCH LAB RESET COMPLETED · ${slaLabel}`;
  }
  if (detailsEl) {
    detailsEl.textContent =
      message ||
      `Đã đồng bộ 3 máy (${m1Status}${m1Agent}${m2Status} · Máy 3 Monitor ✓): Xóa IP Blocklist, Rule Alerts, Packet Inspector, ARP/lsof & đặt lại 3 Lớp Khiên.`;
  }
  banner.classList.remove('hidden');

  if (state.resetToastTimer) clearTimeout(state.resetToastTimer);
  state.resetToastTimer = setTimeout(() => {
    banner.classList.add('hidden');
  }, 8000);
}

// ==========================================
// 8. F1-T1: 3-MACHINE REAL LAN HEARTBEAT & DYNAMIC ENDPOINT CONFIG
// ==========================================
function formatTargetOnlineLabel() {
  const targetUrl = state.lanConfig && state.lanConfig.endpoints && state.lanConfig.endpoints.target_app_url;
  const targetMachine = state.lanHeartbeat && state.lanHeartbeat.machines && state.lanHeartbeat.machines.target;
  let portLabel = '18000';
  if (targetUrl) {
    try {
      const parsed = new URL(targetUrl);
      portLabel = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
    } catch {
      // keep default
    }
  }
  if (targetMachine && targetMachine.status === 'OFFLINE') {
    return `OFFLINE (:${portLabel})`;
  }
  if (targetMachine && targetMachine.status === 'DEGRADED') {
    return `DEGRADED (:${portLabel})`;
  }
  return `ONLINE (:${portLabel})`;
}

function applyNodesToTopology(nodes) {
  if (!nodes || typeof nodes !== 'object') return;
  state.nodes = {
    ...state.nodes,
    ...nodes,
  };
  const mapping = {
    client: '#node-client .node-ip',
    target: '#node-server .node-ip',
    attacker: '#node-hacker .node-ip',
  };
  for (const [key, selector] of Object.entries(mapping)) {
    const el = document.querySelector(selector);
    if (el && state.nodes[key]) {
      el.textContent = state.nodes[key];
    }
  }
  if (!state.osL7State.reverse_shell.active) {
    const serverStatus = document.getElementById('server-status');
    if (serverStatus) serverStatus.textContent = formatTargetOnlineLabel();
  }
}

function applyLanConfigUpdate(payload) {
  if (!payload) return;
  if (payload.lan_config) {
    state.lanConfig = payload.lan_config;
  }
  if (Array.isArray(payload.detected_monitor_ips)) {
    state.detectedMonitorIps = payload.detected_monitor_ips;
  }
  if (payload.nodes) {
    applyNodesToTopology(payload.nodes);
  } else if (state.lanConfig && state.lanConfig.endpoints) {
    const ep = state.lanConfig.endpoints;
    applyNodesToTopology({
      client: ep.client_ip,
      target: ep.target_ip,
      attacker: ep.attacker_ip,
      monitor: ep.monitor_ip,
    });
  }

  const modeBadge = document.getElementById('lan-mode-badge');
  if (modeBadge && state.lanConfig) {
    modeBadge.textContent = (state.lanConfig.deployment_mode || 'lan-3-machines').toUpperCase();
  }

  // Cập nhật IP ngay trên thanh Heartbeat Strip
  if (state.lanConfig && state.lanConfig.endpoints) {
    const ep = state.lanConfig.endpoints;
    const ipTarget = document.getElementById('lan-ip-target');
    const ipAttacker = document.getElementById('lan-ip-attacker');
    const ipMonitor = document.getElementById('lan-ip-monitor');
    if (ipTarget) ipTarget.textContent = ep.target_ip;
    if (ipAttacker) ipAttacker.textContent = ep.attacker_ip;
    if (ipMonitor) ipMonitor.textContent = `${ep.monitor_ip}:${ep.monitor_port}`;
  }

  const modal = document.getElementById('lan-config-modal');
  if (modal && !modal.classList.contains('hidden')) {
    populateLanConfigForm();
  }
}

function formatAttackerStatusLabel() {
  const attackerMachine =
    state.lanHeartbeat && state.lanHeartbeat.machines && state.lanHeartbeat.machines.attacker;
  if (!attackerMachine) return 'STANDBY';
  if (attackerMachine.status === 'ONLINE') return 'ONLINE (READY)';
  if (attackerMachine.status === 'DEGRADED') return 'DEGRADED';
  return 'OFFLINE / STANDBY';
}

function updateLanHeartbeatUI(snapshot) {
  if (!snapshot || !snapshot.machines) return;
  state.lanHeartbeat = snapshot;
  if (Array.isArray(snapshot.detected_monitor_ips)) {
    state.detectedMonitorIps = snapshot.detected_monitor_ips;
  }

  const modeBadge = document.getElementById('lan-mode-badge');
  if (modeBadge && snapshot.deployment_mode) {
    modeBadge.textContent = snapshot.deployment_mode.toUpperCase();
  }

  for (const id of ['target', 'attacker', 'monitor']) {
    const m = snapshot.machines[id];
    if (!m) continue;
    const statusClass = (m.status || 'UNKNOWN').toLowerCase();
    const led = document.getElementById(`lan-led-${id}`);
    const ipEl = document.getElementById(`lan-ip-${id}`);
    const statusEl = document.getElementById(`lan-status-${id}`);
    const rttEl = document.getElementById(`lan-rtt-${id}`);

    if (led) led.className = `lan-led ${statusClass}`;
    if (ipEl) {
      ipEl.textContent =
        id === 'monitor' && state.lanConfig && state.lanConfig.endpoints
          ? `${m.ip}:${state.lanConfig.endpoints.monitor_port}`
          : m.ip;
    }
    if (statusEl) {
      statusEl.className = `lan-stat-badge ${statusClass}`;
      statusEl.textContent = m.status || 'UNKNOWN';
    }
    if (rttEl) {
      if (id === 'monitor') {
        rttEl.textContent = 'WHITELIST';
      } else {
        rttEl.textContent = typeof m.rtt_ms === 'number' ? `${m.rtt_ms} ms` : '-- ms';
      }
    }
  }

  // Cập nhật trạng thái node trên Topology Canvas theo sức khỏe LAN thật
  if (!state.osL7State.reverse_shell.active) {
    const serverStatus = document.getElementById('server-status');
    if (serverStatus) serverStatus.textContent = formatTargetOnlineLabel();
  }
  const hackerStatus = document.getElementById('hacker-status');
  const attackerMachine = snapshot.machines.attacker;
  // Không ghi đè trạng thái MITM INTERCEPTING khi S5 ARP Spoofing đang kích hoạt
  if (hackerStatus && attackerMachine && !state.networkState.mitm_active) {
    hackerStatus.textContent = formatAttackerStatusLabel();
  }

  renderLanHealthCards(snapshot);
}

function renderLanHealthCards(snapshot) {
  const wrap = document.getElementById('lan-health-table-wrap');
  const lastProbeEl = document.getElementById('lan-last-probe-time');
  if (!wrap || !snapshot || !snapshot.machines) return;

  if (lastProbeEl && snapshot.updated_at) {
    lastProbeEl.textContent = `Cập nhật: ${new Date(snapshot.updated_at).toLocaleTimeString()}`;
  }

  const order = ['target', 'attacker', 'monitor'];
  wrap.innerHTML = order
    .map((key) => {
      const m = snapshot.machines[key];
      if (!m) return '';
      const cls = (m.status || 'UNKNOWN').toLowerCase();
      const rttText = typeof m.rtt_ms === 'number' ? `${m.rtt_ms} ms` : '--';
      const servicesHtml = (m.services || [])
        .map((svc) => {
          const sCls = (svc.status || 'UNKNOWN').toLowerCase();
          return `
            <div class="lan-subservice-row">
              <div>
                <div class="lan-subservice-name">${escapeHtml(svc.name)}</div>
                ${svc.detail ? `<div class="lan-subservice-detail">${escapeHtml(truncate(svc.detail, 42))}</div>` : ''}
              </div>
              <span class="lan-stat-badge ${sCls}">${escapeHtml(svc.status)}</span>
            </div>
          `;
        })
        .join('');

      return `
        <div class="lan-health-card">
          <div class="lan-health-card-head">
            <span class="lan-health-card-title">${escapeHtml(m.machine_label)}</span>
            <span class="lan-stat-badge ${cls}">${escapeHtml(m.status)} · ${rttText}</span>
          </div>
          <div class="lan-health-card-ep">${escapeHtml(m.endpoint)}</div>
          <div class="lan-subservice-list">${servicesHtml}</div>
        </div>
      `;
    })
    .join('');
}

function populateLanConfigForm() {
  const cfg = state.lanConfig;
  if (!cfg || !cfg.endpoints) return;
  const ep = cfg.endpoints;

  const setVal = (id, value) => {
    const el = document.getElementById(id);
    if (el) el.value = value ?? '';
  };

  setVal('lan-input-mode', cfg.deployment_mode || 'lan-3-machines');
  setVal('lan-input-monitor-ip', ep.monitor_ip);
  setVal('lan-input-target-ip', ep.target_ip);
  setVal('lan-input-target-url', ep.target_app_url);
  setVal('lan-input-target-agent-url', ep.target_agent_url);
  setVal('lan-input-client-ip', ep.client_ip);
  setVal('lan-input-attacker-ip', ep.attacker_ip);
  setVal('lan-input-attacker-url', ep.attacker_url);

  const srcBadge = document.getElementById('lan-config-source-badge');
  if (srcBadge) {
    srcBadge.textContent = `SOURCE: ${(cfg.config_source || 'env').toUpperCase()}`;
  }

  const wlEl = document.getElementById('lan-whitelist-display');
  if (wlEl) {
    wlEl.textContent = (ep.whitelist_ips || []).join(', ');
  }

  const chipsWrap = document.getElementById('lan-detected-ip-chips');
  if (chipsWrap) {
    chipsWrap.replaceChildren();
    for (const ip of state.detectedMonitorIps || []) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'lan-ip-chip';
      btn.textContent = ip;
      btn.title = 'Click để áp dụng IP này cho Máy 3 (Monitor) & Client mặc định';
      btn.addEventListener('click', () => {
        setVal('lan-input-monitor-ip', ip);
        setVal('lan-input-client-ip', ip);
      });
      chipsWrap.appendChild(btn);
    }
  }
}

function showLanFeedback(message, isError = false) {
  const box = document.getElementById('lan-config-feedback');
  if (!box) return;
  box.textContent = message;
  box.className = `lan-config-feedback ${isError ? 'is-error' : 'is-success'}`;
}

async function openLanConfigModal() {
  const modal = document.getElementById('lan-config-modal');
  if (!modal) return;
  const feedback = document.getElementById('lan-config-feedback');
  if (feedback) feedback.classList.add('hidden');
  modal.classList.remove('hidden');

  try {
    const [cfgRes, statusRes] = await Promise.all([
      fetch('/api/lan/config'),
      fetch('/api/lan/status'),
    ]);
    if (cfgRes.ok) {
      const cfgData = await cfgRes.json();
      applyLanConfigUpdate(cfgData);
    }
    if (statusRes.ok) {
      const stData = await statusRes.json();
      if (stData.heartbeat) updateLanHeartbeatUI(stData.heartbeat);
    }
  } catch {
    // Fallback dùng state hiện có trong bộ nhớ
  }
  populateLanConfigForm();
  if (state.lanHeartbeat) renderLanHealthCards(state.lanHeartbeat);
}

function closeLanConfigModal() {
  const modal = document.getElementById('lan-config-modal');
  if (modal) modal.classList.add('hidden');
}

function syncHostIntoUrlInput(ipInputId, urlInputId, defaultPort) {
  const ipEl = document.getElementById(ipInputId);
  const urlEl = document.getElementById(urlInputId);
  if (!ipEl || !urlEl) return;
  const ip = ipEl.value.trim();
  if (!ip) return;
  try {
    const parsed = new URL(urlEl.value.trim() || `http://${ip}:${defaultPort}`);
    const port = parsed.port ? `:${parsed.port}` : `:${defaultPort}`;
    urlEl.value = `${parsed.protocol}//${ip}${port}`;
  } catch {
    urlEl.value = `http://${ip}:${defaultPort}`;
  }
}

async function triggerLanProbe() {
  const btns = [
    document.getElementById('btn-lan-probe'),
    document.getElementById('btn-lan-modal-probe'),
  ].filter(Boolean);
  btns.forEach((b) => {
    b.disabled = true;
    b.dataset.prevText = b.textContent;
    b.textContent = 'PROBING...';
  });
  try {
    const res = await fetch('/api/lan/probe', { method: 'POST' });
    const data = await res.json();
    if (res.ok && data.heartbeat) {
      updateLanHeartbeatUI(data.heartbeat);
      showLanFeedback('Đã kiểm tra kết nối tới Máy 1 (Target) & Máy 2 (Attacker) thành công.');
    }
  } catch (err) {
    showLanFeedback(`Không thể probe kết nối LAN: ${err.message}`, true);
  } finally {
    btns.forEach((b) => {
      b.disabled = false;
      if (b.dataset.prevText) b.textContent = b.dataset.prevText;
    });
  }
}

async function submitLanConfigForm(event) {
  event.preventDefault();
  const saveBtn = document.getElementById('btn-lan-save');
  if (saveBtn) saveBtn.disabled = true;

  const payload = {
    deployment_mode: document.getElementById('lan-input-mode')?.value,
    monitor_ip: document.getElementById('lan-input-monitor-ip')?.value.trim(),
    target_ip: document.getElementById('lan-input-target-ip')?.value.trim(),
    target_app_url: document.getElementById('lan-input-target-url')?.value.trim(),
    target_agent_url: document.getElementById('lan-input-target-agent-url')?.value.trim(),
    client_ip: document.getElementById('lan-input-client-ip')?.value.trim(),
    attacker_ip: document.getElementById('lan-input-attacker-ip')?.value.trim(),
    attacker_url: document.getElementById('lan-input-attacker-url')?.value.trim(),
  };

  try {
    const res = await fetch('/api/lan/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.message || 'Cập nhật cấu hình LAN thất bại.');
    }
    applyLanConfigUpdate(data);
    showLanFeedback('Đã lưu & áp dụng cấu hình IP LAN 3 máy (đã đồng bộ sang TargetDefense & Heartbeat).');
    await triggerLanProbe();
  } catch (err) {
    showLanFeedback(err.message || 'Lỗi khi lưu cấu hình LAN.', true);
  } finally {
    if (saveBtn) saveBtn.disabled = false;
  }
}

// ==========================================
// 9. F2-T1: DETECTION RULES ENGINE, LIVE PACKET INSPECTOR & RULE ALERTS UI
// ==========================================
function applyDetectionSnapshot(snapshot) {
  if (!snapshot) return;
  if (Array.isArray(snapshot.rules)) state.detectionRules = snapshot.rules;
  if (Array.isArray(snapshot.rule_hits)) state.ruleHits = snapshot.rule_hits.slice(-200);
  if (snapshot.rule_stats) state.ruleStats = snapshot.rule_stats;
  if (Array.isArray(snapshot.captured_packets)) state.capturedPackets = snapshot.captured_packets.slice(-300);
  if (snapshot.packet_stats) state.packetStats = snapshot.packet_stats;

  renderDetectionKpis();
  renderLivePacketInspector();
  renderRuleAlertsFeed();
  renderRulesCatalogTable();
  renderAnalyticsDashboard();
  updateKillChainUI(state.killChain);
}

function handlePacketCaptureUpdate(payload) {
  if (!payload) return;
  if (Array.isArray(payload.packets) && payload.packets.length > 0) {
    state.capturedPackets.push(...payload.packets);
    state.perf.packetsThisSecond += payload.packets.length;
    if (state.capturedPackets.length > 300) {
      state.capturedPackets = state.capturedPackets.slice(-300);
    }
  }
  if (payload.packet_stats) {
    state.packetStats = payload.packet_stats;
  }
  state.perf.dirtyPackets = true;
  schedulePerfFlush();
}

function handleRuleHitUpdate(payload) {
  if (!payload) return;
  if (Array.isArray(payload.hits) && payload.hits.length > 0) {
    state.ruleHits.push(...payload.hits);
    if (state.ruleHits.length > 200) {
      state.ruleHits = state.ruleHits.slice(-200);
    }
    for (const hit of payload.hits) {
      if (isVisibleRuleId(hit.rule_id)) {
        const isMit = Boolean(hit.mitigation_applied && hit.mitigation_applied !== 'NONE');
        recordAnalyticsTrafficEvent(true, isMit);
      }
    }
  }
  if (payload.rule_stats) {
    state.ruleStats = payload.rule_stats;
  }
  state.perf.dirtyRules = true;
  state.perf.dirtyAnalytics = true;
  schedulePerfFlush();
}

function formatDefenseLayerLabel(layer) {
  if (layer === 'L1_NETWORK') return { cls: 'l1', label: 'L1 · NETWORK' };
  if (layer === 'L2_OS') return { cls: 'l2', label: 'L2 · OS KERNEL' };
  return { cls: 'l3', label: 'L3 · APP (L7)' };
}

function computeDemoLayerAnalytics() {
  const rs = state.ruleStats || {};
  const byRule = rs.by_rule || {};
  const visibleHits = (state.ruleHits || []).filter((h) => isVisibleRuleId(h.rule_id));

  // Nhóm tổng số hit theo 3 lớp Demo chốt (S1 L1-SSH-001 quy về nhóm L2 OS theo bảng 1.1)
  const l1Total = (byRule['L1-SYN-001'] || 0) + (byRule['L1-ARP-001'] || 0);
  const l2Total = (byRule['L2-FD-001'] || 0) + (byRule['L1-SSH-001'] || 0);
  const l3Total = (byRule['L7-SQLI-001'] || 0) + (byRule['L7-DOS-001'] || 0);

  // Tính tỷ lệ mitigated/unmitigated từ backend ruleStats nếu có, đối chiếu thêm từ visibleHits
  let l1Blocked = 0;
  let l1Exploited = 0;
  let l2Blocked = 0;
  let l2Exploited = 0;
  let l3Blocked = 0;
  let l3Exploited = 0;

  for (const h of visibleHits) {
    const mit = Boolean(h.mitigation_applied && h.mitigation_applied !== 'NONE');
    const demoLayer = getDemoLayerForRule({ rule_id: h.rule_id, defense_layer: h.defense_layer });
    if (demoLayer === 'L1_NETWORK') {
      if (mit) l1Blocked += 1;
      else l1Exploited += 1;
    } else if (demoLayer === 'L2_OS') {
      if (mit) l2Blocked += 1;
      else l2Exploited += 1;
    } else {
      if (mit) l3Blocked += 1;
      else l3Exploited += 1;
    }
  }

  // Nếu có suppressed_hits từ Adaptive Cooldown (tổng by_rule > visibleHits.length), scale nhẹ giữ nguyên tỷ lệ thực tế
  const scaleLayer = (total, blocked, exploited) => {
    const sample = blocked + exploited;
    if (total <= sample) return { total: sample, blocked, exploited };
    if (sample === 0) return { total, blocked: 0, exploited: total };
    const ratio = blocked / sample;
    const scaledBlocked = Math.round(total * ratio);
    return { total, blocked: scaledBlocked, exploited: Math.max(0, total - scaledBlocked) };
  };

  const l1 = scaleLayer(l1Total, l1Blocked, l1Exploited);
  const l2 = scaleLayer(l2Total, l2Blocked, l2Exploited);
  const l3 = scaleLayer(l3Total, l3Blocked, l3Exploited);
  const totalAttacks = l1.total + l2.total + l3.total;
  const totalBlocked = l1.blocked + l2.blocked + l3.blocked;
  const totalExploited = l1.exploited + l2.exploited + l3.exploited;
  const blockRatePct = totalAttacks > 0 ? Math.round((totalBlocked / totalAttacks) * 1000) / 10 : 0;

  return { l1, l2, l3, totalAttacks, totalBlocked, totalExploited, blockRatePct };
}

function renderDetectionKpis() {
  const ps = state.packetStats || {};
  const analytics = computeDemoLayerAnalytics();
  const visibleRules = (state.detectionRules || []).filter((r) => isVisibleRuleId(r.rule_id));
  const activeVisibleCount = visibleRules.filter((r) => r.enabled).length;
  const totalVisibleCount = visibleRules.length || 6;

  const setText = (id, text) => {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  };

  setText('pr-stat-observed', String(ps.observed_count || 0));
  setText(
    'pr-stat-sources',
    `PCAP Agent: ${ps.pcap_agent_packets || 0} · HTTP L7: ${ps.l7_derived_packets || 0}`,
  );
  setText('pr-stat-flagged', String(ps.flagged_count || 0));
  setText(
    'pr-stat-layer-hits',
    `L1 NET: ${analytics.l1.total} · L2 OS: ${analytics.l2.total} · L3 APP: ${analytics.l3.total}`,
  );
  setText('pr-stat-dropped', String(ps.dropped_count || 0));
  setText('pr-stat-total-pkts', `Tổng gói tin đã đọc: ${ps.total_packets || 0}`);
  setText('pr-stat-total-hits', String(analytics.totalAttacks));
  setText('pr-active-rules-pill', `${activeVisibleCount} / ${totalVisibleCount} ON`);

  const tabBadge = document.getElementById('pe-rules-hit-badge');
  if (tabBadge) {
    tabBadge.textContent = `${analytics.totalAttacks} HITS`;
  }
}

function renderLivePacketInspector() {
  const tbody = document.getElementById('pr-packet-tbody');
  const countBadge = document.getElementById('pr-packet-count-badge');
  if (!tbody) return;

  const { protocol, verdict, search } = state.packetFilters;
  const filtered = state.capturedPackets.filter((pkt) => {
    if (!isVisiblePacket(pkt)) return false;
    if (protocol !== 'ALL' && String(pkt.protocol).toUpperCase() !== protocol) return false;
    if (verdict !== 'ALL' && pkt.verdict !== verdict) return false;
    if (search) {
      const hay = `${pkt.src_ip} ${pkt.dst_ip} ${pkt.protocol} ${pkt.matched_rule_id || ''} ${pkt.http_path || ''} ${pkt.payload_preview || ''} ${pkt.wireshark_filter || ''}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  if (countBadge) {
    countBadge.textContent = `${filtered.length} packets`;
  }

  if (filtered.length === 0) {
    tbody.innerHTML = `
      <tr class="empty-row">
        <td colspan="6">Không có gói tin phù hợp bộ lọc hiện tại.</td>
      </tr>
    `;
    return;
  }

  const recent = filtered.slice(-80).reverse();
  tbody.replaceChildren();

  for (const pkt of recent) {
    const tr = document.createElement('tr');
    const verdictCls = (pkt.verdict || 'OBSERVED').toLowerCase();
    tr.className = `pr-row-pkt pr-row-${verdictCls}`;
    tr.addEventListener('click', (e) => {
      if (e.target && e.target.closest('.pr-ws-btn')) return;
      openInspectorModal(pkt);
    });

    const timeStr = pkt.timestamp ? new Date(pkt.timestamp).toLocaleTimeString() : '--';
    const srcEndpoint = pkt.src_port ? `${pkt.src_ip}:${pkt.src_port}` : pkt.src_ip;
    const dstEndpoint = pkt.dst_port ? `${pkt.dst_ip}:${pkt.dst_port}` : pkt.dst_ip;
    const isPcap = pkt.capture_node !== 'l7-http-interceptor';
    const infoBits = [];
    if (Array.isArray(pkt.tcp_flags) && pkt.tcp_flags.length) infoBits.push(`[${pkt.tcp_flags.join(',')}]`);
    if (pkt.arp_opcode) infoBits.push(`ARP ${pkt.arp_opcode}`);
    if (pkt.http_method && pkt.http_path) infoBits.push(`${pkt.http_method} ${pkt.http_path}`);
    if (pkt.payload_preview) infoBits.push(truncate(pkt.payload_preview, 54));
    const infoText = infoBits.join(' · ') || `${pkt.length_bytes || 0} bytes (${pkt.iface || 'eth0'})`;

    const wsFilter = pkt.wireshark_filter || '';
    const ruleHtml = pkt.matched_rule_id
      ? `<span class="pr-rule-id-chip">${escapeHtml(pkt.matched_rule_id)}</span>`
      : '<span class="lan-meta-time">Clean traffic</span>';

    tr.innerHTML = `
      <td>${escapeHtml(timeStr)}</td>
      <td>
        <span class="pr-osi-badge">L${escapeHtml(pkt.osi_layer)}</span>
        <strong>${escapeHtml(pkt.protocol)}</strong>
        <div><span class="pr-src-tag">${isPcap ? 'PCAP' : 'L7'}</span></div>
      </td>
      <td>
        <div>${escapeHtml(srcEndpoint)}</div>
        <div class="lan-meta-time">→ ${escapeHtml(dstEndpoint)}</div>
      </td>
      <td>${escapeHtml(truncate(infoText, 76))}</td>
      <td>
        <span class="pr-verdict-pill ${verdictCls}">${escapeHtml(pkt.verdict)}</span>
        ${pkt.blocked_by_layer ? `<div class="lan-meta-time">${escapeHtml(pkt.blocked_by_layer)}</div>` : ''}
      </td>
      <td>
        <div>${ruleHtml}</div>
        ${wsFilter ? `<button type="button" class="pr-ws-btn" title="Copy Wireshark Display Filter: ${escapeHtml(wsFilter)}">WS: ${escapeHtml(wsFilter)}</button>` : ''}
      </td>
    `;

    const wsBtn = tr.querySelector('.pr-ws-btn');
    if (wsBtn && wsFilter) {
      wsBtn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(wsFilter);
          const prev = wsBtn.textContent;
          wsBtn.innerHTML = `${uiIcon('check', 11)}<span>COPIED</span>`;
          setTimeout(() => {
            wsBtn.textContent = prev;
          }, 1400);
        } catch {
          openInspectorModal({ wireshark_filter: wsFilter, packet: pkt });
        }
      });
    }

    tbody.appendChild(tr);
  }
}

function renderRuleAlertsFeed() {
  const container = document.getElementById('pr-alerts-list');
  const badge = document.getElementById('pr-alerts-count-badge');
  if (!container) return;

  const layerFilter = state.packetFilters.alertLayer;
  const filtered = state.ruleHits.filter((hit) => {
    if (!isVisibleRuleId(hit.rule_id)) return false;
    const demoLayer = getDemoLayerForRule({ rule_id: hit.rule_id, defense_layer: hit.defense_layer });
    if (layerFilter !== 'ALL' && demoLayer !== layerFilter) return false;
    return true;
  });

  if (badge) {
    badge.textContent = `${filtered.length} alerts`;
    badge.className = filtered.length > 0 ? 'badge badge-attack' : 'badge badge-normal';
  }

  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="sniffer-empty">
        Chưa có cảnh báo vi phạm tập luật trong bộ lọc hiện tại.
      </div>
    `;
    return;
  }

  const recent = filtered.slice(-60).reverse();
  container.innerHTML = recent
    .map((hit) => {
      const demoLayer = getDemoLayerForRule({ rule_id: hit.rule_id, defense_layer: hit.defense_layer });
      const layerInfo = formatDefenseLayerLabel(demoLayer);
      const mitigated = hit.mitigation_applied && hit.mitigation_applied !== 'NONE';
      const itemCls = mitigated
        ? 'is-mitigated'
        : hit.severity === 'CRITICAL'
          ? 'sev-critical'
          : '';
      const timeStr = hit.timestamp ? new Date(hit.timestamp).toLocaleTimeString() : '--';
      const osiLabel = hit.osi_layer === 'OS' ? 'OS KERNEL' : `OSI L${hit.osi_layer}`;
      return `
        <div class="pr-alert-item ${itemCls}">
          <div class="pr-alert-head">
            <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;">
              <span class="pr-rule-id-chip">${escapeHtml(hit.rule_id)}</span>
              <span class="pr-layer-chip ${layerInfo.cls}">${layerInfo.label}</span>
              <span class="pr-osi-badge">${escapeHtml(osiLabel)}</span>
            </div>
            <span class="pr-verdict-pill ${mitigated ? 'observed' : 'dropped'}">${escapeHtml(hit.mitigation_applied || 'NONE')}</span>
          </div>
          <div class="pr-alert-title">${escapeHtml(hit.rule_name)}</div>
          <div class="pr-alert-threshold-box">
            <span><strong>Observed:</strong> ${escapeHtml(String(hit.observed_value))}</span>
            <span><strong>Threshold:</strong> ${escapeHtml(String(hit.threshold_value))}</span>
          </div>
          ${hit.payload_preview ? `<div class="pr-alert-payload">${escapeHtml(truncate(hit.payload_preview, 130))}</div>` : ''}
          <div class="pr-alert-meta">
            <span>${escapeHtml(hit.src_ip)} → ${escapeHtml(hit.dst_ip)}</span>
            <div style="display:flex;align-items:center;gap:6px;">
              <button type="button" class="pr-quick-block-btn pe-icon-btn" data-block-ip="${escapeHtml(hit.src_ip)}" data-block-rule="${escapeHtml(hit.rule_id)}" title="Block source IP ${escapeHtml(hit.src_ip)}" aria-label="Block ${escapeHtml(hit.src_ip)}">${uiIcon('ban', 11)}</button>
              <span>${escapeHtml(timeStr)}</span>
            </div>
          </div>
        </div>
      `;
    })
    .join('');

  container.querySelectorAll('.pr-quick-block-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ip = btn.getAttribute('data-block-ip');
      const ruleId = btn.getAttribute('data-block-rule');
      if (ip) {
        manualBlockIpRequest(ip, 'BOTH', `Manual block from Rule Alert (${ruleId || 'SIEM'})`);
      }
    });
  });
}

function renderRulesCatalogTable() {
  const tbody = document.getElementById('pr-catalog-tbody');
  if (!tbody) return;

  const layerFilter = state.packetFilters.catalogLayer;
  // Chỉ hiển thị đúng 6 luật chốt (3 CHÍNH nằm trên cùng, 3 BACKUP gắn nhãn [BACKUP])
  const rules = (state.detectionRules || [])
    .filter((r) => {
      if (!isVisibleRuleId(r.rule_id)) return false;
      const demoLayer = getDemoLayerForRule(r);
      if (layerFilter !== 'ALL' && demoLayer !== layerFilter) return false;
      return true;
    })
    .sort((a, b) => DEMO_RULE_ORDER.indexOf(a.rule_id) - DEMO_RULE_ORDER.indexOf(b.rule_id));

  if (rules.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="7">Không có luật nào trong lớp đã chọn.</td></tr>`;
    return;
  }

  const hitsByRule = (state.ruleStats && state.ruleStats.by_rule) || {};
  tbody.replaceChildren();

  for (const rule of rules) {
    const tr = document.createElement('tr');
    const demoLayer = getDemoLayerForRule(rule);
    const layerInfo = formatDefenseLayerLabel(demoLayer);
    const osiLabel = rule.osi_layer === 'OS' ? 'OS' : `L${rule.osi_layer}`;
    const hitCount = hitsByRule[rule.rule_id] || 0;
    const isPrimary = PRIMARY_RULE_IDS.has(rule.rule_id);
    const tierBadge = isPrimary
      ? '<span class="demo-tier-badge primary">CHÍNH</span>'
      : '<span class="demo-tier-badge backup">[BACKUP]</span>';

    tr.innerHTML = `
      <td><span class="pr-rule-id-chip">${escapeHtml(rule.rule_id)}</span></td>
      <td>
        <strong>${escapeHtml(rule.name)}</strong> ${tierBadge}
        <div class="pr-rule-desc" title="${escapeHtml(rule.description)}">${escapeHtml(rule.description)}</div>
      </td>
      <td><span class="pr-layer-chip ${layerInfo.cls}">${layerInfo.label}</span></td>
      <td><span class="pr-osi-badge">${escapeHtml(osiLabel)}</span></td>
      <td><code>${escapeHtml(rule.threshold_label || String(rule.threshold_value))}</code></td>
      <td><strong>${hitCount}</strong></td>
      <td>
        <button type="button" class="pr-toggle-btn ${rule.enabled ? '' : 'is-off'}" data-rule-id="${escapeHtml(rule.rule_id)}">
          ${rule.enabled ? 'ENABLED' : 'DISABLED'}
        </button>
      </td>
    `;

    const toggleBtn = tr.querySelector('.pr-toggle-btn');
    if (toggleBtn) {
      toggleBtn.addEventListener('click', () => toggleDetectionRule(rule.rule_id, !rule.enabled));
    }
    tbody.appendChild(tr);
  }
}

async function toggleDetectionRule(ruleId, nextEnabled) {
  try {
    const res = await fetch(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: nextEnabled }),
    });
    const data = await res.json();
    if (res.ok && data.rule) {
      state.detectionRules = state.detectionRules.map((r) =>
        r.rule_id === ruleId ? data.rule : r,
      );
      if (data.rule_stats) state.ruleStats = data.rule_stats;
      renderDetectionKpis();
      renderRulesCatalogTable();
    }
  } catch {
    // Ignore transient errors
  }
}

// ==========================================
// 10. F3-T1: AUTO-MITIGATION & ACTIVE IP BLOCKLIST UI CONTROLS
// ==========================================
function updateAutoMitigationUI(autoState) {
  if (!autoState) return;
  state.autoMitigation = {
    ...state.autoMitigation,
    ...autoState,
    active_blocklist: Array.isArray(autoState.active_blocklist) ? autoState.active_blocklist : [],
  };

  const armed = Boolean(state.autoMitigation.enabled);
  const badge = document.getElementById('auto-mit-mode-badge');
  const btn = document.getElementById('btn-toggle-auto-mit');
  const btnText = document.getElementById('auto-mit-btn-text');
  const chkBlock = document.getElementById('chk-auto-block-ip');
  const chkShield = document.getElementById('chk-auto-enable-shield');
  const manualIpInput = document.getElementById('input-manual-block-ip');

  if (badge) {
    badge.innerHTML = `${uiIcon(armed ? 'bot' : 'hand', 10)}<span>${armed ? 'AUTO' : 'MANUAL'}</span>`;
    badge.title = armed ? 'Auto-mitigation armed' : 'Manual mitigation only — auto-defense disabled';
    badge.className = armed ? 'badge badge-shield pe-pill-icon' : 'badge badge-normal pe-pill-icon';
  }
  if (btn) btn.classList.toggle('is-armed', armed);
  if (btnText) {
    btnText.innerHTML = `${uiIcon(armed ? 'zap' : 'zap-off', 12)}<span>AUTO-MIT: ${armed ? 'ON' : 'OFF'}</span>`;
    btnText.className = 'pe-btn-with-icon';
  }
  if (chkBlock) chkBlock.checked = Boolean(state.autoMitigation.auto_block_ip);
  if (chkShield) chkShield.checked = Boolean(state.autoMitigation.auto_enable_shield);
  if (manualIpInput && !manualIpInput.value && state.nodes.attacker && !state.nodes.attacker.includes('--')) {
    manualIpInput.placeholder = `VD: ${state.nodes.attacker} (Máy 2 Attacker)`;
  }

  renderActiveIpBlocklist();
  renderAnalyticsDashboard();
  renderCorrelationIncidents();
}

function renderActiveIpBlocklist() {
  const listEl = document.getElementById('active-ip-blocklist');
  const countEl = document.getElementById('blocklist-count');
  if (!listEl) return;

  const entries = state.autoMitigation.active_blocklist || [];
  if (countEl) countEl.textContent = String(entries.length);

  if (entries.length === 0) {
    listEl.innerHTML = `<div class="blocklist-empty pe-pill-icon" title="No IPs are currently blocked">${uiIcon('shield-check', 12)}<span>Empty</span></div>`;
    return;
  }

  listEl.replaceChildren();
  for (const entry of entries) {
    const isAuto = entry.source === 'AUTO_RULE';
    const row = document.createElement('div');
    row.className = `blocklist-row ${isAuto ? 'is-auto' : ''}`;
    const srcLabel = isAuto ? 'AUTO' : 'MANUAL';
    const fullReason = entry.rule_id ? `[${entry.rule_id}] ${entry.reason}` : (entry.reason || '');
    row.title = `${srcLabel} · ${entry.enforcement || 'BOTH'}${fullReason ? ' — ' + fullReason : ''}`;
    row.innerHTML = `
      <span class="blocklist-ip">${escapeHtml(entry.ip)}</span>
      <span class="blocklist-meta">${escapeHtml(entry.enforcement || 'BOTH')}</span>
      <button type="button" class="blocklist-unblock-btn pe-icon-btn" data-unblock-ip="${escapeHtml(entry.ip)}" title="Unblock ${escapeHtml(entry.ip)}" aria-label="Unblock ${escapeHtml(entry.ip)}">${uiIcon('x', 12)}</button>
    `;
    const unblockBtn = row.querySelector('.blocklist-unblock-btn');
    if (unblockBtn) {
      unblockBtn.addEventListener('click', () => manualUnblockIpRequest(entry.ip));
    }
    listEl.appendChild(row);
  }
}

function showBlocklistFeedback(message, isError = false) {
  const el = document.getElementById('blocklist-feedback');
  if (!el) return;
  if (!isError) {
    el.classList.add('hidden');
    return;
  }
  el.textContent = message;
  el.className = 'blocklist-feedback is-err';
  if (state.blocklistFeedbackTimer) clearTimeout(state.blocklistFeedbackTimer);
  state.blocklistFeedbackTimer = setTimeout(() => {
    el.classList.add('hidden');
    state.blocklistFeedbackTimer = null;
  }, 4500);
}

async function submitAutoMitigationUpdate(patch) {
  try {
    const res = await fetch('/api/defense/auto-mitigation', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    const data = await res.json();
    if (res.ok && data.auto_mitigation) {
      updateAutoMitigationUI(data.auto_mitigation);
      showBlocklistFeedback(data.message || 'Đã cập nhật Auto-Mitigation.');
    }
  } catch (err) {
    showBlocklistFeedback(`Lỗi cập nhật Auto-Mitigation: ${err.message}`, true);
  }
}

async function submitManualBlockIp(event) {
  event.preventDefault();
  const ipInput = document.getElementById('input-manual-block-ip');
  const enfSelect = document.getElementById('select-block-enforcement');
  const ip = ipInput ? ipInput.value.trim() : '';
  const enforcement = enfSelect ? enfSelect.value : 'L1_IPTABLES';
  if (!ip) return;
  const result = await manualBlockIpRequest(ip, enforcement, 'Manual IP block by Admin on God-View Monitor');
  if (result && result.ok && ipInput) ipInput.value = '';
}

async function manualBlockIpRequest(ip, enforcement = 'BOTH', reason = 'Manual IP block') {
  try {
    const res = await fetch('/api/defense/blocklist/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, enforcement, reason }),
    });
    const data = await res.json();
    if (!res.ok) {
      const msg = data.message || 'Không thể chặn IP.';
      showBlocklistFeedback(msg, true);
      return { ok: false, message: msg };
    }
    if (data.auto_mitigation) updateAutoMitigationUI(data.auto_mitigation);
    const syncInfo = `L1:${data.l1_synced ? 'OK' : 'LOCAL'} · L3:${data.l3_synced ? 'OK' : 'LOCAL'}`;
    const okMsg = `Đã chặn thủ công ${ip} (${syncInfo}).`;
    showBlocklistFeedback(okMsg);
    return { ok: true, message: okMsg };
  } catch (err) {
    const errMsg = `Lỗi chặn IP: ${err.message}`;
    showBlocklistFeedback(errMsg, true);
    return { ok: false, message: errMsg };
  }
}

async function manualUnblockIpRequest(ip) {
  try {
    const res = await fetch('/api/defense/blocklist/unblock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    });
    const data = await res.json();
    if (res.ok && data.auto_mitigation) {
      updateAutoMitigationUI(data.auto_mitigation);
      showBlocklistFeedback(`Đã gỡ chặn IP ${ip}.`);
    }
  } catch (err) {
    showBlocklistFeedback(`Lỗi gỡ chặn IP: ${err.message}`, true);
  }
}

async function clearAllBlockedIps() {
  try {
    const res = await fetch('/api/defense/blocklist', { method: 'DELETE' });
    const data = await res.json();
    if (res.ok && data.auto_mitigation) {
      updateAutoMitigationUI(data.auto_mitigation);
      showBlocklistFeedback(data.message || 'Đã xóa toàn bộ IP Blocklist.');
    }
  } catch (err) {
    showBlocklistFeedback(`Lỗi xóa Blocklist: ${err.message}`, true);
  }
}

// ==========================================
// 11. DASHBOARD ANALYTICS, BEFORE/AFTER CHARTS & EXPORT LOG/SNAPSHOT
// ==========================================
function recordAnalyticsTrafficEvent(isAttack, isBlocked) {
  if (!isAttack) return;
  state.analytics.currentSecondAttack += 1;
  if (isBlocked) {
    state.analytics.currentSecondBlocked += 1;
  }
}

function startAnalyticsTimelineTicker() {
  setInterval(() => {
    state.analytics.timeline.push({
      attack: state.analytics.currentSecondAttack,
      blocked: state.analytics.currentSecondBlocked,
    });
    if (state.analytics.timeline.length > 30) {
      state.analytics.timeline.shift();
    }
    state.analytics.currentSecondAttack = 0;
    state.analytics.currentSecondBlocked = 0;
    if (!document.hidden) {
      drawAnalyticsTimelineChart();
    }
  }, 1000);
}

function renderAnalyticsDashboard() {
  const analytics = computeDemoLayerAnalytics();
  const autoEntries = Array.isArray(state.autoMitigation.active_blocklist)
    ? state.autoMitigation.active_blocklist
    : [];
  const autoCount = autoEntries.filter((e) => e.source === 'AUTO_RULE').length;
  const manualCount = autoEntries.length - autoCount;
  const metrics = state.autoMitigation.metrics || {};

  const setText = (id, text) => {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  };

  const setHtml = (id, html, titleText = '') => {
    const el = document.getElementById(id);
    if (el) {
      el.innerHTML = html;
      if (titleText) el.title = titleText;
    }
  };
  const fmtLayerSub = (layer) =>
    `<span class="pe-kpi-icon-row"><span class="pe-kpi-pair" title="Blocked: ${layer.blocked}">${uiIcon('shield-check', 11)} ${layer.blocked}</span><span class="pe-kpi-pair is-exp" title="Exploited: ${layer.exploited}">${uiIcon('shield-alert', 11)} ${layer.exploited}</span></span>`;

  setText('akpi-l1-total', String(analytics.l1.total));
  setHtml('akpi-l1-sub', fmtLayerSub(analytics.l1), `Blocked: ${analytics.l1.blocked} · Exploited: ${analytics.l1.exploited}`);
  setText('akpi-l2-total', String(analytics.l2.total));
  setHtml('akpi-l2-sub', fmtLayerSub(analytics.l2), `Blocked: ${analytics.l2.blocked} · Exploited: ${analytics.l2.exploited}`);
  setText('akpi-l3-total', String(analytics.l3.total));
  setHtml('akpi-l3-sub', fmtLayerSub(analytics.l3), `Blocked: ${analytics.l3.blocked} · Exploited: ${analytics.l3.exploited}`);

  setText('akpi-block-rate', `${analytics.blockRatePct}%`);
  setHtml(
    'akpi-blocklist-split',
    `<span class="pe-kpi-icon-row"><span class="pe-kpi-pair" title="Banned IPs: ${autoEntries.length}">${uiIcon('ban', 11)} ${autoEntries.length}</span><span class="pe-kpi-pair" title="Auto-blocked: ${autoCount}">${uiIcon('zap', 11)} ${autoCount}</span><span class="pe-kpi-pair" title="Manually blocked: ${manualCount}">${uiIcon('hand', 11)} ${manualCount}</span></span>`,
    `IP Banned: ${autoEntries.length} (AUTO: ${autoCount} · MANUAL: ${manualCount})`,
  );

  const rateBadge = document.getElementById('analytics-block-rate-badge');
  if (rateBadge) {
    rateBadge.textContent = `BLOCK RATE: ${analytics.blockRatePct}%`;
    rateBadge.className =
      analytics.totalAttacks === 0
        ? 'badge badge-normal'
        : analytics.blockRatePct >= 70
          ? 'badge badge-shield'
          : 'badge badge-attack';
  }

  const lastLat = typeof metrics.last_reaction_ms === 'number' ? `${metrics.last_reaction_ms} ms` : '-- ms';
  const avgLat = typeof metrics.avg_reaction_ms === 'number' ? `${metrics.avg_reaction_ms} ms` : '-- ms';
  setText('akpi-auto-latency', lastLat);
  setText('akpi-auto-latency-sub', `Avg: ${avgLat} · Actions: ${metrics.total_auto_actions || 0}`);

  drawAnalyticsLayerChart(analytics);
  drawAnalyticsTimelineChart();
}

function drawAnalyticsLayerChart(analytics) {
  const svg = document.getElementById('analytics-layer-chart');
  if (!svg) return;

  const rows = [
    { label: 'L1 · NET (S2/S5)', exploited: analytics.l1.exploited, blocked: analytics.l1.blocked },
    { label: 'L2 · OS (S3/S1)', exploited: analytics.l2.exploited, blocked: analytics.l2.blocked },
    { label: 'L3 · APP (SQLi/DoS)', exploited: analytics.l3.exploited, blocked: analytics.l3.blocked },
  ];
  const maxVal = Math.max(4, ...rows.map((r) => Math.max(r.exploited, r.blocked)));
  const chartX = 128;
  const maxBarW = 248;
  const valX = chartX + maxBarW + 8;

  let html = '';
  for (let i = 0; i <= 4; i++) {
    const gx = chartX + (maxBarW * i) / 4;
    html += `<line x1="${gx}" y1="6" x2="${gx}" y2="118" stroke="#E2E8F0" stroke-width="1" stroke-dasharray="3 3"/>`;
  }

  rows.forEach((row, idx) => {
    const yBase = 14 + idx * 37;
    const expW = row.exploited > 0 ? Math.max(6, Math.round((row.exploited / maxVal) * maxBarW)) : 0;
    const blkW = row.blocked > 0 ? Math.max(6, Math.round((row.blocked / maxVal) * maxBarW)) : 0;
    const expColor = row.exploited > 0 ? '#991B1B' : '#94A3B8';
    const blkColor = row.blocked > 0 ? '#0B3AA8' : '#94A3B8';

    html += `<text x="6" y="${yBase + 16}" font-size="10" font-weight="700" fill="#334155" font-family="JetBrains Mono, monospace">${escapeHtml(row.label)}</text>`;
    html += `<rect x="${chartX}" y="${yBase}" width="${maxBarW}" height="10" rx="2" fill="#F1F5F9"/>`;
    html += `<rect x="${chartX}" y="${yBase + 13}" width="${maxBarW}" height="10" rx="2" fill="#F1F5F9"/>`;
    if (expW > 0) html += `<rect x="${chartX}" y="${yBase}" width="${expW}" height="10" rx="2" fill="#EF4444"/>`;
    html += `<text x="${valX}" y="${yBase + 8.5}" font-size="9.5" font-weight="700" fill="${expColor}" font-family="JetBrains Mono, monospace">${row.exploited}</text>`;
    if (blkW > 0) html += `<rect x="${chartX}" y="${yBase + 13}" width="${blkW}" height="10" rx="2" fill="#0B3AA8"/>`;
    html += `<text x="${valX}" y="${yBase + 21.5}" font-size="9.5" font-weight="700" fill="${blkColor}" font-family="JetBrains Mono, monospace">${row.blocked}</text>`;
  });

  svg.innerHTML = html;
}

function drawAnalyticsTimelineChart() {
  const c = document.getElementById('analytics-timeline-canvas');
  if (!c) return;
  const g = c.getContext('2d');
  if (!g) return;

  const w = c.width;
  const h = c.height;
  const padL = 28;
  const padR = 10;
  const padT = 12;
  const padB = 18;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  g.clearRect(0, 0, w, h);
  g.fillStyle = '#FAFCFF';
  g.fillRect(0, 0, w, h);

  const series = state.analytics.timeline;
  const maxY = Math.max(5, ...series.map((pt) => Math.max(pt.attack, pt.blocked)));

  // Grid ngang
  g.strokeStyle = '#E3E9F3';
  g.lineWidth = 1;
  g.font = '600 9px "JetBrains Mono", monospace';
  g.fillStyle = '#7D96C6';
  for (let i = 0; i <= 2; i++) {
    const gy = padT + (plotH * i) / 2;
    g.beginPath();
    g.moveTo(padL, gy);
    g.lineTo(w - padR, gy);
    g.stroke();
    const labelVal = Math.round(maxY * (1 - i / 2));
    g.fillText(String(labelVal), 4, gy + 3);
  }

  const drawSeries = (key, stroke, fill) => {
    const stepX = plotW / Math.max(1, series.length - 1);
    g.beginPath();
    series.forEach((pt, idx) => {
      const px = padL + idx * stepX;
      const py = padT + plotH - (pt[key] / maxY) * plotH;
      if (idx === 0) g.moveTo(px, py);
      else g.lineTo(px, py);
    });
    g.strokeStyle = stroke;
    g.lineWidth = 2;
    g.stroke();

    // Fill area nhẹ dưới đường biểu đồ
    g.lineTo(padL + (series.length - 1) * stepX, padT + plotH);
    g.lineTo(padL, padT + plotH);
    g.closePath();
    g.fillStyle = fill;
    g.fill();
  };

  drawSeries('attack', '#EF4444', 'rgba(239, 68, 68, 0.14)');
  drawSeries('blocked', '#1D4ED8', 'rgba(29, 78, 216, 0.16)');

  // Nhãn trục X
  g.fillStyle = '#7D96C6';
  g.fillText('-30s', padL, h - 4);
  g.fillText('-15s', padL + plotW / 2 - 10, h - 4);
  g.fillText('NOW', w - padR - 22, h - 4);
}

function buildExportTimestamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function triggerFileDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function buildSessionExportPayload() {
  const analytics = computeDemoLayerAnalytics();
  const visibleLogs = state.logs.filter((l) => isVisibleAttackTag(l && l.attack_tag));
  const visibleHits = state.ruleHits.filter((h) => isVisibleRuleId(h.rule_id));
  const blocklist = Array.isArray(state.autoMitigation.active_blocklist)
    ? state.autoMitigation.active_blocklist
    : [];
  const autoCount = blocklist.filter((b) => b.source === 'AUTO_RULE').length;
  const manualCount = blocklist.length - autoCount;

  return {
    exported_at: new Date().toISOString(),
    system: 'PBL4 God-View SIEM Hub (3-Layer Defense-in-Depth)',
    kpi_summary: {
      total_attacks: analytics.totalAttacks,
      blocked_attacks: analytics.totalBlocked,
      exploited_attacks: analytics.totalExploited,
      block_rate_pct: analytics.blockRatePct,
      by_layer: {
        L1_NETWORK: analytics.l1,
        L2_OS: analytics.l2,
        L3_APP: analytics.l3,
      },
      active_blocklist_total: blocklist.length,
      active_blocklist_auto: autoCount,
      active_blocklist_manual: manualCount,
      auto_mitigation_enabled: Boolean(state.autoMitigation.enabled),
      auto_mitigation_last_latency_ms: state.autoMitigation.metrics?.last_reaction_ms ?? null,
      auto_mitigation_avg_latency_ms: state.autoMitigation.metrics?.avg_reaction_ms ?? null,
    },
    defense_shields: {
      l1_network: state.defenseL1Active,
      l2_os: state.defenseL2Active,
      l3_app: state.defenseL3Active,
      l3_subflags: state.defenseL3Subflags,
    },
    active_blocklist: blocklist,
    rule_stats: state.ruleStats,
    rule_hits: visibleHits,
    packet_flow_logs: visibleLogs,
  };
}

function exportSessionJson() {
  const payload = buildSessionExportPayload();
  const filename = `godview-snapshot-${buildExportTimestamp()}.json`;
  triggerFileDownload(filename, JSON.stringify(payload, null, 2), 'application/json;charset=utf-8');
}

function csvCell(value) {
  const str = String(value ?? '');
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function exportSessionCsv() {
  const data = buildSessionExportPayload();
  const k = data.kpi_summary;
  const lines = [];

  lines.push('=== KPI SUMMARY ===');
  lines.push('Metric,Value');
  lines.push(`Exported At,${csvCell(data.exported_at)}`);
  lines.push(`Total Attacks,${k.total_attacks}`);
  lines.push(`Blocked Attacks,${k.blocked_attacks}`);
  lines.push(`Exploited Attacks,${k.exploited_attacks}`);
  lines.push(`Block Rate (%),${k.block_rate_pct}`);
  lines.push(`L1 Network (Total/Blocked/Exploited),${k.by_layer.L1_NETWORK.total}/${k.by_layer.L1_NETWORK.blocked}/${k.by_layer.L1_NETWORK.exploited}`);
  lines.push(`L2 OS Kernel (Total/Blocked/Exploited),${k.by_layer.L2_OS.total}/${k.by_layer.L2_OS.blocked}/${k.by_layer.L2_OS.exploited}`);
  lines.push(`L3 App L7 (Total/Blocked/Exploited),${k.by_layer.L3_APP.total}/${k.by_layer.L3_APP.blocked}/${k.by_layer.L3_APP.exploited}`);
  lines.push(`Active IP Blocklist (Total/AUTO/MANUAL),${k.active_blocklist_total}/${k.active_blocklist_auto}/${k.active_blocklist_manual}`);
  lines.push(`Auto-Mitigation Avg Latency (ms),${csvCell(k.auto_mitigation_avg_latency_ms ?? 'N/A')}`);
  lines.push('');

  lines.push('=== ACTIVE IP BLOCKLIST ===');
  lines.push('IP,Source,Enforcement,Rule ID,Blocked At,Expires At,Reason');
  for (const b of data.active_blocklist) {
    lines.push(
      [b.ip, b.source, b.enforcement, b.rule_id || '', b.blocked_at, b.expires_at || '', b.reason]
        .map(csvCell)
        .join(','),
    );
  }
  lines.push('');

  lines.push('=== RULE HITS ===');
  lines.push('Timestamp,Rule ID,Layer,Source IP,Observed,Threshold,Mitigation,Payload');
  for (const h of data.rule_hits) {
    lines.push(
      [
        h.timestamp,
        h.rule_id,
        h.defense_layer,
        h.src_ip,
        h.observed_value,
        h.threshold_value,
        h.mitigation_applied,
        h.payload_preview || '',
      ]
        .map(csvCell)
        .join(','),
    );
  }
  lines.push('');

  lines.push('=== PACKET FLOW LOGS ===');
  lines.push('Timestamp,Method,Endpoint,Status,Latency(ms),Source IP,Classification,Defense Action,Payload');
  for (const l of data.packet_flow_logs) {
    const payloadStr = typeof l.payload_summary === 'object' ? JSON.stringify(l.payload_summary) : String(l.payload_summary || '');
    lines.push(
      [
        l.timestamp,
        l.method,
        l.endpoint,
        l.status_code,
        l.response_time ?? 0,
        l.client_ip,
        l.attack_tag || 'NORMAL',
        l.defense_action || '',
        payloadStr,
      ]
        .map(csvCell)
        .join(','),
    );
  }

  // Thêm UTF-8 BOM (\uFEFF) để Excel hiển thị đúng tiếng Việt
  const filename = `godview-report-${buildExportTimestamp()}.csv`;
  triggerFileDownload(filename, '\uFEFF' + lines.join('\r\n'), 'text/csv;charset=utf-8');
}

// ==========================================
// 12. MIX-04: MIX CAMPAIGN STATUS BAR UI
// ==========================================
function updateMixCampaignUI(mixCampaign) {
  state.mixCampaign = mixCampaign || null;
  const bar = document.getElementById('mix-campaign-bar');
  const modeBadge = document.getElementById('mix-mode-badge');
  const stateBadge = document.getElementById('mix-state-badge');
  const idEl = document.getElementById('mix-campaign-id');
  const detailsEl = document.getElementById('mix-bar-details');
  const metaEl = document.getElementById('mix-bar-meta');
  if (!bar) return;

  if (!mixCampaign || !mixCampaign.state || mixCampaign.state === 'IDLE') {
    bar.classList.add('hidden');
    bar.classList.remove(
      'is-concurrent',
      'is-rotation',
      'state-running',
      'state-completed',
      'state-stopped',
      'state-failed',
    );
    return;
  }

  const mode = mixCampaign.mode === 'rotation' ? 'rotation' : 'concurrent';
  const lifecycle = String(mixCampaign.state).toUpperCase();
  const scenarios = (Array.isArray(mixCampaign.scenarios) ? mixCampaign.scenarios : []).filter((sc) =>
    ALLOWED_SCENARIO_IDS.has(String(sc).toUpperCase()),
  );
  const activeSet = new Set(
    (Array.isArray(mixCampaign.active_scenarios) ? mixCampaign.active_scenarios : [])
      .map((sc) => String(sc).toUpperCase())
      .filter((sc) => ALLOWED_SCENARIO_IDS.has(sc)),
  );
  const activeLayers = Array.isArray(mixCampaign.active_layers) ? mixCampaign.active_layers : [];
  const childRuns = Array.isArray(mixCampaign.child_runs) ? mixCampaign.child_runs : [];

  bar.classList.remove(
    'hidden',
    'is-concurrent',
    'is-rotation',
    'state-running',
    'state-completed',
    'state-stopped',
    'state-failed',
  );
  bar.classList.add(mode === 'rotation' ? 'is-rotation' : 'is-concurrent');
  bar.classList.add(`state-${lifecycle.toLowerCase()}`);

  if (modeBadge) {
    modeBadge.textContent = mode === 'rotation' ? 'RAPID ROTATION' : 'CONCURRENT MIX';
  }
  if (stateBadge) {
    stateBadge.textContent = lifecycle;
    if (lifecycle === 'RUNNING') {
      stateBadge.className = 'badge badge-attack';
    } else if (lifecycle === 'COMPLETED') {
      stateBadge.className = 'badge badge-normal';
    } else if (lifecycle === 'FAILED') {
      stateBadge.className = 'badge badge-attack';
    } else {
      stateBadge.className = 'badge badge-shield inactive';
    }
  }
  if (idEl) {
    idEl.textContent = mixCampaign.campaign_id ? `ID: ${mixCampaign.campaign_id}` : 'LIVE CAMPAIGN';
  }

  if (detailsEl) {
    const pieces = [];
    if (mode === 'rotation') {
      const roundNum = typeof mixCampaign.round === 'number' && mixCampaign.round > 0 ? mixCampaign.round : 1;
      const totalRounds =
        typeof mixCampaign.total_rounds === 'number' && mixCampaign.total_rounds > 0
          ? mixCampaign.total_rounds
          : '?';
      const phaseIdx = typeof mixCampaign.phase_index === 'number' && mixCampaign.phase_index >= 0
        ? mixCampaign.phase_index
        : 0;
      const normalizedPhaseIdx = scenarios.length > 0 ? phaseIdx % scenarios.length : phaseIdx;
      const phaseLetter = String.fromCharCode(65 + (normalizedPhaseIdx % 26));
      const phaseCount = Math.max(scenarios.length, 2);
      const phaseSuffix = phaseCount === 2 ? 'A/B' : `/${phaseCount}`;
      const phaseText =
        phaseCount === 2
          ? `ROUND ${roundNum}/${totalRounds} · PHASE ${phaseLetter} (${phaseSuffix})`
          : `ROUND ${roundNum}/${totalRounds} · PHASE ${phaseLetter} (${normalizedPhaseIdx + 1}${phaseSuffix})`;
      pieces.push(`<span class="mix-round-badge">${escapeHtml(phaseText)}</span>`);

      const currentPhaseScenarios =
        lifecycle === 'RUNNING'
          ? activeSet.size > 0
            ? [...activeSet]
            : scenarios[normalizedPhaseIdx]
              ? [String(scenarios[normalizedPhaseIdx]).toUpperCase()]
              : []
          : [];
      for (const sc of scenarios) {
        const up = String(sc).toUpperCase();
        const isCurrent = currentPhaseScenarios.includes(up);
        pieces.push(
          `<span class="mix-scenario-chip ${isCurrent ? 'is-phase-active' : ''}">${isCurrent ? '▶ ' : ''}${escapeHtml(up)}</span>`,
        );
      }
    } else {
      const list = scenarios.length > 0 ? scenarios : [...activeSet];
      for (const sc of list) {
        const up = String(sc).toUpperCase();
        const isRunning = activeSet.has(up) && lifecycle === 'RUNNING';
        pieces.push(
          `<span class="mix-scenario-chip ${isRunning ? 'is-active' : ''}">${isRunning ? '● ' : ''}${escapeHtml(up)}</span>`,
        );
      }
      if (pieces.length === 0) {
        pieces.push('<span class="mix-meta-text">Đang đồng bộ danh sách kịch bản song song...</span>');
      }
    }
    detailsEl.innerHTML = pieces.join('');
  }

  if (metaEl) {
    const layerChips = activeLayers.map((layer) => {
      const info = formatDefenseLayerLabel(layer);
      return `<span class="pr-layer-chip ${info.cls}">${escapeHtml(info.label)}</span>`;
    });
    const runInfo = childRuns.length > 0 ? `<span class="mix-meta-text">${childRuns.length} child runs</span>` : '';
    const updatedStr = mixCampaign.updated_at
      ? `<span class="mix-meta-text">${escapeHtml(new Date(mixCampaign.updated_at).toLocaleTimeString())}</span>`
      : '';
    metaEl.innerHTML = `${layerChips.join('')}${runInfo}${updatedStr}`;
  }
}

// ==========================================
// 13. CORR-04: COORDINATED MULTI-LAYER INCIDENTS UI
// ==========================================
function showCorrelationFeedback(message, isError = false) {
  const el = document.getElementById('corr-feedback');
  if (!el) return;
  el.textContent = message;
  el.className = `corr-feedback ${isError ? 'is-err' : 'is-ok'}`;
  if (state.correlation.feedbackTimer) clearTimeout(state.correlation.feedbackTimer);
  state.correlation.feedbackTimer = setTimeout(() => {
    el.classList.add('hidden');
    state.correlation.feedbackTimer = null;
  }, 4000);
}

function updateCorrelationUI(incidents, summary) {
  const list = Array.isArray(incidents) ? incidents : [];
  const computedEscalated = list.filter((inc) => inc && inc.status === 'ESCALATED').length;
  const computedMaxRisk = list.reduce(
    (max, inc) => Math.max(max, typeof inc?.risk_score === 'number' ? inc.risk_score : 0),
    0,
  );
  const resolvedMaxRisk =
    summary && typeof summary.highest_risk_score === 'number'
      ? summary.highest_risk_score
      : summary && typeof summary.max_risk_score === 'number'
        ? summary.max_risk_score
        : computedMaxRisk;

  state.correlation = {
    ...state.correlation,
    incidents: list,
    summary: {
      total_incidents:
        summary && typeof summary.total_incidents === 'number' ? summary.total_incidents : list.length,
      escalated_count:
        summary && typeof summary.escalated_count === 'number' ? summary.escalated_count : computedEscalated,
      max_risk_score: resolvedMaxRisk,
    },
  };

  renderCorrelationIncidents();
}

function renderCorrelationIncidents() {
  const card = document.getElementById('correlation-incidents-card');
  const listEl = document.getElementById('correlation-incidents-list');
  const countBadge = document.getElementById('corr-count-badge');
  const escalatedBadge = document.getElementById('corr-escalated-badge');
  const maxRiskBadge = document.getElementById('corr-max-risk-badge');
  if (!listEl) return;

  const incidents = Array.isArray(state.correlation.incidents) ? state.correlation.incidents : [];
  const summary = state.correlation.summary || { total_incidents: 0, escalated_count: 0, max_risk_score: 0 };
  const activeBlocklist =
    state.autoMitigation && Array.isArray(state.autoMitigation.active_blocklist)
      ? state.autoMitigation.active_blocklist
      : [];
  const hasDetected = incidents.some(
    (inc) =>
      inc &&
      inc.status === 'DETECTED' &&
      !(inc.source_ip && activeBlocklist.some((b) => b && b.ip === inc.source_ip)),
  );

  if (countBadge) {
    countBadge.textContent = `${summary.total_incidents} INCIDENT${summary.total_incidents === 1 ? '' : 'S'}`;
    countBadge.className = incidents.length > 0 ? 'badge badge-attack' : 'badge badge-normal';
  }
  if (escalatedBadge) {
    escalatedBadge.textContent = `${summary.escalated_count} ESCALATED`;
    escalatedBadge.className = summary.escalated_count > 0 ? 'badge badge-shield' : 'badge badge-shield inactive';
  }
  if (maxRiskBadge) {
    maxRiskBadge.textContent = `MAX RISK: ${summary.max_risk_score}/100`;
    maxRiskBadge.className =
      summary.max_risk_score >= 80
        ? 'badge badge-attack'
        : summary.max_risk_score >= 50
          ? 'badge badge-mitm'
          : 'badge badge-normal';
  }
  if (card) {
    card.classList.toggle('card-alert-red', hasDetected);
    card.classList.toggle('is-empty', incidents.length === 0);
  }

  if (incidents.length === 0) {
    listEl.innerHTML = '<div class="corr-empty">No multi-layer incidents detected.</div>';
    return;
  }

  const autoMitEnabled = Boolean(state.autoMitigation && state.autoMitigation.enabled);
  const sorted = [...incidents].sort((a, b) => {
    const riskDiff = (b.risk_score || 0) - (a.risk_score || 0);
    if (riskDiff !== 0) return riskDiff;
    return parseTimestampMs(b.last_seen) - parseTimestampMs(a.last_seen);
  });

  listEl.replaceChildren();
  for (const inc of sorted) {
    const risk = Math.min(100, Math.max(0, Number(inc.risk_score) || 0));
    const status = inc.status || 'DETECTED';
    const matchedBlockEntry = inc.source_ip
      ? activeBlocklist.find((b) => b && b.ip === inc.source_ip)
      : null;
    const isAlreadyBlocked = Boolean(matchedBlockEntry);
    const item = document.createElement('div');
    item.className =
      status === 'ESCALATED' || isAlreadyBlocked
        ? 'corr-item is-escalated'
        : status === 'WHITELIST_PROTECTED'
          ? 'corr-item is-whitelist'
          : 'corr-item';

    const statusBadgeHtml =
      status === 'ESCALATED'
        ? '<span class="badge badge-shield">ESCALATED &rarr; L1 BLOCK</span>'
        : isAlreadyBlocked
          ? '<span class="badge badge-shield">BLOCKED (ACTIVE BLOCKLIST)</span>'
          : status === 'WHITELIST_PROTECTED'
            ? '<span class="badge badge-mitm">WHITELIST PROTECTED</span>'
            : '<span class="badge badge-attack">DETECTED</span>';

    const shortLayerLabel = (layer) => {
      if (layer === 'L1_NETWORK') return { cls: 'l1', text: 'L1' };
      if (layer === 'L2_OS') return { cls: 'l2', text: 'L2' };
      return { cls: 'l3', text: 'L3' };
    };

    const layerChipsHtml = (Array.isArray(inc.layers) ? inc.layers : [])
      .map((l) => {
        const info = shortLayerLabel(l);
        return `<span class="pr-layer-chip ${info.cls}">${info.text}</span>`;
      })
      .join('');

    const rulesHtml = (Array.isArray(inc.rules) ? inc.rules : [])
      .filter((r) => isVisibleRuleId(r))
      .map((r) => `<span class="pr-rule-id-chip">${escapeHtml(r)}</span>`)
      .join('');

    const riskCls = risk >= 80 ? 'risk-high' : risk >= 50 ? 'risk-med' : '';
    const lastSeenStr = inc.last_seen ? new Date(inc.last_seen).toLocaleTimeString() : '--:--:--';
    const showQuickBlock =
      !autoMitEnabled && status === 'DETECTED' && Boolean(inc.source_ip) && !isAlreadyBlocked;

    const escalationMeta =
      status === 'ESCALATED'
        ? `Enforcement: <strong>${escapeHtml(inc.escalated_enforcement || 'BOTH')}</strong>${inc.escalation_rule_id ? ` · Rule: <code>${escapeHtml(inc.escalation_rule_id)}</code>` : ''}${inc.l1_shield_enabled ? ' · L1 Shield ON' : ''}`
        : isAlreadyBlocked
          ? `Đã chặn trong Active IP Blocklist (${escapeHtml(matchedBlockEntry.source === 'AUTO_RULE' ? 'AUTO' : 'MANUAL')} · <strong>${escapeHtml(matchedBlockEntry.enforcement || 'BOTH')}</strong>).`
          : status === 'WHITELIST_PROTECTED'
            ? 'IP nằm trong Monitor Whitelist — chỉ cảnh báo, không tự chặn.'
            : autoMitEnabled
              ? 'Auto-Mitigation đang bật — đang đồng bộ leo thang chặn.'
              : 'Auto-Mitigation đang tắt — có thể chặn thủ công ngay.';

    item.innerHTML = `
      <div class="corr-item-top">
        <div class="corr-ip-group">
          <span class="corr-source-ip">${escapeHtml(inc.source_ip)}</span>
          <span class="corr-incident-id">${escapeHtml(inc.incident_id)}</span>
          <span class="pr-osi-badge">${escapeHtml(String(inc.hit_count || 0))} HITS</span>
        </div>
        ${statusBadgeHtml}
      </div>
      <div class="corr-item-mid">
        <div class="corr-chips-group">
          ${layerChipsHtml}
          ${rulesHtml}
        </div>
        <div class="corr-risk-wrap">
          <span class="corr-risk-label">RISK ${risk}/100</span>
          <div class="corr-risk-bar">
            <div class="corr-risk-fill ${riskCls}" style="width: ${risk}%;"></div>
          </div>
        </div>
      </div>
      <div class="corr-item-bottom">
        <span>${escalationMeta} · Cập nhật: ${escapeHtml(lastSeenStr)}</span>
        ${showQuickBlock ? `<button type="button" class="btn-corr-quick-block" data-corr-block-ip="${escapeHtml(inc.source_ip)}" data-corr-inc-id="${escapeHtml(inc.incident_id)}">CHẶN NHANH (BOTH)</button>` : ''}
      </div>
    `;

    const quickBtn = item.querySelector('.btn-corr-quick-block');
    if (quickBtn) {
      quickBtn.addEventListener('click', async () => {
        const ip = quickBtn.getAttribute('data-corr-block-ip');
        const incId = quickBtn.getAttribute('data-corr-inc-id');
        if (!ip || quickBtn.disabled) return;
        const prevText = quickBtn.textContent;
        quickBtn.disabled = true;
        quickBtn.textContent = 'ĐANG CHẶN...';
        const result = await manualBlockIpRequest(
          ip,
          'BOTH',
          `Coordinated multi-layer quick block (${incId || 'CORR'})`,
        );
        if (!result || !result.ok) {
          showCorrelationFeedback(
            (result && result.message) || `Không thể chặn IP ${ip}.`,
            true,
          );
          quickBtn.disabled = false;
          quickBtn.textContent = prevText;
        } else {
          showCorrelationFeedback(result.message || `Đã chặn nhanh IP ${ip} (BOTH).`, false);
        }
      });
    }
    listEl.appendChild(item);
  }
}

// ==========================================
// 14. EC-UI-02: EDGE CASE LAB (2-LIST UI)
// ==========================================
function applyEdgeCasesCatalog(catalog) {
  if (!catalog || !Array.isArray(catalog.scenarios)) return;
  const filteredScenarios = catalog.scenarios.filter((sc) =>
    sc && ALLOWED_SCENARIO_IDS.has(String(sc.scenario).toUpperCase()),
  );
  state.edgeCases.scenarios = filteredScenarios;
  state.edgeCases.totalScenarios = filteredScenarios.length;
  state.edgeCases.totalCases = filteredScenarios.reduce(
    (sum, sc) => sum + (Array.isArray(sc.cases) ? sc.cases.length : sc.total_cases || 0),
    0,
  );
  state.edgeCases.loaded = true;

  if (!filteredScenarios.some((sc) => sc.scenario === state.edgeCases.selectedScenario)) {
    state.edgeCases.selectedScenario = filteredScenarios[0] ? filteredScenarios[0].scenario : null;
  }

  const totalPassed = filteredScenarios.reduce((sum, sc) => sum + (sc.passed_cases || 0), 0);
  const tabBadge = document.getElementById('pe-edgecases-count-badge');
  if (tabBadge) {
    tabBadge.textContent = `${state.edgeCases.totalCases} CASES`;
  }
  const summaryBadge = document.getElementById('ec-summary-badge');
  if (summaryBadge) {
    summaryBadge.textContent = `${totalPassed} / ${state.edgeCases.totalCases} PASS`;
    const totalFailed = filteredScenarios.reduce((sum, sc) => sum + (sc.failed_cases || 0), 0);
    summaryBadge.className =
      totalFailed > 0
        ? 'badge badge-attack'
        : totalPassed > 0 && totalPassed === state.edgeCases.totalCases
          ? 'badge badge-normal'
          : 'badge badge-shield';
  }

  renderEdgeCaseScenarioList();
  renderEdgeCaseItemsList();
}

function showEdgeCaseFeedback(message, isError = false) {
  const el = document.getElementById('ec-feedback-banner');
  if (!el) return;
  el.textContent = message;
  el.className = `ec-feedback ${isError ? 'is-err' : 'is-ok'}`;
  if (state.edgeCases.feedbackTimer) clearTimeout(state.edgeCases.feedbackTimer);
  state.edgeCases.feedbackTimer = setTimeout(() => {
    el.classList.add('hidden');
    state.edgeCases.feedbackTimer = null;
  }, 5500);
}

async function loadEdgeCasesCatalog(force = false) {
  if (state.edgeCases.loading) return;
  if (state.edgeCases.loaded && !force) return;
  state.edgeCases.loading = true;

  const refreshBtn = document.getElementById('btn-ec-refresh');
  if (refreshBtn) refreshBtn.disabled = true;

  try {
    const res = await fetch('/api/edge-cases');
    const data = await res.json();
    if (!res.ok || !data.success) {
      throw new Error(data.message || 'Không thể tải danh mục Edge Case từ Backend.');
    }
    applyEdgeCasesCatalog(data);
  } catch (err) {
    const listEl = document.getElementById('ec-scenario-list');
    if (listEl && !state.edgeCases.loaded) {
      listEl.innerHTML = `<div class="sniffer-empty">Lỗi tải Edge Case Lab: ${escapeHtml(err.message)}</div>`;
    }
  } finally {
    state.edgeCases.loading = false;
    if (refreshBtn) refreshBtn.disabled = false;
  }
}

function renderEdgeCaseScenarioList() {
  const container = document.getElementById('ec-scenario-list');
  if (!container) return;

  const scenariosByCode = new Map(
    (state.edgeCases.scenarios || []).map((sc) => [String(sc.scenario).toUpperCase(), sc]),
  );

  if (scenariosByCode.size === 0) {
    container.innerHTML = '<div class="sniffer-empty">Chưa có kịch bản Edge Case nào được nạp.</div>';
    return;
  }

  container.replaceChildren();
  for (const group of EDGE_CASE_LAYER_GROUPS) {
    const groupItems = group.scenarios.map((code) => scenariosByCode.get(code)).filter(Boolean);
    if (groupItems.length === 0) continue;

    const groupEl = document.createElement('div');
    groupEl.className = 'ec-layer-group';
    groupEl.innerHTML = `
      <div class="ec-layer-group-head">
        <span class="pr-layer-chip ${group.chipCls}">${escapeHtml(group.title)}</span>
        <span>${groupItems.length} KỊCH BẢN</span>
      </div>
    `;

    for (const sc of groupItems) {
      const total = Array.isArray(sc.cases) ? sc.cases.length : sc.total_cases || 0;
      const passed = sc.passed_cases || 0;
      const failed = sc.failed_cases || 0;
      const isSelected = sc.scenario === state.edgeCases.selectedScenario;
      const progressCls =
        failed > 0 ? 'has-fail' : total > 0 && passed === total ? 'all-pass' : '';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `ec-scenario-item ${isSelected ? 'is-selected' : ''}`;
      btn.innerHTML = `
        <div class="ec-scenario-top">
          <span class="ec-scenario-name">${escapeHtml(sc.title || sc.scenario)}</span>
          <span class="ec-progress-badge ${progressCls}">${passed}/${total}</span>
        </div>
        <div class="ec-scenario-desc" title="${escapeHtml(sc.description || '')}">${escapeHtml(sc.description || '')}</div>
      `;
      btn.addEventListener('click', () => {
        state.edgeCases.selectedScenario = sc.scenario;
        renderEdgeCaseScenarioList();
        renderEdgeCaseItemsList();
      });
      groupEl.appendChild(btn);
    }

    container.appendChild(groupEl);
  }
}

function renderEdgeCaseItemsList() {
  const titleEl = document.getElementById('ec-selected-scenario-title');
  const layerBadgeEl = document.getElementById('ec-selected-layer-badge');
  const descEl = document.getElementById('ec-selected-scenario-desc');
  const runAllBtn = document.getElementById('btn-ec-run-scenario');
  const ecResetBtn = document.getElementById('btn-ec-reset-lab');
  const listEl = document.getElementById('ec-case-list');
  if (!listEl) return;

  const anyCaseRunning =
    state.edgeCases.runningCaseIds.size > 0 || Boolean(state.edgeCases.runningScenario);
  if (ecResetBtn) {
    ecResetBtn.disabled = anyCaseRunning || Boolean(state.isResettingLab);
  }

  const selected = (state.edgeCases.scenarios || []).find(
    (sc) => sc.scenario === state.edgeCases.selectedScenario,
  );

  if (!selected) {
    if (titleEl) titleEl.textContent = 'CHỌN KỊCH BẢN Ở DANH SÁCH BÊN TRÁI';
    if (descEl) descEl.textContent = 'Chọn 1 trong 6 kịch bản chính để xem danh sách Edge Case.';
    if (runAllBtn) runAllBtn.disabled = true;
    listEl.innerHTML = '<div class="sniffer-empty">Chưa chọn kịch bản nào.</div>';
    return;
  }

  const isRunningScenario = state.edgeCases.runningScenario === selected.scenario;

  if (titleEl) {
    titleEl.textContent = `${selected.title || selected.scenario} (${selected.passed_cases || 0}/${selected.total_cases || 0} PASS)`;
  }
  if (layerBadgeEl) {
    const layerInfo = formatDefenseLayerLabel(selected.layer);
    layerBadgeEl.textContent = selected.layer_label || layerInfo.label;
    layerBadgeEl.className = `pr-layer-chip ${layerInfo.cls}`;
  }
  if (descEl) {
    descEl.textContent = selected.description || '';
  }
  if (runAllBtn) {
    runAllBtn.disabled = anyCaseRunning;
    runAllBtn.innerHTML = isRunningScenario
      ? `${uiIcon('loader-2', 12, 'pe-spin')}<span>RUNNING...</span>`
      : `${uiIcon('list-video', 12)}<span>RUN ALL</span>`;
    runAllBtn.title = isRunningScenario
      ? 'Running all edge cases in the selected scenario'
      : 'Run all edge cases in the selected scenario';
  }

  const cases = Array.isArray(selected.cases) ? selected.cases : [];
  if (cases.length === 0) {
    listEl.innerHTML = '<div class="sniffer-empty">Kịch bản này chưa có Edge Case nào.</div>';
    return;
  }

  listEl.replaceChildren();
  for (const item of cases) {
    const isRunning = state.edgeCases.runningCaseIds.has(item.case_id);
    const res = item.last_result || null;
    const status = isRunning ? 'RUNNING' : res ? res.status : 'IDLE';
    const cardCls =
      status === 'PASS'
        ? 'status-pass'
        : status === 'FAIL'
          ? 'status-fail'
          : status === 'RUNNING'
            ? 'status-running'
            : '';
    const pillCls =
      status === 'PASS'
        ? 'is-pass'
        : status === 'FAIL'
          ? 'is-fail'
          : status === 'RUNNING'
            ? 'is-running'
            : '';

    let resultPanelHtml = '';
    if (res) {
      const execTime = res.executed_at ? new Date(res.executed_at).toLocaleTimeString() : '--';
      const steps = Array.isArray(res.steps) ? res.steps : [];
      const stepsHtml = steps
        .map(
          (st) => `
          <div class="ec-step-row">
            <span class="ec-step-icon ${st.ok ? 'ok' : 'fail'}">${uiIcon(st.ok ? 'check' : 'x', 11)}</span>
            <div>
              <span class="ec-step-name">${escapeHtml(st.step)}</span>
              <span class="ec-step-detail">${escapeHtml(st.detail)}</span>
            </div>
          </div>
        `,
        )
        .join('');

      resultPanelHtml = `
        <div class="ec-result-panel">
          <div class="ec-result-head">
            <span><strong>KẾT QUẢ THỰC THI:</strong> ${escapeHtml(res.status)}</span>
            <span>Thời gian: <strong>${escapeHtml(String(res.duration_ms ?? 0))} ms</strong> · Lúc ${escapeHtml(execTime)}</span>
          </div>
          <div class="ec-result-compare">
            <div class="ec-compare-box">
              <span class="ec-meta-label">KỲ VỌNG (EXPECTED)</span>
              ${escapeHtml(res.expected || item.expected_behavior)}
            </div>
            <div class="ec-compare-box ${res.status === 'PASS' ? 'is-observed-pass' : 'is-observed-fail'}">
              <span class="ec-meta-label">QUAN SÁT THỰC TẾ (OBSERVED)</span>
              ${escapeHtml(res.observed || res.error || '--')}
            </div>
          </div>
          ${stepsHtml ? `<div class="ec-steps-list">${stepsHtml}</div>` : ''}
        </div>
      `;
    }

    const card = document.createElement('article');
    card.className = `ec-case-card ${cardCls}`;
    card.innerHTML = `
      <div class="ec-case-top">
        <div class="ec-case-title-wrap">
          <span class="pr-rule-id-chip">${escapeHtml(item.case_id)}</span>
          <span class="ec-case-title">${escapeHtml(item.title)}</span>
        </div>
        <div class="ec-case-actions">
          <span class="ec-status-pill pe-pill-icon ${pillCls}" title="Status: ${escapeHtml(status)}">${uiIcon(
            status === 'PASS'
              ? 'check-circle-2'
              : status === 'FAIL'
                ? 'x-circle'
                : status === 'RUNNING'
                  ? 'loader-2'
                  : 'circle-dashed',
            11,
            status === 'RUNNING' ? 'pe-spin' : '',
          )}<span>${escapeHtml(status)}</span></span>
          <button type="button" class="cyber-btn btn-sm btn-ec-run-case pe-icon-btn" title="${isRunning ? 'Test case is running' : 'Run this edge-case test'}" aria-label="Run ${escapeHtml(item.case_id)}" ${anyCaseRunning ? 'disabled' : ''}>
            ${uiIcon(isRunning ? 'loader-2' : 'play', 12, isRunning ? 'pe-spin' : '')}
          </button>
        </div>
      </div>
      <div class="ec-case-meta-grid">
        <div class="ec-meta-box">
          <span class="ec-meta-label">LUỒNG KIỂM THỬ (FLOW)</span>
          ${escapeHtml(item.flow_description)}
        </div>
        <div class="ec-meta-box">
          <span class="ec-meta-label">HÀNH VI KỲ VỌNG</span>
          ${escapeHtml(item.expected_behavior)}
        </div>
      </div>
      ${resultPanelHtml}
    `;

    const runBtn = card.querySelector('.btn-ec-run-case');
    if (runBtn) {
      runBtn.addEventListener('click', () => runEdgeCase(selected.scenario, item.case_id));
    }
    listEl.appendChild(card);
  }
}

async function runEdgeCase(scenario, caseId) {
  if (!scenario) return;
  if (state.edgeCases.runningCaseIds.size > 0 || state.edgeCases.runningScenario) return;
  const selectedObj = (state.edgeCases.scenarios || []).find((sc) => sc.scenario === scenario);
  const targetCaseIds = caseId
    ? [caseId]
    : selectedObj && Array.isArray(selectedObj.cases)
      ? selectedObj.cases.map((c) => c.case_id)
      : [];

  if (!caseId) {
    state.edgeCases.runningScenario = scenario;
  }
  for (const cid of targetCaseIds) {
    state.edgeCases.runningCaseIds.add(cid);
  }
  renderEdgeCaseItemsList();

  try {
    const body = caseId ? { scenario, case_id: caseId } : { scenario };
    const res = await fetch('/api/edge-cases/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      throw new Error(data.message || 'Chạy Edge Case thất bại.');
    }

    if (data.catalog) {
      applyEdgeCasesCatalog(data.catalog);
    } else if (Array.isArray(data.results)) {
      // Fallback nếu server không trả kèm catalog đầy đủ
      for (const r of data.results) {
        const scObj = (state.edgeCases.scenarios || []).find((s) => s.scenario === r.scenario);
        if (scObj && Array.isArray(scObj.cases)) {
          const cObj = scObj.cases.find((c) => c.case_id === r.case_id);
          if (cObj) cObj.last_result = r;
          scObj.passed_cases = scObj.cases.filter((c) => c.last_result?.status === 'PASS').length;
          scObj.failed_cases = scObj.cases.filter((c) => c.last_result?.status === 'FAIL').length;
        }
      }
      renderEdgeCaseScenarioList();
      renderEdgeCaseItemsList();
    }

    const passed = typeof data.passed === 'number' ? data.passed : 0;
    const failed = typeof data.failed === 'number' ? data.failed : 0;
    const scopeLabel = caseId ? `Test Case ${caseId}` : `toàn bộ Edge Case của ${scenario}`;
    showEdgeCaseFeedback(
      `Hoàn tất ${scopeLabel}: ${passed} PASS · ${failed} FAIL.`,
      failed > 0,
    );
  } catch (err) {
    showEdgeCaseFeedback(`Lỗi khi chạy Edge Case: ${err.message}`, true);
  } finally {
    if (!caseId && state.edgeCases.runningScenario === scenario) {
      state.edgeCases.runningScenario = null;
    }
    for (const cid of targetCaseIds) {
      state.edgeCases.runningCaseIds.delete(cid);
    }
    renderEdgeCaseScenarioList();
    renderEdgeCaseItemsList();
  }
}
