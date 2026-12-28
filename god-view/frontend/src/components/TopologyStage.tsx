import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  DefenseLayersState,
  LanHeartbeatSnapshot,
  NetworkState,
  NodesMap,
  OsL7State,
  TelemetryLog,
  TopoRenderMode,
} from '../types/telemetry';
import { isVisibleAttackTag } from '../lib/format';
import { CyberTopology3DEngine, type LegacyShieldMatch } from '../topology/legacyTopology3d';
import { SHIELD_RADII, Topology2DEngine } from '../topology/legacyTopology2d';

interface TopologyStageProps {
  visible: boolean;
  nodes: NodesMap;
  defense: DefenseLayersState;
  networkState: NetworkState;
  osL7State: OsL7State;
  lanHeartbeat: LanHeartbeatSnapshot | null;
  subscribePacket: (cb: (log: TelemetryLog) => void) => () => void;
  clearParticlesSignal: number;
}

const MODE_STORAGE_KEY = 'cyber_topology_mode';

function readInitialMode(): TopoRenderMode {
  try {
    const saved = localStorage.getItem(MODE_STORAGE_KEY);
    if (saved === '2d' || saved === '3d') return saved;
  } catch {}
  return '3d';
}

export function TopologyStage({
  visible,
  nodes,
  defense,
  networkState,
  osL7State,
  lanHeartbeat,
  subscribePacket,
  clearParticlesSignal,
}: TopologyStageProps) {
  const [mode, setMode] = useState<TopoRenderMode>(readInitialMode);
  const [supported3d, setSupported3d] = useState(true);

  const wrapperRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const engine3dRef = useRef<CyberTopology3DEngine | null>(null);
  const engine2dRef = useRef<Topology2DEngine | null>(null);
  const modeRef = useRef<TopoRenderMode>(mode);
  const serverAlertTimerRef = useRef<number | null>(null);
  const hackerAlertTimerRef = useRef<number | null>(null);

  const revShell = osL7State.reverse_shell || { active: false };
  const sshActive = Boolean(revShell.active && !defense.l2_os);
  const mitmActive = Boolean(networkState.mitm_active && !defense.l1_network);

  const stateRef = useRef({
    defense,
    networkState,
    osL7State,
    sshActive,
    mitmActive,
  });
  stateRef.current = { defense, networkState, osL7State, sshActive, mitmActive };
  modeRef.current = mode;

  const resolveBlockingShieldLayer = useCallback((tag: string): LegacyShieldMatch | null => {
    const def = stateRef.current.defense;
    const upper = String(tag || '').toUpperCase();
    if (upper === 'ARP_SPOOF') {
      return def.l1_network
        ? {
            layer: 'L1',
            radius: SHIELD_RADII.L1_NETWORK,
            color: '#10B981',
            label: 'BLOCKED [L1: STATIC ARP]',
          }
        : null;
    }
    if (upper === 'SSH_CHAIN') {
      return def.l2_os
        ? {
            layer: 'L2',
            radius: SHIELD_RADII.L2_OS,
            color: '#D97706',
            label: 'BLOCKED [L2: SSH POLICY]',
          }
        : null;
    }
    if (upper === 'HEAVY_DOS') {
      const l3On = Boolean(def.l3_app || (typeof def.l3_app === 'boolean' && def.l3_subflags?.rate_limit));
      return l3On
        ? {
            layer: 'L3',
            radius: SHIELD_RADII.L3_APP,
            color: '#0B3AA8',
            label: '429 BLOCKED [L3: RATE LIMIT]',
          }
        : null;
    }
    if (def.l3_app) {
      return {
        layer: 'L3',
        radius: SHIELD_RADII.L3_APP,
        color: '#0B3AA8',
        label: 'BLOCKED [L3: APP SHIELD]',
      };
    }
    return null;
  }, []);

  const triggerServerCompromisedVisual = useCallback(() => {
    const server = document.getElementById('node-server');
    if (!server) return;
    server.classList.add('compromised');
    if (serverAlertTimerRef.current) window.clearTimeout(serverAlertTimerRef.current);
    serverAlertTimerRef.current = window.setTimeout(() => {
      if (!stateRef.current.sshActive) {
        server.classList.remove('compromised');
      }
      serverAlertTimerRef.current = null;
    }, 1200);
  }, []);

  const pulseHackerAlert = useCallback(() => {
    const hackerNode = document.getElementById('node-hacker');
    if (!hackerNode) return;
    hackerNode.classList.add('compromised');
    if (hackerAlertTimerRef.current) window.clearTimeout(hackerAlertTimerRef.current);
    hackerAlertTimerRef.current = window.setTimeout(() => {
      if (!stateRef.current.mitmActive) {
        hackerNode.classList.remove('compromised');
      }
      hackerAlertTimerRef.current = null;
    }, 1200);
  }, []);

  const applyMode = useCallback((nextMode: TopoRenderMode) => {
    const eng3d = engine3dRef.current;
    const eng2d = engine2dRef.current;
    const use3d = nextMode === '3d' && Boolean(eng3d && eng3d.supported);

    if (use3d) {
      eng2d?.setActive(false);
      eng3d?.setActive(true);
      modeRef.current = '3d';
      setMode('3d');
      try {
        localStorage.setItem(MODE_STORAGE_KEY, '3d');
      } catch {}
    } else {
      eng3d?.setActive(false);
      eng2d?.setActive(true);
      modeRef.current = '2d';
      setMode('2d');
      try {
        localStorage.setItem(MODE_STORAGE_KEY, '2d');
      } catch {}
    }
  }, []);

  // Initialize legacy 3D + 2D engines once per visible mount
  useEffect(() => {
    if (!visible) return;
    const wrapper = wrapperRef.current;
    const canvas = canvasRef.current;
    if (!wrapper || !canvas) return;

    const eng2d = new Topology2DEngine(wrapper, canvas, {
      getState: () => {
        const s = stateRef.current;
        const rev = s.osL7State.reverse_shell || null;
        return {
          defenseL1Active: Boolean(s.defense.l1_network),
          defenseL2Active: Boolean(s.defense.l2_os),
          defenseL3Active: Boolean(s.defense.l3_app),
          defenseL3Subflags: s.defense.l3_subflags || {},
          mitmActive: s.mitmActive,
          reverseShell: rev,
          isSshChain: Boolean(rev && (rev.kind === 'ssh_chain' || rev.active)),
        };
      },
      resolveBlockingShieldLayer,
      isVisibleAttackTag,
      triggerServerCompromisedVisual,
      pulseHackerAlert,
    });
    engine2dRef.current = eng2d;

    const eng3d = new CyberTopology3DEngine();
    const ok3d = eng3d.init(wrapper, {
      getState: () => {
        const s = stateRef.current;
        const serverEl = document.getElementById('node-server');
        const hackerEl = document.getElementById('node-hacker');
        const rev = s.osL7State.reverse_shell || null;
        return {
          defenseL1Active: Boolean(s.defense.l1_network),
          defenseL2Active: Boolean(s.defense.l2_os),
          defenseL3Active: Boolean(s.defense.l3_app),
          defenseL3Subflags: s.defense.l3_subflags || {},
          mitmActive: s.mitmActive,
          reverseShell: rev,
          isSshChain: Boolean(rev && (rev.kind === 'ssh_chain' || rev.active)),
          serverCompromised: Boolean(serverEl && serverEl.classList.contains('compromised')),
          hackerActive: Boolean(hackerEl && hackerEl.classList.contains('compromised')),
          fdRatio: 0,
          synRecv: 0,
        };
      },
      resolveBlockingShieldLayer,
      isVisibleAttackTag,
      triggerServerCompromisedVisual,
      pulseHackerAlert,
    });
    engine3dRef.current = eng3d;
    setSupported3d(ok3d);

    const initialMode: TopoRenderMode = ok3d && modeRef.current === '3d' ? '3d' : '2d';
    applyMode(initialMode);

    const handleResize = () => {
      eng3d.resize();
      eng2d.resize();
    };
    const ro = new ResizeObserver(handleResize);
    ro.observe(wrapper);
    window.addEventListener('resize', handleResize);

    const unsub = subscribePacket((log) => {
      if (eng3d.active) {
        eng3d.spawnPacketParticles(log);
      } else {
        eng2d.spawnPacketParticles(log);
      }
    });

    return () => {
      unsub();
      ro.disconnect();
      window.removeEventListener('resize', handleResize);
      if (serverAlertTimerRef.current) window.clearTimeout(serverAlertTimerRef.current);
      if (hackerAlertTimerRef.current) window.clearTimeout(hackerAlertTimerRef.current);
      eng2d.dispose();
      eng3d.dispose();
      engine2dRef.current = null;
      engine3dRef.current = null;
    };
  }, [
    visible,
    applyMode,
    pulseHackerAlert,
    resolveBlockingShieldLayer,
    subscribePacket,
    triggerServerCompromisedVisual,
  ]);

  // Clear particles on lab reset
  useEffect(() => {
    engine3dRef.current?.clearParticles();
    engine2dRef.current?.clearParticles();
  }, [clearParticlesSignal]);

  // Keep compromised node styling synced with SSH / MITM active states
  useEffect(() => {
    const serverEl = document.getElementById('node-server');
    if (serverEl) {
      serverEl.classList.toggle('compromised', sshActive);
    }
    if (!sshActive) {
      engine3dRef.current?.purgeReverseShellParticles();
      engine2dRef.current?.purgeReverseShellParticles();
    }
  }, [sshActive]);

  useEffect(() => {
    const hackerEl = document.getElementById('node-hacker');
    if (hackerEl) {
      hackerEl.classList.toggle('compromised', mitmActive);
    }
    if (!mitmActive) {
      engine3dRef.current?.purgeMitmParticles();
      engine2dRef.current?.purgeMitmParticles();
    }
  }, [mitmActive]);

  const targetMachine = lanHeartbeat?.machines?.target;
  const attackerMachine = lanHeartbeat?.machines?.attacker;

  const clientStatusText = 'IDLE';
  const serverStatusText = sshActive
    ? `SSH :${revShell.hacker_port || 22} ← ${revShell.hacker_ip || nodes.attacker}`
    : targetMachine?.status
      ? `${targetMachine.status}${typeof targetMachine.rtt_ms === 'number' ? ` (${targetMachine.rtt_ms}ms)` : ''}`
      : 'CHECKING LAN...';
  const hackerStatusText = mitmActive
    ? 'MITM INTERCEPTING'
    : attackerMachine?.status || 'STANDBY';

  return (
    <section className="gv-card gv-topo-card" aria-label="Bản đồ mạng thời gian thực">
      <div className="gv-card-header">
        <div className="gv-card-title">NETWORK TOPOLOGY</div>
        <div className="gv-card-badges">
          <span className="gv-badge ok">● NORMAL</span>
          <span className="gv-badge danger">● ATTACK</span>
          {mitmActive && <span className="gv-badge warn">MITM ACTIVE [S2]</span>}
          {sshActive && <span className="gv-badge danger">SSH ACTIVE [S1]</span>}
          <span className={`gv-badge ${defense.l1_network ? 'ok' : ''}`}>
            L1: {defense.l1_network ? 'ON' : 'OFF'}
          </span>
          <span className={`gv-badge ${defense.l2_os ? 'ok' : ''}`}>
            L2: {defense.l2_os ? 'ON' : 'OFF'}
          </span>
          <span className={`gv-badge ${defense.l3_app ? 'ok' : ''}`}>
            L3: {defense.l3_app === null ? '?' : defense.l3_app ? 'ON' : 'OFF'}
          </span>
        </div>
      </div>

      <div className={`canvas-container ${mode === '3d' ? 'mode-3d' : ''}`} id="canvas-wrapper" ref={wrapperRef}>
        <div
          className="pe-view-switch pe-view-switch-interactive"
          role="group"
          aria-label="Chế độ hiển thị Topology 3D hoặc 2D"
        >
          <button
            type="button"
            id="btn-topo-mode-3d"
            className={`pe-view-pill ${mode === '3d' ? 'is-active' : ''}`}
            disabled={!supported3d}
            title="Chế độ 3D Isometric Digital Twin (kéo xoay, zoom)"
            onClick={() => applyMode('3d')}
          >
            <svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="1.7">
              <polygon points="8 1.8 14.2 5.2 8 8.6 1.8 5.2 8 1.8" />
              <polyline points="1.8 5.2 1.8 11.2 8 14.6 14.2 11.2 14.2 5.2" />
              <line x1="8" y1="8.6" x2="8" y2="14.6" />
            </svg>
            3D ISO
          </button>
          <button
            type="button"
            id="btn-topo-mode-2d"
            className={`pe-view-pill ${mode === '2d' ? 'is-active' : ''}`}
            title="Chế độ 2D Blueprint cổ điển"
            onClick={() => applyMode('2d')}
          >
            <svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="1.7">
              <rect x="2" y="3" width="12" height="10" rx="1.5" />
              <line x1="2" y1="8" x2="14" y2="8" />
              <line x1="8" y1="3" x2="8" y2="13" />
            </svg>
            2D FLAT
          </button>
        </div>

        {/* WareTrack-inspired floating 3D camera control stack */}
        <div className="topo-3d-toolbar" id="topo-3d-toolbar" role="toolbar" aria-label="Điều khiển camera 3D">
          <button type="button" className="topo-3d-tool-btn" id="btn-3d-zoom-in" title="Phóng to (+)" aria-label="Zoom In">
            <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round">
              <line x1="8" y1="3.5" x2="8" y2="12.5" />
              <line x1="3.5" y1="8" x2="12.5" y2="8" />
            </svg>
          </button>
          <button type="button" className="topo-3d-tool-btn" id="btn-3d-zoom-out" title="Thu nhỏ (-)" aria-label="Zoom Out">
            <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round">
              <line x1="3.5" y1="8" x2="12.5" y2="8" />
            </svg>
          </button>
          <div className="topo-3d-tool-sep" />
          <button type="button" className="topo-3d-tool-btn topo-3d-tool-text is-active" id="btn-3d-preset-iso" title="Góc nhìn Isometric chuẩn">
            ISO
          </button>
          <button type="button" className="topo-3d-tool-btn topo-3d-tool-text" id="btn-3d-preset-top" title="Góc nhìn từ trên xuống">
            TOP
          </button>
          <button type="button" className="topo-3d-tool-btn topo-3d-tool-text" id="btn-3d-preset-target" title="Cận cảnh Target Server & 3 lớp khiên">
            TGT
          </button>
          <div className="topo-3d-tool-sep" />
          <button type="button" className="topo-3d-tool-btn" id="btn-3d-orbit" title="Bật/tắt tự động xoay quanh sân khấu" aria-label="Auto Orbit">
            <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
              <path d="M13.2 8A5.2 5.2 0 1 1 11.4 4.1" />
              <polyline points="11.6 1.8 11.8 4.4 9.2 4.6" />
            </svg>
          </button>
          <button type="button" className="topo-3d-tool-btn" id="btn-3d-reset" title="Đặt lại góc nhìn mặc định (Home)" aria-label="Reset Camera">
            <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
              <path d="M2.5 7.5 8 2.8l5.5 4.7" />
              <path d="M4.2 6.8V13h7.6V6.8" />
            </svg>
          </button>
        </div>

        <div className="topo-3d-hint" id="topo-3d-hint" aria-hidden="true">
          Drag to orbit · Scroll to zoom · Right-drag to pan
        </div>

        <div id="topology-3d-host" className="topology-3d-host" />
        <div id="topology-3d-overlay" className="topology-3d-overlay" aria-hidden="true" />

        <canvas id="topology-canvas" ref={canvasRef} />

        <div className="topology-nodes">
          {/* Node 1: Client / Monitor (Ice-Slate Tactile Rounded Plinth + Isometric Laptop) */}
          <div className="topo-node client-node" id="node-client">
            <div className="node-icon pe-iso-device" aria-hidden="true">
              <svg className="node-svg-icon" viewBox="0 0 112 94" fill="none" xmlns="http://www.w3.org/2000/svg">
                <ellipse cx="56" cy="76" rx="44" ry="14" fill="rgba(15, 23, 42, 0.06)" />
                <ellipse cx="56" cy="75" rx="35" ry="10.5" fill="rgba(15, 23, 42, 0.08)" />
                <path d="M16 58 L16 66 Q16 70 20 72 L52 87 Q56 89 60 87 L60 77 L16 58 Z" fill="#E2E8F0" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M96 58 L96 66 Q96 70 92 72 L60 87 Q56 89 52 87 L56 77 L96 58 Z" fill="#CBD5E1" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M52 40 Q56 38 60 40 L92 55 Q96 57 92 59 L60 75 Q56 77 52 75 L20 59 Q16 57 20 55 Z" fill="#F1F5F9" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M53.5 42.3 Q56 41 58.5 42.3 L88 56.2 Q89.5 57 88 57.8 L58.5 72.5 Q56 73.8 53.5 72.5 L24 57.8 Q22.5 57 24 56.2 Z" stroke="#FFFFFF" strokeOpacity="0.78" strokeWidth="1.2" fill="none" />
                <path d="M31 24 Q31 21 34 20 L65 8 Q68 7 68 10 L68 41 Q68 43 65 44 L34 56 Q31 57 31 54 Z" fill="#F8FAFC" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M35 24 L64 13 L64 39 L35 50 Z" fill="#DBEAFE" stroke="#1E293B" strokeWidth="1.2" strokeLinejoin="round" />
                <path d="M37 26 L46 22.5 L37 35 Z" fill="#FFFFFF" fillOpacity="0.55" />
                <line x1="40" y1="32" x2="55" y2="26.5" stroke="#0B3AA8" strokeWidth="1.8" strokeLinecap="round" />
                <line x1="40" y1="38" x2="59" y2="31" stroke="#3B82F6" strokeWidth="1.6" strokeLinecap="round" />
                <line x1="40" y1="43.5" x2="51" y2="39.5" stroke="#64748B" strokeWidth="1.4" strokeLinecap="round" />
                <path d="M32 55 L67 42 L85 51 Q87 52 85 53 L50 66 Q48 67 46 66 Z" fill="#FFFFFF" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M32 55 L48 63 L48 67 L32 59 Z" fill="#E2E8F0" stroke="#1E293B" strokeWidth="1.4" strokeLinejoin="round" />
                <path d="M48 63 L86 49 L86 53 L48 67 Z" fill="#CBD5E1" stroke="#1E293B" strokeWidth="1.4" strokeLinejoin="round" />
                <line x1="44" y1="54" x2="65" y2="46.5" stroke="#94A3B8" strokeWidth="1.2" strokeLinecap="round" />
                <line x1="49" y1="57" x2="70" y2="49.5" stroke="#94A3B8" strokeWidth="1.2" strokeLinecap="round" />
                <circle cx="77" cy="54" r="2.2" fill="#10B981" stroke="#1E293B" strokeWidth="0.9" />
              </svg>
            </div>
            <div className="node-content">
              <div className="node-role">CLIENT</div>
              <div className="node-name">Client / Monitor</div>
              <div className="node-ip">{nodes.client}</div>
              <div className="node-status" id="client-status">{clientStatusText}</div>
            </div>
          </div>

          {/* Node 2: Target Server (Rounded Blueprint Pastel-Blue 3D Server Rack) */}
          <div className="topo-node server-node" id="node-server">
            <div className="node-icon pe-iso-device" aria-hidden="true">
              <svg className="node-svg-icon" viewBox="0 0 112 96" fill="none" xmlns="http://www.w3.org/2000/svg">
                <ellipse cx="56" cy="79" rx="42" ry="13.5" fill="rgba(15, 23, 42, 0.06)" />
                <ellipse cx="56" cy="78" rx="33" ry="10" fill="rgba(15, 23, 42, 0.09)" />
                <path d="M22 31 L22 65 Q22 69 26 71 L53 84 Q56 85.5 56 82 L56 46 L22 31 Z" fill="#BFDBFE" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M90 31 L90 65 Q90 69 86 71 L59 84 Q56 85.5 56 82 L56 46 L90 31 Z" fill="#93C5FD" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M52 13 Q56 11 60 13 L87 26 Q91 28 87 30 L60 44 Q56 46 52 44 L25 30 Q21 28 25 26 Z" fill="#DBEAFE" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M53.5 15.2 Q56 14 58.5 15.2 L83.5 27.3 Q85 28 83.5 28.8 L58.5 41.5 Q56 42.8 53.5 41.5 L28.5 28.8 Q27 28 28.5 27.3 Z" stroke="#FFFFFF" strokeOpacity="0.75" strokeWidth="1.25" fill="none" />
                <path d="M56 22 L64 26 L56 30 L48 26 Z" fill="#EFF6FF" stroke="#0B3AA8" strokeWidth="1.3" strokeLinejoin="round" />
                <path d="M27 40 L51 51.5 L51 57 L27 45.5 Z" fill="#EFF6FF" stroke="#1E293B" strokeWidth="1.15" strokeLinejoin="round" />
                <path d="M27 51 L51 62.5 L51 68 L27 56.5 Z" fill="#EFF6FF" stroke="#1E293B" strokeWidth="1.15" strokeLinejoin="round" />
                <path d="M27 62 L51 73.5 L51 79 L27 67.5 Z" fill="#EFF6FF" stroke="#1E293B" strokeWidth="1.15" strokeLinejoin="round" />
                <circle cx="31" cy="45" r="1.7" fill="#10B981" />
                <circle cx="31" cy="56" r="1.7" fill="#10B981" />
                <circle cx="31" cy="67" r="1.7" fill="#0B3AA8" />
                <line x1="36" y1="47.5" x2="47" y2="52.8" stroke="#0B3AA8" strokeWidth="1.5" strokeLinecap="round" />
                <line x1="36" y1="58.5" x2="47" y2="63.8" stroke="#0B3AA8" strokeWidth="1.5" strokeLinecap="round" />
                <line x1="36" y1="69.5" x2="47" y2="74.8" stroke="#3B82F6" strokeWidth="1.5" strokeLinecap="round" />
                <path d="M63 49 L83 39.5 L83 63 L63 72.5 Z" fill="#DBEAFE" fillOpacity="0.65" stroke="#1E293B" strokeWidth="1.15" strokeLinejoin="round" />
                <line x1="66" y1="53" x2="80" y2="46.3" stroke="#1E293B" strokeOpacity="0.45" strokeWidth="1.2" strokeLinecap="round" />
                <line x1="66" y1="59" x2="80" y2="52.3" stroke="#1E293B" strokeOpacity="0.45" strokeWidth="1.2" strokeLinecap="round" />
                <line x1="66" y1="65" x2="80" y2="58.3" stroke="#1E293B" strokeOpacity="0.45" strokeWidth="1.2" strokeLinecap="round" />
              </svg>
            </div>
            <div className="node-content">
              <div className="node-role">TARGET</div>
              <div className="node-name">ElectroShop</div>
              <div className="node-ip">{nodes.target}</div>
              <div className="node-status" id="server-status">{serverStatusText}</div>
            </div>
          </div>

          {/* Node 3: Adversary / Attacker (Rounded Pastel Rose-Red 3D Attacker Unit) */}
          <div className="topo-node hacker-node" id="node-hacker">
            <div className="node-icon pe-iso-device" aria-hidden="true">
              <svg className="node-svg-icon" viewBox="0 0 112 94" fill="none" xmlns="http://www.w3.org/2000/svg">
                <ellipse cx="56" cy="76" rx="42" ry="13" fill="rgba(15, 23, 42, 0.06)" />
                <ellipse cx="56" cy="75" rx="33" ry="9.5" fill="rgba(15, 23, 42, 0.09)" />
                <path d="M21 47 L21 63 Q21 67 25 69 L53 82 Q56 83.5 56 80 L56 62 L21 47 Z" fill="#FECACA" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M91 47 L91 63 Q91 67 87 69 L59 82 Q56 83.5 56 80 L56 62 L91 47 Z" fill="#FCA5A5" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M52 29 Q56 27 60 29 L88 42 Q92 44 88 46 L60 60 Q56 62 52 60 L24 46 Q20 44 24 42 Z" fill="#FEE2E2" stroke="#1E293B" strokeWidth="1.65" strokeLinejoin="round" />
                <path d="M53.5 31.2 Q56 30 58.5 31.2 L84.5 43.2 Q86 44 84.5 44.8 L58.5 57.5 Q56 58.8 53.5 57.5 L27.5 44.8 Q26 44 27.5 43.2 Z" stroke="#FFFFFF" strokeOpacity="0.72" strokeWidth="1.2" fill="none" />
                <circle cx="67" cy="40" r="3.2" fill="#FECACA" stroke="#1E293B" strokeWidth="1.2" />
                <line x1="67" y1="39" x2="67" y2="15" stroke="#1E293B" strokeWidth="2" strokeLinecap="round" />
                <circle cx="67" cy="13" r="6.2" fill="#DC2626" fillOpacity="0.16" />
                <circle cx="67" cy="13" r="3.2" fill="#DC2626" stroke="#1E293B" strokeWidth="1.35" />
                <path d="M27 56 L50 67 L50 74 L27 63 Z" fill="#FFF5F5" stroke="#1E293B" strokeWidth="1.15" strokeLinejoin="round" />
                <circle cx="31.5" cy="61.5" r="2" fill="#DC2626" />
                <line x1="36.5" y1="63.8" x2="46.5" y2="68.5" stroke="#DC2626" strokeWidth="1.6" strokeLinecap="round" />
                <path d="M64 64 L84 54.5 L84 62.5 L64 72 Z" fill="#FEE2E2" fillOpacity="0.75" stroke="#1E293B" strokeWidth="1.1" strokeLinejoin="round" />
                <circle cx="70" cy="65" r="1.4" fill="#1E293B" />
                <circle cx="75" cy="62.6" r="1.4" fill="#1E293B" />
                <circle cx="80" cy="60.2" r="1.4" fill="#DC2626" />
              </svg>
            </div>
            <div className="node-content">
              <div className="node-role">ATTACKER</div>
              <div className="node-name">Adversary</div>
              <div className="node-ip">{nodes.attacker}</div>
              <div className="node-status" id="hacker-status">{hackerStatusText}</div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
