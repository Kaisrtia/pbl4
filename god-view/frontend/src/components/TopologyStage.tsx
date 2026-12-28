import { useCallback, useEffect, useRef, useState } from 'react';
import { Box, Grid2x2, Home, Minus, Plus, RefreshCw } from 'lucide-react';
import type {
  DefenseLayersState,
  LanHeartbeatSnapshot,
  NetworkState,
  NodesMap,
  OsL7State,
  TelemetryLog,
  TopoRenderMode,
} from '../types/telemetry';
import {
  Topology3DEngine,
  type CameraPreset,
  type ProjectedNodeCoord,
  type TopologySnapshot,
} from '../topology/Topology3DEngine';
import { Topology2DCanvas } from '../topology/Topology2DCanvas';
import { TOPOLOGY_NODES, type NodeId } from '../topology/topologyConfig';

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
  const [mode, setMode] = useState<TopoRenderMode>('3d');
  const [preset, setPreset] = useState<CameraPreset>('iso');
  const [autoOrbit, setAutoOrbit] = useState(false);
  const [projected, setProjected] = useState<Record<NodeId, ProjectedNodeCoord>>({
    client: { x: 0, y: 0, visible: false },
    server: { x: 0, y: 0, visible: false },
    hacker: { x: 0, y: 0, visible: false },
  });

  const hostRef = useRef<HTMLDivElement>(null);
  const overlayRef = useRef<HTMLDivElement>(null);
  const engineRef = useRef<Topology3DEngine | null>(null);

  const sshActive = Boolean(osL7State.reverse_shell?.active && !defense.l2_os);
  const mitmActive = Boolean(networkState.mitm_active && !defense.l1_network);

  const snapshotRef = useRef<TopologySnapshot>({
    defense,
    mitmActive,
    sshActive,
    serverCompromised: sshActive,
  });
  snapshotRef.current = { defense, mitmActive, sshActive, serverCompromised: sshActive };

  useEffect(() => {
    if (!visible || mode !== '3d') {
      engineRef.current?.dispose();
      engineRef.current = null;
      return;
    }
    const host = hostRef.current;
    const overlay = overlayRef.current;
    if (!host || !overlay) return;

    try {
      const engine = new Topology3DEngine({
        host,
        overlay,
        getSnapshot: () => snapshotRef.current,
        onProject: (coords) => setProjected(coords),
      });
      engineRef.current = engine;
      const unsub = subscribePacket((log) => engine.spawnFromLog(log));
      return () => {
        unsub();
        engine.dispose();
        engineRef.current = null;
      };
    } catch {
      setMode('2d');
      return undefined;
    }
  }, [visible, mode, subscribePacket]);

  useEffect(() => {
    engineRef.current?.clearParticles();
  }, [clearParticlesSignal]);

  const handlePreset = useCallback((next: CameraPreset) => {
    setPreset(next);
    engineRef.current?.setPreset(next);
  }, []);

  const targetMachine = lanHeartbeat?.machines?.target;
  const attackerMachine = lanHeartbeat?.machines?.attacker;

  const nodeIp = (id: NodeId) =>
    id === 'client' ? nodes.client : id === 'server' ? nodes.target : nodes.attacker;

  const nodeStatus = (id: NodeId) => {
    if (id === 'client') return 'MONITOR · WHITELIST';
    if (id === 'server') {
      if (sshActive) return `SSH :${osL7State.reverse_shell.hacker_port || 22} ACTIVE`;
      return targetMachine?.status ? `${targetMachine.status} (${targetMachine.rtt_ms ?? '--'}ms)` : 'ONLINE';
    }
    if (mitmActive) return 'MITM INTERCEPTING';
    return attackerMachine?.status || 'STANDBY';
  };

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

      <div className={`topo-stage ${mode === '3d' ? 'mode-3d' : ''}`}>
        {/* 3D / 2D Toggle */}
        <div className="topo-mode-switch" role="group" aria-label="Chế độ hiển thị Topology">
          <button
            type="button"
            className={`topo-mode-btn ${mode === '3d' ? 'is-active' : ''}`}
            onClick={() => setMode('3d')}
          >
            <Box size={11} aria-hidden="true" />
            <span>3D ISO</span>
          </button>
          <button
            type="button"
            className={`topo-mode-btn ${mode === '2d' ? 'is-active' : ''}`}
            onClick={() => setMode('2d')}
          >
            <Grid2x2 size={11} aria-hidden="true" />
            <span>2D FLAT</span>
          </button>
        </div>

        {/* 3D Camera Controls */}
        {mode === '3d' && (
          <>
            <div className="topo-3d-toolbar" role="toolbar" aria-label="Điều khiển camera 3D">
              <button
                type="button"
                className="topo-tool-btn"
                onClick={() => engineRef.current?.zoom(0.84)}
                aria-label="Phóng to"
                title="Zoom In"
              >
                <Plus size={13} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="topo-tool-btn"
                onClick={() => engineRef.current?.zoom(1.18)}
                aria-label="Thu nhỏ"
                title="Zoom Out"
              >
                <Minus size={13} aria-hidden="true" />
              </button>
              <div className="topo-tool-sep" />
              {(['iso', 'top', 'target'] as const).map((p) => (
                <button
                  key={p}
                  type="button"
                  className={`topo-tool-btn ${preset === p ? 'is-active' : ''}`}
                  onClick={() => handlePreset(p)}
                >
                  {p === 'target' ? 'TGT' : p.toUpperCase()}
                </button>
              ))}
              <div className="topo-tool-sep" />
              <button
                type="button"
                className={`topo-tool-btn ${autoOrbit ? 'is-active' : ''}`}
                aria-label="Tự động xoay camera"
                title="Toggle Auto Orbit"
                onClick={() => {
                  const next = !autoOrbit;
                  setAutoOrbit(next);
                  engineRef.current?.setAutoOrbit(next);
                }}
              >
                <RefreshCw size={12} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="topo-tool-btn"
                aria-label="Đặt lại góc nhìn mặc định"
                title="Reset Camera"
                onClick={() => {
                  setAutoOrbit(false);
                  engineRef.current?.setAutoOrbit(false);
                  handlePreset('iso');
                }}
              >
                <Home size={12} aria-hidden="true" />
              </button>
            </div>
            <div className="topo-3d-hint" aria-hidden="true">
              Drag to orbit · Scroll to zoom · Right-drag to pan
            </div>
          </>
        )}

        <div ref={hostRef} className="topo-3d-host" style={{ display: mode === '3d' ? 'block' : 'none' }} />
        <div ref={overlayRef} className="topo-3d-overlay" style={{ display: mode === '3d' ? 'block' : 'none' }} />

        <Topology2DCanvas
          active={visible && mode === '2d'}
          defense={defense}
          mitmActive={mitmActive}
          subscribePacket={subscribePacket}
          clearSignal={clearParticlesSignal}
        />

        {/* Live Telemetry Node Pills (Anchored via 3D projection or 2D normalized coords) */}
        {TOPOLOGY_NODES.map((node) => {
          const isCompromised =
            (node.id === 'server' && sshActive) || (node.id === 'hacker' && mitmActive);
          const posStyle =
            mode === '3d'
              ? {
                  left: `${projected[node.id].x}px`,
                  top: `${projected[node.id].y}px`,
                  display: projected[node.id].visible ? 'inline-flex' : 'none',
                }
              : {
                  left: `${node.pos2d.x * 100}%`,
                  top: `${Math.min(92, node.pos2d.y * 100 + 13)}%`,
                };

          return (
            <div
              key={node.id}
              className={`topo-node-pill ${isCompromised ? 'is-compromised' : ''}`}
              style={posStyle}
            >
              <span className="topo-node-name">{node.label}</span>
              <span className="topo-node-ip">{nodeIp(node.id)}</span>
              <span className="topo-node-status">{nodeStatus(node.id)}</span>
            </div>
          );
        })}
      </div>
    </section>
  );
}
