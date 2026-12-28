import { useEffect, useRef, useState } from 'react';
import {
  BarChart3,
  ChevronDown,
  Database,
  Layers,
  ListFilter,
  Lock,
  RotateCcw,
  Shield,
} from 'lucide-react';
import type { LanHeartbeatSnapshot, WorkspaceTab } from '../types/telemetry';

interface TopbarProps {
  activeTab: WorkspaceTab;
  rulesHitCount: number;
  sshSuspiciousCount: number;
  sshSessionsCount: number;
  connected: boolean;
  bufferCount: number;
  bufferCapacity: number;
  lanHeartbeat: LanHeartbeatSnapshot | null;
  onSelectTab: (tab: WorkspaceTab) => void;
  onProbeLan: () => Promise<boolean>;
  onOpenLanModal: () => void;
  onRequestReset: () => void;
}

export function Topbar({
  activeTab,
  rulesHitCount,
  sshSuspiciousCount,
  sshSessionsCount,
  connected,
  bufferCount,
  bufferCapacity,
  lanHeartbeat,
  onSelectTab,
  onProbeLan,
  onOpenLanModal,
  onRequestReset,
}: TopbarProps) {
  const [lanOpen, setLanOpen] = useState(false);
  const [probing, setProbing] = useState(false);
  const popRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (popRef.current && !popRef.current.contains(e.target as Node)) {
        setLanOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setLanOpen(false);
    };
    document.addEventListener('click', onDocClick);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('click', onDocClick);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, []);

  const targetM = lanHeartbeat?.machines?.target;
  const attackerM = lanHeartbeat?.machines?.attacker;
  const monitorM = lanHeartbeat?.machines?.monitor;

  const statusCls = (s?: string) => (s || 'unknown').toLowerCase();

  return (
    <header className="gv-topbar">
      <div className="gv-brand">
        <div className="gv-logo" aria-hidden="true">
          <Shield size={16} />
        </div>
        <div>
          <h1 className="gv-title" translate="no">
            PROTOCOL <em>SIEM</em>
            <span className="gv-badge cobalt">v2.0</span>
          </h1>
          <div className="gv-subtitle">NETWORK PROTOCOL ANALYZER &amp; TELEMETRY HUB</div>
        </div>
      </div>

      <nav className="gv-ws-tabs" role="tablist" aria-label="Không gian làm việc trung tâm">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'topology'}
          onClick={() => onSelectTab('topology')}
          className={`gv-ws-tab ${activeTab === 'topology' ? 'is-active' : ''}`}
        >
          <Layers size={13} aria-hidden="true" />
          <span>TOPOLOGY</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'packets'}
          onClick={() => onSelectTab('packets')}
          className={`gv-ws-tab ${activeTab === 'packets' ? 'is-active' : ''}`}
        >
          <ListFilter size={13} aria-hidden="true" />
          <span>RULES</span>
          <span className="gv-tab-pill">{rulesHitCount} HITS</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'analytics'}
          onClick={() => onSelectTab('analytics')}
          className={`gv-ws-tab ${activeTab === 'analytics' ? 'is-active' : ''}`}
        >
          <BarChart3 size={13} aria-hidden="true" />
          <span>ANALYTICS</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'ssh'}
          onClick={() => onSelectTab('ssh')}
          className={`gv-ws-tab ${activeTab === 'ssh' ? 'is-active' : ''}`}
        >
          <Lock size={13} aria-hidden="true" />
          <span>SSH GUARD</span>
          <span className="gv-tab-pill">
            {sshSuspiciousCount > 0 ? `${sshSuspiciousCount} ALERT` : sshSessionsCount}
          </span>
        </button>
      </nav>

      <div className="gv-topbar-right">
        <div className="lan-anchor" ref={popRef}>
          <button
            type="button"
            className="lan-trigger"
            aria-expanded={lanOpen}
            aria-controls="lan-popover-menu"
            title="Trạng thái kết nối 3 máy vật lý trên mạng LAN"
            onClick={() => setLanOpen((v) => !v)}
          >
            <span className="lan-dot-group">
              M1 <span className={`lan-led ${statusCls(targetM?.status)}`} />
            </span>
            <span>·</span>
            <span className="lan-dot-group">
              M2 <span className={`lan-led ${statusCls(attackerM?.status)}`} />
            </span>
            <span>·</span>
            <span className="lan-dot-group">
              M3 <span className={`lan-led ${statusCls(monitorM?.status || 'online')}`} />
            </span>
            <ChevronDown size={12} aria-hidden="true" />
          </button>

          {lanOpen && (
            <section
              id="lan-popover-menu"
              aria-label="Trạng thái kết nối 3 máy LAN"
              className="lan-popover"
            >
              <div className="lan-pop-head">
                <span>3-MACHINE LAN HEARTBEAT</span>
                <span className="gv-badge cobalt">
                  {(lanHeartbeat?.deployment_mode || 'LAN-3-MACHINES').toUpperCase()}
                </span>
              </div>

              <div className="lan-machine-list">
                {(
                  [
                    { key: 'target', label: 'M1 · TARGET', data: targetM, isMonitor: false },
                    { key: 'attacker', label: 'M2 · ATTACKER', data: attackerM, isMonitor: false },
                    { key: 'monitor', label: 'M3 · MONITOR', data: monitorM, isMonitor: true },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    className="lan-machine-btn"
                    onClick={() => {
                      setLanOpen(false);
                      onOpenLanModal();
                    }}
                  >
                    <div>
                      <span className="lan-machine-name">{item.label}</span>
                      <span className="lan-machine-ip">{item.data?.ip || '--.--.--.--'}</span>
                    </div>
                    <div className="lan-machine-stat">
                      <span className={`gv-badge ${statusCls(item.data?.status || (item.isMonitor ? 'online' : 'unknown'))}`}>
                        {item.data?.status || (item.isMonitor ? 'ONLINE' : 'CHECKING')}
                      </span>
                      <span className="lan-machine-ip">
                        {item.isMonitor
                          ? 'WHITELIST'
                          : typeof item.data?.rtt_ms === 'number'
                            ? `${item.data.rtt_ms} ms`
                            : '-- ms'}
                      </span>
                    </div>
                  </button>
                ))}
              </div>

              <div className="lan-pop-actions">
                <button
                  type="button"
                  disabled={probing}
                  className="gv-btn gv-btn-xs"
                  onClick={async () => {
                    setProbing(true);
                    try {
                      await onProbeLan();
                    } finally {
                      setProbing(false);
                    }
                  }}
                >
                  {probing ? 'PROBING…' : 'PROBE'}
                </button>
                <button
                  type="button"
                  className="gv-btn gv-btn-xs gv-btn-primary"
                  onClick={() => {
                    setLanOpen(false);
                    onOpenLanModal();
                  }}
                >
                  LAN CONFIG
                </button>
              </div>
            </section>
          )}
        </div>

        <div className="gv-socket-pill" role="status" aria-live="polite">
          <span className={`lan-led ${connected ? 'online' : 'offline'}`} aria-hidden="true" />
          <span>{connected ? `CONNECTED :${window.location.port || '4000'}` : 'DISCONNECTED'}</span>
        </div>

        <div className="gv-metric-pill" title="Ring buffer usage">
          <Database size={12} aria-hidden="true" />
          <span>
            {bufferCount} / {bufferCapacity}
          </span>
        </div>

        <button
          type="button"
          className="gv-btn gv-btn-danger gv-btn-icon"
          onClick={onRequestReset}
          title="Reset lab state, counters, and shields"
          aria-label="Reset lab state"
        >
          <RotateCcw size={14} aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}
