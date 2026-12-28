import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Ban, ChevronsLeft, ChevronsRight } from 'lucide-react';
import type {
  BlocklistEntry,
  CorrelationIncident,
  CorrelationSummary,
  InspectorTab,
  NetworkState,
  OsL7State,
  ProcessNode,
} from '../types/telemetry';

interface InspectorSidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  sshSessionsCount?: number;
  activeBlocklist?: BlocklistEntry[];
  onBlockIp?: (ip: string, enforcement: string, reason?: string) => Promise<{ ok: boolean; message?: string }>;
  networkState: NetworkState;
  osL7State: OsL7State;
  incidents: CorrelationIncident[];
  correlationSummary: CorrelationSummary;
}

function formatProcUser(user?: string): string {
  if (!user) return '';
  const trimmed = String(user).trim();
  if (trimmed === '0') return 'root';
  if (/^\d+$/.test(trimmed)) return `uid:${trimmed}`;
  return trimmed;
}

function ProcessTreeBranch({ nodes, depth = 0 }: { nodes: ProcessNode[]; depth?: number }) {
  return (
    <div className={depth === 0 ? 'pstree-tree' : 'pstree-children'}>
      {nodes.map((proc) => {
        const userLabel = formatProcUser(proc.user);
        const cmdTrim = proc.cmd ? proc.cmd.trim() : '';
        const showCmd = Boolean(cmdTrim && cmdTrim !== proc.name.trim());
        const hasChildren = Array.isArray(proc.children) && proc.children.length > 0;
        return (
          <div key={`${proc.pid}-${proc.name}`} className="pstree-branch">
            <div className={`pstree-row ${proc.suspicious ? 'is-danger' : ''}`}>
              <span className={`pstree-dot ${proc.suspicious ? 'is-danger' : ''}`} aria-hidden="true" />
              <span className="pstree-name">{proc.name}</span>
              <span className="pstree-pid">#{proc.pid}</span>
              {userLabel && <span className="pstree-user">{userLabel}</span>}
            </div>
            {showCmd && <div className="pstree-cmd">{cmdTrim}</div>}
            {hasChildren && <ProcessTreeBranch nodes={proc.children!} depth={depth + 1} />}
          </div>
        );
      })}
    </div>
  );
}

export function InspectorSidebar({
  collapsed,
  onToggleCollapse,
  sshSessionsCount = 0,
  activeBlocklist = [],
  onBlockIp,
  networkState,
  osL7State,
  incidents,
  correlationSummary,
}: InspectorSidebarProps) {
  const [activeCard, setActiveCard] = useState<InspectorTab>('arp-cache-card');
  const [blockingIp, setBlockingIp] = useState<string | null>(null);

  const arpTable = Array.isArray(networkState.arp_table) ? networkState.arp_table : [];
  const pstree = Array.isArray(osL7State.pstree) ? osL7State.pstree : [];
  const l7Alerts = Array.isArray(osL7State.l7_alerts) ? osL7State.l7_alerts : [];

  const hasArpSpoof = networkState.mitm_active || arpTable.some((e) => e.spoofed);
  const arpFsm = String(networkState.arp_defense?.fsm_state || '').toUpperCase();
  const hasArpAlert = hasArpSpoof || arpFsm === 'CONFLICT' || arpFsm === 'SUSPICIOUS';
  const hasSsh = Boolean(osL7State.reverse_shell?.active);
  const ddosCount =
    osL7State.l7_counters?.heavy_dos_count ??
    osL7State.l7_counters?.heavy_dos ??
    l7Alerts.length;
  const hasDdos = l7Alerts.length > 0 || ddosCount > 0;

  // Tự động chuyển tab Inspector khi có nhận diện tấn công mới (không cản người dùng bấm tay)
  const prevSignalsRef = useRef({
    arpAlert: hasArpAlert,
    sshActive: hasSsh,
    sshSessions: sshSessionsCount,
    ddosCount,
    l7Len: l7Alerts.length,
  });

  useEffect(() => {
    const prev = prevSignalsRef.current;
    if (hasArpAlert && !prev.arpAlert) {
      setActiveCard('arp-cache-card');
    } else if ((hasSsh && !prev.sshActive) || sshSessionsCount > prev.sshSessions) {
      setActiveCard('pstree-card');
    } else if (ddosCount > prev.ddosCount || l7Alerts.length > prev.l7Len) {
      setActiveCard('l7-alerts-card');
    }
    prevSignalsRef.current = {
      arpAlert: hasArpAlert,
      sshActive: hasSsh,
      sshSessions: sshSessionsCount,
      ddosCount,
      l7Len: l7Alerts.length,
    };
  }, [hasArpAlert, hasSsh, sshSessionsCount, ddosCount, l7Alerts.length]);

  if (collapsed) {
    return (
      <aside className="gv-card gv-right-panel" aria-label="Inspector đang thu gọn">
        <div className="gv-side-collapsed-bar">
          <button
            type="button"
            className="gv-collapse-btn"
            onClick={onToggleCollapse}
            aria-label="Mở rộng cột Inspector"
            title="Mở rộng cột Inspector"
          >
            <ChevronsLeft size={13} aria-hidden="true" />
          </button>
          <span className="gv-vertical-label">INSPECTOR</span>
        </div>
      </aside>
    );
  }

  return (
    <aside className="gv-card gv-right-panel" aria-label="Bảng Thanh Tra Telemetry">
      <div className="gv-card-header">
        <div className="gv-card-title">INSPECTOR</div>
        <button
          type="button"
          className="gv-collapse-btn"
          onClick={onToggleCollapse}
          aria-label="Thu gọn cột Inspector"
          title="Thu gọn cột Inspector"
        >
          <ChevronsRight size={13} aria-hidden="true" />
        </button>
      </div>

      <div className="gv-side-body">
        <div className="insp-quickbar" role="tablist" aria-label="3 bộ giám sát S1/S2/S3">
          {(
            [
              { id: 'arp-cache-card' as const, label: 'ARP', dot: hasArpSpoof ? 'alert' : '' },
              { id: 'pstree-card' as const, label: 'SSH', dot: hasSsh ? 'alert' : '' },
              { id: 'l7-alerts-card' as const, label: 'DDoS', dot: hasDdos ? 'warn' : '' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeCard === tab.id}
              className={`insp-qbtn ${activeCard === tab.id ? 'is-active' : ''}`}
              onClick={() => setActiveCard(tab.id)}
            >
              {tab.label}
              {tab.dot && <span className={`insp-dot ${tab.dot}`} aria-hidden="true" />}
            </button>
          ))}
        </div>

        {/* 1. ARP Cache */}
        {activeCard === 'arp-cache-card' && (
          <div className="gv-section-box">
            <div className="gv-section-title">
              <span>ARP CACHE · L1 S2</span>
              <span className={`gv-badge ${hasArpSpoof ? 'danger' : 'ok'}`}>
                {hasArpSpoof ? 'SPOOFED' : 'VERIFIED'}
              </span>
            </div>
            {hasArpSpoof && (
              <div className="insp-item-card is-danger">
                <div style={{ display: 'flex', alignItems: 'center', gap: 5, fontWeight: 700, color: 'var(--danger-text)' }}>
                  <AlertTriangle size={13} aria-hidden="true" />
                  <span>ARP POISONING DETECTED</span>
                </div>
                {networkState.spoofed_mac && (
                  <code style={{ fontSize: 10.5 }}>MAC: {networkState.spoofed_mac}</code>
                )}
              </div>
            )}
            <div className="arp-entry-list">
              {arpTable.length === 0 ? (
                <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>Waiting for ARP table…</div>
              ) : (
                arpTable.map((entry, idx) => (
                  <div
                    key={`${entry.ip}-${idx}`}
                    className={`insp-item-card ${entry.spoofed ? 'is-danger' : ''}`}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                      <strong>{entry.role || 'NODE'}</strong>
                      <span className={`gv-badge ${entry.spoofed ? 'danger' : 'ok'}`}>
                        {entry.spoofed ? 'MISMATCH' : 'OK'}
                      </span>
                    </div>
                    <div className="mono" style={{ fontSize: 10.5, marginTop: 2 }}>
                      {entry.ip} · {entry.mac}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {/* 2. OS Process Tree */}
        {activeCard === 'pstree-card' && (
          <div className="gv-section-box">
            <div className="gv-section-title">
              <span>OS PROCESS TREE · L2 S1</span>
              <span className={`gv-badge ${hasSsh ? 'danger' : 'ok'}`}>
                {hasSsh ? 'SSH ACTIVE' : 'CLEAN'}
              </span>
            </div>
            {hasSsh && (
              <div className="insp-item-card is-danger">
                <strong>SSH SESSION ACTIVE</strong>
                <div className="mono" style={{ fontSize: 10.5, marginTop: 2 }}>
                  {osL7State.reverse_shell.shell_cmd || osL7State.reverse_shell.command || `ssh :${osL7State.reverse_shell.hacker_port || 22}`}
                </div>
              </div>
            )}
            <div className="pstree-list">
              {pstree.length === 0 ? (
                <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>No process telemetry yet.</div>
              ) : (
                <ProcessTreeBranch nodes={pstree} />
              )}
            </div>
          </div>
        )}

        {/* 4. L7 App DDoS Alerts */}
        {activeCard === 'l7-alerts-card' && (
          <div className="gv-section-box">
            <div className="gv-section-title">
              <span>L7 DDoS ALERTS</span>
            </div>

            <div className="alerts-list">
              {l7Alerts.length === 0 ? (
                <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                  Standby · Waiting for S3 App-layer DDoS
                </div>
              ) : (
                l7Alerts
                  .slice(-25)
                  .reverse()
                  .map((al, idx) => (
                    <div key={al.id || idx} className="insp-item-card is-danger">
                      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                        <strong className="mono">{al.client_ip || '--'}</strong>
                        <span className="gv-badge warn">{al.status_code || al.defense_action || 'ALERT'}</span>
                      </div>
                      <div className="mono" style={{ fontSize: 10, marginTop: 2 }}>
                        {al.endpoint || '/api/reports/analytics'}
                      </div>
                    </div>
                  ))
              )}
            </div>
          </div>
        )}

        {/* Docked Correlation Incidents */}
        <div className="gv-section-box" style={{ marginTop: 'auto' }}>
          <div className="gv-section-title">
            <span>INCIDENTS ({correlationSummary.total_incidents})</span>
            <span className={`gv-badge ${correlationSummary.max_risk_score >= 60 ? 'danger' : 'ok'}`}>
              {correlationSummary.max_risk_score}/100
            </span>
          </div>
          {incidents.length === 0 ? (
            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>None</div>
          ) : (
            <div className="alerts-list" style={{ maxHeight: 170, overflowY: 'auto' }}>
              {incidents.map((inc) => {
                const incIp = (inc.source_ip || inc.src_ip || '').trim();
                const isBlocked = Boolean(incIp && activeBlocklist.some((b) => b.ip === incIp));
                return (
                  <div key={inc.incident_id} className="insp-item-card is-danger">
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                      <strong className="mono">{incIp || '--'}</strong>
                      <span className="gv-badge danger">
                        {inc.status} · {inc.risk_score}
                      </span>
                    </div>
                    {(inc.summary || (Array.isArray(inc.rules) && inc.rules.length > 0)) && (
                      <div style={{ fontSize: 10.5, marginTop: 2 }}>
                        {inc.summary || `${(inc.layers || []).join(' + ')} · ${(inc.rules || []).join(', ')}`}
                      </div>
                    )}
                    {incIp && onBlockIp && (
                      <div className="incident-footer">
                        {isBlocked ? (
                          <span className="gv-badge ok">BLOCKED</span>
                        ) : (
                          <button
                            type="button"
                            disabled={blockingIp === incIp}
                            className="gv-btn gv-btn-xs gv-btn-danger"
                            onClick={async () => {
                              setBlockingIp(incIp);
                              try {
                                await onBlockIp(incIp, 'BOTH', 'Blocked from Correlation Incident');
                              } finally {
                                setBlockingIp(null);
                              }
                            }}
                          >
                            <Ban size={11} aria-hidden="true" />
                            <span>{blockingIp === incIp ? 'Blocking…' : 'Block'}</span>
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
