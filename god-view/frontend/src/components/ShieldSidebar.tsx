import { useState } from 'react';
import {
  ChevronsLeft,
  ChevronsRight,
  Power,
  ShieldCheck,
  ShieldOff,
  Trash2,
  X,
} from 'lucide-react';
import type {
  AutoMitigationState,
  DefenseLayersState,
  SocketMetrics,
} from '../types/telemetry';
import { ConfirmDialog } from './ConfirmDialog';

interface ShieldSidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  defense: DefenseLayersState;
  defenseError: string;
  autoMitigation: AutoMitigationState;
  metrics: SocketMetrics;
  onToggleLayer: (layer: 'l1' | 'l2' | 'l3') => Promise<void>;
  onEnableAll: () => Promise<void>;
  onUpdateAutoMit: (patch: Partial<AutoMitigationState>) => Promise<{ ok: boolean; message?: string }>;
  onBlockIp: (ip: string, enforcement: string) => Promise<{ ok: boolean; message?: string }>;
  onUnblockIp: (ip: string) => Promise<void>;
  onClearBlocklist: () => Promise<void>;
}

export function ShieldSidebar({
  collapsed,
  onToggleCollapse,
  defense,
  defenseError,
  autoMitigation,
  metrics,
  onToggleLayer,
  onEnableAll,
  onUpdateAutoMit,
  onBlockIp,
  onUnblockIp,
  onClearBlocklist,
}: ShieldSidebarProps) {
  const [busyLayer, setBusyLayer] = useState<string | null>(null);
  const [ipInput, setIpInput] = useState('');
  const [enforcement, setEnforcement] = useState('BOTH');
  const [blockMsg, setBlockMsg] = useState<{ text: string; isErr: boolean } | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);

  const activeCount = [defense.l1_network, defense.l2_os, Boolean(defense.l3_app)].filter(Boolean).length;

  const handleLayerToggle = async (layer: 'l1' | 'l2' | 'l3') => {
    setBusyLayer(layer);
    try {
      await onToggleLayer(layer);
    } finally {
      setBusyLayer(null);
    }
  };

  const handleManualBlock = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = ipInput.trim();
    if (!trimmed) return;
    const res = await onBlockIp(trimmed, enforcement);
    setBlockMsg({
      text: res.message || (res.ok ? `Đã chặn ${trimmed}` : 'Không thể chặn IP.'),
      isErr: !res.ok,
    });
    if (res.ok) setIpInput('');
  };

  if (collapsed) {
    return (
      <aside className="gv-card" aria-label="Bảng điều khiển khiên đang thu gọn">
        <div className="gv-side-collapsed-bar">
          <button
            type="button"
            className="gv-collapse-btn"
            onClick={onToggleCollapse}
            aria-label="Mở rộng cột Shield"
            title="Mở rộng cột Shield"
          >
            <ChevronsRight size={13} aria-hidden="true" />
          </button>
          <span className="gv-vertical-label">SHIELD ({activeCount}/3)</span>
        </div>
      </aside>
    );
  }

  return (
    <>
      <aside className="gv-card" aria-label="Bảng Điều Khiển Khiên & Auto-Mitigation">
        <div className="gv-card-header">
          <div className="gv-card-title">SHIELD &amp; DEFENSE</div>
          <div className="gv-card-badges">
            <span className={`gv-badge ${activeCount > 0 ? 'ok' : ''}`}>{activeCount} / 3</span>
            <span className={`gv-badge ${activeCount === 3 ? 'ok' : activeCount > 0 ? 'warn' : 'danger'}`}>
              {activeCount === 3 ? 'PROTECTED' : activeCount > 0 ? 'PARTIAL' : 'BYPASSED'}
            </span>
            <button
              type="button"
              className="gv-collapse-btn"
              onClick={onToggleCollapse}
              aria-label="Thu gọn cột Shield"
              title="Thu gọn cột Shield"
            >
              <ChevronsLeft size={13} aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="gv-side-body">
          {/* 3-Layer Shields */}
          <div className="shield-list">
            <button
              type="button"
              disabled={busyLayer !== null}
              onClick={async () => {
                setBusyLayer('all');
                try {
                  await onEnableAll();
                } finally {
                  setBusyLayer(null);
                }
              }}
              className="gv-btn gv-btn-primary"
            >
              <ShieldCheck size={14} aria-hidden="true" />
              <span>{busyLayer === 'all' ? 'ENABLING…' : 'ENABLE ALL (L1 + L2 + L3)'}</span>
            </button>

            {(
              [
                {
                  id: 'l1' as const,
                  name: 'L1 · NETWORK',
                  sub: 'Static ARP & iptables',
                  active: defense.l1_network,
                  statusText: defense.l1_network ? 'ACTIVE' : 'BYPASSED',
                },
                {
                  id: 'l2' as const,
                  name: 'L2 · OS KERNEL',
                  sub: 'SSH Access Control',
                  active: defense.l2_os,
                  statusText: defense.l2_os ? 'ACTIVE' : 'BYPASSED',
                },
                {
                  id: 'l3' as const,
                  name: 'L3 · APP (L7)',
                  sub: 'Rate Limit & IP Ban',
                  active: Boolean(defense.l3_app),
                  statusText:
                    defense.l3_app === null ? 'UNKNOWN' : defense.l3_app ? 'ACTIVE' : 'BYPASSED',
                },
              ] as const
            ).map((layer) => (
              <div key={layer.id} className={`shield-row ${layer.active ? 'is-active' : ''}`}>
                <div className="shield-row-meta">
                  <span className="shield-row-name">{layer.name}</span>
                  <span className="shield-row-sub">
                    {layer.sub} · <strong>{layer.statusText}</strong>
                  </span>
                </div>
                <button
                  type="button"
                  disabled={busyLayer !== null}
                  onClick={() => void handleLayerToggle(layer.id)}
                  aria-label={`Bật hoặc tắt ${layer.name}`}
                  title={layer.active ? `Disable ${layer.name}` : `Enable ${layer.name}`}
                  className={`gv-btn gv-btn-icon ${layer.active ? 'gv-btn-active' : ''}`}
                >
                  {layer.active ? (
                    <ShieldCheck size={14} aria-hidden="true" />
                  ) : (
                    <Power size={14} aria-hidden="true" />
                  )}
                </button>
              </div>
            ))}
          </div>

          {defenseError && (
            <p role="alert" style={{ margin: 0, fontSize: 11, color: 'var(--danger-text)' }}>
              {defenseError}
            </p>
          )}

          {/* Auto-Mitigation & IP Blocklist */}
          <div className="gv-section-box">
            <div className="gv-section-title">
              <span>AUTO-MITIGATION</span>
              <span className={`gv-badge ${autoMitigation.enabled ? 'ok' : ''}`}>
                {autoMitigation.enabled ? 'AUTO' : 'MANUAL'}
              </span>
            </div>

            <button
              type="button"
              onClick={() => void onUpdateAutoMit({ enabled: !autoMitigation.enabled })}
              className={`gv-btn gv-btn-xs ${autoMitigation.enabled ? 'gv-btn-active' : ''}`}
            >
              {autoMitigation.enabled ? (
                <>
                  <ShieldCheck size={13} aria-hidden="true" />
                  <span>AUTO ACTIVE</span>
                </>
              ) : (
                <>
                  <ShieldOff size={13} aria-hidden="true" />
                  <span>MANUAL MODE</span>
                </>
              )}
            </button>

            <div className="auto-mit-checks">
              <label className="auto-mit-check">
                <input
                  type="checkbox"
                  checked={autoMitigation.auto_block_ip}
                  onChange={(e) => void onUpdateAutoMit({ auto_block_ip: e.target.checked })}
                />
                <span>Auto-Block</span>
              </label>
              <label className="auto-mit-check">
                <input
                  type="checkbox"
                  checked={autoMitigation.auto_enable_shield}
                  onChange={(e) => void onUpdateAutoMit({ auto_enable_shield: e.target.checked })}
                />
                <span>Auto-Shield</span>
              </label>
            </div>

            <div className="gv-section-title" style={{ marginTop: 4 }}>
              <span>BLOCKLIST ({autoMitigation.active_blocklist.length})</span>
              <button
                type="button"
                disabled={autoMitigation.active_blocklist.length === 0}
                onClick={() => setConfirmClearOpen(true)}
                aria-label="Xóa toàn bộ IP blocklist"
                title="Clear all blocked IPs"
                className="gv-btn gv-btn-xs gv-btn-danger gv-btn-icon"
              >
                <Trash2 size={12} aria-hidden="true" />
              </button>
            </div>

            <form className="blocklist-form" onSubmit={handleManualBlock}>
              <label htmlFor="manual-block-ip" className="sr-only">
                Nhập địa chỉ IP cần chặn
              </label>
              <input
                id="manual-block-ip"
                name="ip"
                type="text"
                autoComplete="off"
                spellCheck={false}
                value={ipInput}
                onChange={(e) => setIpInput(e.target.value)}
                placeholder="Nhập IP cần chặn (vd: 192.168.1.102)…"
                className="gv-input mono"
              />
              <div className="blocklist-form-row">
                <select
                  aria-label="Lớp chặn IP"
                  value={enforcement}
                  onChange={(e) => setEnforcement(e.target.value)}
                  className="gv-select"
                >
                  <option value="BOTH">L1 + L3</option>
                  <option value="L1_IPTABLES">L1 iptables</option>
                  <option value="L3_APP_BAN">L3 App</option>
                </select>
                <button type="submit" className="gv-btn gv-btn-xs gv-btn-danger">
                  Block
                </button>
              </div>
            </form>

            {blockMsg && (
              <div
                role="status"
                aria-live="polite"
                style={{
                  fontSize: 10.5,
                  color: blockMsg.isErr ? 'var(--danger-text)' : 'var(--safe-text)',
                }}
              >
                {blockMsg.text}
              </div>
            )}

            <div className="blocklist-items" aria-live="polite">
              {autoMitigation.active_blocklist.length === 0 ? (
                <div style={{ fontSize: 11, color: 'var(--text-muted)', textAlign: 'center', padding: 6 }}>
                  No blocked IPs
                </div>
              ) : (
                autoMitigation.active_blocklist.map((entry) => (
                  <div key={entry.ip} className="blocklist-item">
                    <div style={{ minWidth: 0 }}>
                      <div className="mono" style={{ fontWeight: 700, color: 'var(--danger-text)' }}>
                        {entry.ip}
                      </div>
                      <div style={{ fontSize: 9.5, color: 'var(--text-muted)' }}>
                        {entry.source} · {entry.enforcement}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void onUnblockIp(entry.ip)}
                      aria-label={`Gỡ chặn ${entry.ip}`}
                      className="gv-btn gv-btn-xs gv-btn-icon"
                    >
                      <X size={12} aria-hidden="true" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* TCP Socket Telemetry */}
          <div className="gv-section-box">
            <div className="gv-section-title">
              <span>TCP SOCKET TELEMETRY</span>
            </div>
            <div className="socket-meter-row">
              <div className="socket-meter-head">
                <span>ESTABLISHED</span>
                <span>{metrics.established}</span>
              </div>
              <div className="meter-track">
                <div
                  className="meter-fill green"
                  style={{ width: `${Math.min(100, (metrics.established / 80) * 100)}%` }}
                />
              </div>
            </div>
            <div className="socket-meter-row">
              <div className="socket-meter-head">
                <span>TIME_WAIT</span>
                <span>{metrics.time_wait}</span>
              </div>
              <div className="meter-track">
                <div
                  className="meter-fill amber"
                  style={{ width: `${Math.min(100, (metrics.time_wait / 120) * 100)}%` }}
                />
              </div>
            </div>
          </div>
        </div>
      </aside>

      <ConfirmDialog
        open={confirmClearOpen}
        title="Xóa toàn bộ IP Blocklist?"
        description={`Gỡ chặn tất cả ${autoMitigation.active_blocklist.length} địa chỉ IP khỏi cả L1 iptables và L3 App?`}
        confirmLabel="Xóa Blocklist"
        onCancel={() => setConfirmClearOpen(false)}
        onConfirm={async () => {
          await onClearBlocklist();
          setConfirmClearOpen(false);
        }}
      />
    </>
  );
}
