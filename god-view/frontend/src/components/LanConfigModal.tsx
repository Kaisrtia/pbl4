import { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import type { LanConfig, LanHeartbeatSnapshot } from '../types/telemetry';
import { formatTimeOnly } from '../lib/format';

interface LanConfigModalProps {
  open: boolean;
  lanConfig: LanConfig | null;
  lanHeartbeat: LanHeartbeatSnapshot | null;
  detectedMonitorIps: string[];
  onClose: () => void;
  onProbe: () => Promise<boolean>;
  onSave: (patch: Record<string, unknown>) => Promise<{ ok: boolean; message?: string }>;
}

export function LanConfigModal({
  open,
  lanConfig,
  lanHeartbeat,
  detectedMonitorIps,
  onClose,
  onProbe,
  onSave,
}: LanConfigModalProps) {
  const [mode, setMode] = useState('lan-3-machines');
  const [monitorIp, setMonitorIp] = useState('');
  const [targetIp, setTargetIp] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [targetAgentUrl, setTargetAgentUrl] = useState('');
  const [clientIp, setClientIp] = useState('');
  const [attackerIp, setAttackerIp] = useState('');
  const [attackerUrl, setAttackerUrl] = useState('');
  const [feedback, setFeedback] = useState<{ text: string; isErr: boolean } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open || !lanConfig) return;
    setFeedback(null);
    setMode(lanConfig.deployment_mode || 'lan-3-machines');
    setMonitorIp(lanConfig.endpoints.monitor_ip || '');
    setTargetIp(lanConfig.endpoints.target_ip || '');
    setTargetUrl(lanConfig.endpoints.target_app_url || '');
    setTargetAgentUrl(lanConfig.endpoints.target_agent_url || '');
    setClientIp(lanConfig.endpoints.client_ip || '');
    setAttackerIp(lanConfig.endpoints.attacker_ip || '');
    setAttackerUrl(lanConfig.endpoints.attacker_url || '');
  }, [open, lanConfig]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, onClose]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const res = await onSave({
        deployment_mode: mode,
        monitor_ip: monitorIp.trim(),
        target_ip: targetIp.trim(),
        target_app_url: targetUrl.trim(),
        target_agent_url: targetAgentUrl.trim(),
        client_ip: clientIp.trim(),
        attacker_ip: attackerIp.trim(),
        attacker_url: attackerUrl.trim(),
      });
      setFeedback({ text: res.message || (res.ok ? 'Đã lưu.' : 'Lỗi lưu cấu hình.'), isErr: !res.ok });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="gv-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="lan-cfg-title"
      onClick={() => !busy && onClose()}
    >
      <div className="gv-modal" style={{ maxWidth: 760 }} onClick={(e) => e.stopPropagation()}>
        <div className="gv-modal-head">
          <div>
            <h2 id="lan-cfg-title" style={{ margin: 0, fontSize: 14, color: 'var(--cobalt)' }}>
              3-MACHINE LAN CONFIGURATION &amp; HEALTH CHECK
            </h2>
            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              Cập nhật động IP/Endpoint LAN thật (lưu cục bộ, không cần restart server)
            </div>
          </div>
          <button
            type="button"
            className="gv-btn gv-btn-icon"
            onClick={onClose}
            aria-label="Đóng cấu hình LAN"
          >
            <X size={14} aria-hidden="true" />
          </button>
        </div>

        <div className="gv-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {lanHeartbeat?.machines && (
            <div className="gv-section-box">
              <div className="gv-section-title">
                <span>TRẠNG THÁI KẾT NỐI THỰC TẾ</span>
                <span>Cập nhật: {formatTimeOnly(lanHeartbeat.updated_at)}</span>
              </div>
              <div className="gv-kpi-grid">
                {(['target', 'attacker', 'monitor'] as const).map((k) => {
                  const m = lanHeartbeat.machines![k];
                  if (!m) return null;
                  return (
                    <div key={k} className="insp-item-card">
                      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                        <strong>{m.machine_label}</strong>
                        <span className={`gv-badge ${(m.status || '').toLowerCase()}`}>
                          {m.status}
                        </span>
                      </div>
                      <div className="mono" style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 3 }}>
                        {m.endpoint}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="gv-section-box">
            <div className="gv-section-title">
              <span>CẤU HÌNH ENDPOINT ĐỘNG</span>
              <span className="gv-badge cobalt">
                SOURCE: {(lanConfig?.config_source || 'env').toUpperCase()}
              </span>
            </div>

            {detectedMonitorIps.length > 0 && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', fontSize: 11 }}>
                <span style={{ color: 'var(--text-muted)' }}>IP LAN tự nhận diện (Máy 3):</span>
                {detectedMonitorIps.map((ip) => (
                  <button
                    key={ip}
                    type="button"
                    className="gv-btn gv-btn-xs"
                    onClick={() => {
                      setMonitorIp(ip);
                      setClientIp(ip);
                    }}
                  >
                    {ip}
                  </button>
                ))}
              </div>
            )}

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 10 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11 }}>
                <span>Chế độ triển khai</span>
                <select className="gv-select" value={mode} onChange={(e) => setMode(e.target.value)}>
                  <option value="lan-3-machines">3 Máy Vật Lý trên LAN</option>
                  <option value="docker-lab">Docker Lab</option>
                </select>
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11 }}>
                <span>Máy 3 · Monitor IP (Whitelist)</span>
                <input className="gv-input mono" spellCheck={false} value={monitorIp} onChange={(e) => setMonitorIp(e.target.value)} required />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11 }}>
                <span>Máy 1 · Target Server IP</span>
                <input className="gv-input mono" spellCheck={false} value={targetIp} onChange={(e) => setTargetIp(e.target.value)} required />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11 }}>
                <span>Máy 1 · ElectroShop App URL</span>
                <input className="gv-input mono" type="url" spellCheck={false} value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} required />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11 }}>
                <span>Máy 1 · Defense / Packet Agent URL</span>
                <input className="gv-input mono" type="url" spellCheck={false} value={targetAgentUrl} onChange={(e) => setTargetAgentUrl(e.target.value)} />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11 }}>
                <span>Client Hợp Lệ IP</span>
                <input className="gv-input mono" spellCheck={false} value={clientIp} onChange={(e) => setClientIp(e.target.value)} required />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11 }}>
                <span>Máy 2 · Attacker IP</span>
                <input className="gv-input mono" spellCheck={false} value={attackerIp} onChange={(e) => setAttackerIp(e.target.value)} required />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11 }}>
                <span>Máy 2 · Attacker Controller URL</span>
                <input className="gv-input mono" type="url" spellCheck={false} value={attackerUrl} onChange={(e) => setAttackerUrl(e.target.value)} required />
              </label>
            </div>

            {feedback && (
              <div
                role="status"
                aria-live="polite"
                style={{
                  fontSize: 11.5,
                  color: feedback.isErr ? 'var(--danger-text)' : 'var(--safe-text)',
                }}
              >
                {feedback.text}
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, paddingTop: 4 }}>
              <button
                type="button"
                disabled={busy}
                className="gv-btn"
                onClick={async () => {
                  setBusy(true);
                  try {
                    const ok = await onProbe();
                    setFeedback({
                      text: ok ? 'Đã probe thành công Máy 1 & Máy 2.' : 'Probe thất bại.',
                      isErr: !ok,
                    });
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                TEST ALL CONNECTIONS
              </button>
              <button type="submit" disabled={busy} className="gv-btn gv-btn-primary">
                {busy ? 'SAVING…' : 'SAVE & APPLY LAN CONFIG'}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
