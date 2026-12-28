import { useEffect, useState } from 'react';
import type { SshSecuritySnapshot } from '../types/telemetry';

interface SshGuardWorkspaceProps {
  sshSecurity: SshSecuritySnapshot;
  defenseL2Active: boolean;
  attackerIp: string;
  onRefresh: () => Promise<{ ok: boolean; message: string }>;
  onContain: (ip?: string) => Promise<{ ok: boolean; message: string }>;
  onRevokeKey: (fingerprint: string) => Promise<{ ok: boolean; message: string }>;
  onAddKey: (publicKey: string) => Promise<{ ok: boolean; message: string }>;
  onBackdoorScan: () => Promise<{ ok: boolean; clean: boolean; message: string }>;
}

const SSH_ANOMALY_LABELS: Record<string, [string, string]> = {
  NON_WHITELIST_IP: ['IP NGOÀI WHITELIST', 'danger'],
  OFF_HOURS: ['NGOÀI GIỜ LÀM VIỆC', 'warn'],
  AUTOMATED_CLIENT: ['CLIENT TỰ ĐỘNG (BOT/PARAMIKO)', 'warn'],
  CONCURRENT_IP: ['ĐĂNG NHẬP 2 IP CÙNG LÚC', 'danger'],
  SFTP_EXFIL: ['ĐỌC FILE SFTP', 'danger'],
  SUSPICIOUS_EXEC: ['LỆNH EXEC NGHI VẤN', 'danger'],
};

interface FeedbackState {
  text: string;
  level: 'info' | 'ok' | 'error';
}

export function SshGuardWorkspace({
  sshSecurity,
  defenseL2Active,
  attackerIp,
  onRefresh,
  onContain,
  onRevokeKey,
  onAddKey,
  onBackdoorScan,
}: SshGuardWorkspaceProps) {
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [newPubKey, setNewPubKey] = useState('');
  const [feedback, setFeedback] = useState<FeedbackState | null>(null);
  const [busy, setBusy] = useState(false);

  const sessions = Array.isArray(sshSecurity.sessions) ? sshSecurity.sessions : [];
  const keys = Array.isArray(sshSecurity.authorized_keys) ? sshSecurity.authorized_keys : [];
  const suspiciousCount = sessions.filter((s) => s.suspicious).length;
  const activeCount = sessions.filter((s) => s.active).length;

  useEffect(() => {
    if (sessions.length === 0) {
      if (selectedSessionId !== null) setSelectedSessionId(null);
      return;
    }
    if (!selectedSessionId || !sessions.some((s) => s.session_id === selectedSessionId)) {
      setSelectedSessionId(sessions[0].session_id);
    }
  }, [sessions, selectedSessionId]);

  const selectedSession =
    sessions.find((s) => s.session_id === selectedSessionId) || sessions[0] || null;

  const ev = sshSecurity.evaluation || {};
  let policyLabel = 'OFF';
  let policyClass = 'is-warn';
  let policySub = 'Chưa bật Khiên L2 SSH';
  if (sshSecurity.l2_ssh_policy_active && ev.l2_agent_synced !== false) {
    policyLabel = 'ENFORCED';
    policyClass = 'is-ok';
    policySub = ev.ssh_policy_mode ? `M1: ${ev.ssh_policy_mode}` : 'sshd_config.d (synced M1)';
  } else if (defenseL2Active && ev.agent_reachable === false) {
    policyLabel = 'UNSYNCED';
    policyClass = 'is-danger';
    policySub = 'M1 Agent :18080 OFFLINE!';
  }

  const handleRefresh = async () => {
    setBusy(true);
    setFeedback({ text: 'Đang đồng bộ trạng thái SSH & authorized_keys từ Máy 1…', level: 'info' });
    const res = await onRefresh();
    setFeedback({ text: res.message, level: res.ok ? 'ok' : 'error' });
    setBusy(false);
  };

  const handleContain = async (ip?: string) => {
    const target = ip || attackerIp;
    setBusy(true);
    setFeedback({ text: `Đang cô lập SSH từ ${target}…`, level: 'info' });
    const res = await onContain(target);
    setFeedback({ text: res.message, level: res.ok ? 'ok' : 'error' });
    setBusy(false);
  };

  const handleRevoke = async (fingerprint: string, rescan = false) => {
    setBusy(true);
    setFeedback({ text: `Đang thu hồi Public Key ${fingerprint}…`, level: 'info' });
    const res = await onRevokeKey(fingerprint);
    setFeedback({ text: res.message, level: res.ok ? 'ok' : 'error' });
    if (res.ok && rescan) {
      const scanRes = await onBackdoorScan();
      setFeedback({ text: scanRes.message, level: scanRes.ok && scanRes.clean ? 'ok' : 'error' });
    }
    setBusy(false);
  };

  const handleScan = async () => {
    setBusy(true);
    setFeedback({ text: 'Đang quét 4 vị trí Backdoor trên Máy 1…', level: 'info' });
    const res = await onBackdoorScan();
    setFeedback({ text: res.message, level: res.ok && res.clean ? 'ok' : 'error' });
    setBusy(false);
  };

  const handleAddKey = async (e: React.FormEvent) => {
    e.preventDefault();
    const val = newPubKey.trim();
    if (!val) return;
    setBusy(true);
    const res = await onAddKey(val);
    if (res.ok) setNewPubKey('');
    setFeedback({ text: res.message, level: res.ok ? 'ok' : 'error' });
    setBusy(false);
  };

  const scanReport = sshSecurity.last_backdoor_scan;
  const findings = Array.isArray(scanReport?.findings) ? scanReport.findings : [];

  return (
    <div className="ssh-stage" aria-label="Trung tâm Giám sát & Phòng thủ Lộ SSH Key">
      <section className="ssh-kpi-strip">
        <div className="ssh-kpi-card">
          <div className="ssh-kpi-label">SSH SESSIONS (SIEM)</div>
          <div className="ssh-kpi-value">{sessions.length}</div>
          <div className="ssh-kpi-sub">
            Suspicious: {suspiciousCount} · Active: {activeCount}
          </div>
        </div>
        <div className="ssh-kpi-card">
          <div className="ssh-kpi-label">L2 SSH POLICY (M1)</div>
          <div className={`ssh-kpi-value ${policyClass}`}>{policyLabel}</div>
          <div className="ssh-kpi-sub">{policySub}</div>
        </div>
        <div className="ssh-kpi-card">
          <div className="ssh-kpi-label">AUTHORIZED KEYS</div>
          <div className="ssh-kpi-value">{keys.length}</div>
          <div className="ssh-kpi-sub">
            {sshSecurity.authorized_keys_backup_active
              ? 'Backup: ACTIVE (Reset khôi phục)'
              : 'Auto-Backup: Ready'}
          </div>
        </div>
      </section>

      {feedback && (
        <div
          className={`ssh-guard-feedback ${
            feedback.level === 'error' ? 'is-error' : feedback.level === 'ok' ? 'is-ok' : ''
          }`}
          role="status"
          aria-live="polite"
        >
          {feedback.text}
        </div>
      )}

      <div className="ssh-main-grid">
        {/* Left: Tracked Sessions + Forensic Command Timeline */}
        <section className="gv-card ssh-sessions-card">
          <div className="gv-card-header">
            <div className="gv-card-title">
              SSH SESSIONS &amp; FORENSIC TIMELINE
              <span className="gv-badge">{sessions.length}</span>
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                disabled={busy}
                className="gv-btn gv-btn-xs"
                title="Đồng bộ trạng thái SSH từ Target Agent (:18080)"
                onClick={() => void handleRefresh()}
              >
                SYNC M1
              </button>
              <button
                type="button"
                disabled={busy}
                className="gv-btn gv-btn-xs gv-btn-danger"
                title="Chặn IP Attacker (iptables :22) + Bật L2 Policy + Kill phiên đang mở"
                onClick={() => void handleContain(attackerIp)}
              >
                KILL &amp; CHẶN SSH
              </button>
            </div>
          </div>

          <div className="ssh-sessions-split">
            <div className="ssh-session-list" aria-live="polite">
              {sessions.length === 0 ? (
                <div className="ssh-empty">
                  Chờ phiên SSH (log Fingerprint / SFTP / exec đẩy về SIEM)…
                </div>
              ) : (
                sessions.map((s) => {
                  const isSel = s.session_id === selectedSession?.session_id;
                  const stateTag = s.contained
                    ? { label: 'CONTAINED', cls: 'ok' }
                    : s.key_revoked
                      ? { label: 'KEY REVOKED', cls: 'ok' }
                      : s.active
                        ? { label: 'ACTIVE', cls: 'danger' }
                        : { label: 'CLOSED', cls: '' };

                  return (
                    <div
                      key={s.session_id}
                      className={`ssh-session-item ${isSel ? 'is-selected' : ''} ${
                        s.contained ? 'is-contained' : s.suspicious ? 'is-suspicious' : ''
                      }`}
                      onClick={() => setSelectedSessionId(s.session_id)}
                    >
                      <div className="ssh-session-top">
                        <span className="ssh-session-who">
                          {s.user}@{s.src_ip}
                        </span>
                        <div className="ssh-anomaly-row">
                          <span className={`ssh-tag ${s.whitelisted ? 'ok' : 'danger'}`}>
                            {s.whitelisted ? 'WHITELIST' : 'NON-WHITELIST'}
                          </span>
                          <span className={`ssh-tag ${stateTag.cls}`}>{stateTag.label}</span>
                        </div>
                      </div>
                      <div className="ssh-session-fp">
                        Key:{' '}
                        {s.fingerprint ||
                          'Chưa có Fingerprint (cần LogLevel VERBOSE / Audit Agent)'}
                      </div>
                      {Array.isArray(s.anomalies) && s.anomalies.length > 0 && (
                        <div className="ssh-anomaly-row">
                          {s.anomalies.map((code) => {
                            const [lbl, cls] = SSH_ANOMALY_LABELS[code] || [code, 'warn'];
                            return (
                              <span key={code} className={`ssh-tag ${cls}`}>
                                {lbl}
                              </span>
                            );
                          })}
                        </div>
                      )}
                      {((!s.whitelisted && !s.contained) || (s.fingerprint && !s.key_revoked)) && (
                        <div className="ssh-session-actions" onClick={(e) => e.stopPropagation()}>
                          {!s.whitelisted && !s.contained && (
                            <button
                              type="button"
                              disabled={busy}
                              className="gv-btn gv-btn-xs gv-btn-danger"
                              onClick={() => void handleContain(s.src_ip)}
                            >
                              KILL &amp; CHẶN IP
                            </button>
                          )}
                          {s.fingerprint && !s.key_revoked && (
                            <button
                              type="button"
                              disabled={busy}
                              className="gv-btn gv-btn-xs"
                              onClick={() => void handleRevoke(s.fingerprint!)}
                            >
                              THU HỒI KEY NÀY
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>

            <div className="ssh-timeline-pane">
              <div className="ssh-sub-head">
                <span>FORENSIC COMMAND &amp; SFTP LOG (OFF-HOST SIEM)</span>
                <span className="ssh-mono-muted">
                  {selectedSession
                    ? `${selectedSession.user}@${selectedSession.src_ip} (${selectedSession.commands?.length || 0} events)`
                    : 'Chọn 1 phiên bên trên'}
                </span>
              </div>
              <div className="ssh-timeline-list">
                {!selectedSession ||
                !Array.isArray(selectedSession.commands) ||
                selectedSession.commands.length === 0 ? (
                  <div className="ssh-empty">
                    Chưa có lệnh/SFTP nào được ghi nhận cho phiên này.
                  </div>
                ) : (
                  selectedSession.commands.map((c, idx) => {
                    const tStr = c.timestamp
                      ? new Date(c.timestamp).toTimeString().slice(0, 8)
                      : '--:--:--';
                    const isBlk = c.kind === 'blocked';
                    return (
                      <div key={`${c.timestamp}-${idx}`} className={`ssh-cmd-row ${isBlk ? 'is-blocked' : ''}`}>
                        <span className="ssh-cmd-time">{tStr}</span>
                        <span className={`ssh-cmd-kind ${c.kind || ''}`}>{c.kind || 'log'}</span>
                        <span className="ssh-cmd-text">{c.command || ''}</span>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        </section>

        {/* Right: Key Rotation + 4-Point Backdoor Scanner */}
        <div className="ssh-right-col">
          <section className="gv-card ssh-keys-card">
            <div className="gv-card-header">
              <div className="gv-card-title">
                SSH KEY ROTATION
                <span className="gv-badge ok">
                  {sshSecurity.authorized_keys_backup_active ? 'BACKUP ACTIVE' : 'AUTO-BACKUP'}
                </span>
              </div>
            </div>
            <div className="ssh-card-body">
              <div className="ssh-key-list">
                {keys.length === 0 ? (
                  <div className="ssh-empty">
                    Chưa có Public Key nào được đồng bộ (bấm SYNC M1 khi Defense Agent :18080 online).
                  </div>
                ) : (
                  keys.map((k) => (
                    <div key={k.fingerprint} className="ssh-key-row">
                      <div className="ssh-key-meta">
                        <span className="ssh-key-fp">{k.fingerprint}</span>
                        <span className="ssh-key-sub">
                          {k.key_type}
                          {k.comment ? ` · ${k.comment}` : ''}
                        </span>
                      </div>
                      <button
                        type="button"
                        disabled={busy}
                        className="gv-btn gv-btn-xs gv-btn-danger"
                        onClick={() => void handleRevoke(k.fingerprint)}
                      >
                        THU HỒI
                      </button>
                    </div>
                  ))
                )}
              </div>

              <form className="ssh-add-key-form" onSubmit={handleAddKey}>
                <label className="ssh-form-label" htmlFor="input-ssh-new-pubkey">
                  Nạp Public Key mới (Admin tự tạo trên máy cá nhân —{' '}
                  <strong>KHÔNG nhập Private Key</strong>):
                </label>
                <div className="ssh-add-key-row">
                  <input
                    type="text"
                    id="input-ssh-new-pubkey"
                    className="gv-input"
                    value={newPubKey}
                    onChange={(e) => setNewPubKey(e.target.value)}
                    placeholder="ssh-ed25519 AAAA... admin@workstation"
                    required
                  />
                  <button type="submit" disabled={busy} className="gv-btn gv-btn-xs gv-btn-primary">
                    NẠP PUBKEY
                  </button>
                </div>
              </form>
            </div>
          </section>

          <section className="gv-card ssh-backdoor-card">
            <div className="gv-card-header">
              <div className="gv-card-title">BACKDOOR &amp; PERSISTENCE SCANNER</div>
              <button
                type="button"
                disabled={busy}
                className="gv-btn gv-btn-xs"
                onClick={() => void handleScan()}
              >
                QUÉT BACKDOOR
              </button>
            </div>
            <div className="ssh-card-body">
              {!scanReport ? (
                <div className="ssh-empty">
                  Bấm QUÉT BACKDOOR để kiểm tra 4 vị trí cửa hậu trên Máy 1 (authorized_keys,
                  cron/systemd, user/sudoers, port lạ).
                </div>
              ) : findings.length === 0 ? (
                <div className="ssh-tag ok" style={{ alignSelf: 'flex-start' }}>
                  Không phát hiện cửa hậu mới so với baseline khởi động.
                </div>
              ) : (
                findings.map((f, idx) => {
                  const fpMatch =
                    (typeof f.fingerprint === 'string' && f.fingerprint) ||
                    (typeof f.detail === 'string' &&
                      (f.detail.match(/SHA256:[A-Za-z0-9+/=]+/) || [])[0]) ||
                    null;
                  return (
                    <div key={`${f.category}-${idx}`} className="ssh-bd-finding">
                      <strong>
                        [{f.severity}] {f.summary}
                      </strong>
                      <div>{f.detail}</div>
                      {f.category === 'authorized_keys' && fpMatch && (
                        <div style={{ marginTop: 5 }}>
                          <button
                            type="button"
                            disabled={busy}
                            className="gv-btn gv-btn-xs gv-btn-danger"
                            onClick={() => void handleRevoke(fpMatch, true)}
                          >
                            THU HỒI KEY LẠ NÀY
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
