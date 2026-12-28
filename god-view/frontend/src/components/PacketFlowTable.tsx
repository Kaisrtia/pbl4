import { useMemo, useState } from 'react';
import { RotateCcw, Search } from 'lucide-react';
import type { TelemetryLog } from '../types/telemetry';
import {
  formatDefenseActionLabel,
  formatPacketTagLabel,
  formatPayloadPreview,
  formatTimeOnly,
  isVisibleAttackTag,
} from '../lib/format';

interface PacketFlowTableProps {
  logs: TelemetryLog[];
  onSelectLog: (log: TelemetryLog) => void;
  onClearLogs: () => Promise<void>;
}

export function PacketFlowTable({ logs, onSelectLog, onClearLogs }: PacketFlowTableProps) {
  const [search, setSearch] = useState('');
  const [tagFilter, setTagFilter] = useState('ALL');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs
      .filter((log) => {
        const isAttack = Boolean(log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'));
        const tag = log.attack_tag || (isAttack ? 'ATTACK' : 'NORMAL');
        if (!isVisibleAttackTag(tag)) return false;
        if (tagFilter === 'ATTACK_ONLY' && !isAttack) return false;
        if (tagFilter === 'NORMAL' && isAttack) return false;
        if (tagFilter !== 'ALL' && tagFilter !== 'ATTACK_ONLY' && tag !== tagFilter) return false;
        if (q) {
          const hay = `${log.endpoint || ''} ${log.method || ''} ${log.client_ip || ''} ${tag} ${formatPacketTagLabel(tag)} ${log.status_code || ''} ${formatDefenseActionLabel(log.defense_action)} ${formatPayloadPreview(log)}`.toLowerCase();
          return hay.includes(q);
        }
        return true;
      })
      .slice()
      .reverse();
  }, [logs, search, tagFilter]);

  return (
    <section className="gv-card gv-packet-card" aria-label="Luồng gói tin và sự kiện">
      <div className="gv-card-header">
        <div className="gv-card-title">
          <span>PACKET FLOW</span>
          <span className="gv-badge ok">{filtered.length} entries</span>
        </div>

        <div className="gv-card-badges">
          <div style={{ position: 'relative', width: 170 }}>
            <Search
              size={12}
              aria-hidden="true"
              style={{
                position: 'absolute',
                left: 8,
                top: '50%',
                transform: 'translateY(-50%)',
                color: 'var(--text-muted)',
                pointerEvents: 'none',
              }}
            />
            <label htmlFor="packet-flow-search" className="sr-only">
              Lọc gói tin theo IP, endpoint hoặc tag
            </label>
            <input
              id="packet-flow-search"
              type="search"
              autoComplete="off"
              spellCheck={false}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search IP, endpoint…"
              className="gv-input"
              style={{ height: 24, paddingLeft: 26, fontSize: 11 }}
            />
          </div>

          <select
            aria-label="Lọc theo loại lưu lượng"
            value={tagFilter}
            onChange={(e) => setTagFilter(e.target.value)}
            className="gv-select"
            style={{ width: 140, height: 24, fontSize: 10.5 }}
          >
            <option value="ALL">ALL TRAFFIC</option>
            <option value="NORMAL">NORMAL</option>
            <option value="ATTACK_ONLY">ALL ATTACKS</option>
            <optgroup label="DEMO SCENARIOS (3)">
              <option value="SSH_CHAIN">[L2] S1 · SSH Server</option>
              <option value="ARP_SPOOF">[L1] S2 · ARP Spoofing</option>
              <option value="HEAVY_DOS">[L3] S3 · App DDoS</option>
            </optgroup>
          </select>

          <button
            type="button"
            className="gv-btn gv-btn-xs gv-btn-icon"
            onClick={() => void onClearLogs()}
            aria-label="Xóa bảng Packet Flow"
            title="Clear packet flow table"
          >
            <RotateCcw size={12} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="gv-table-wrap">
        <table className="gv-packet-table">
          <thead>
            <tr>
              <th style={{ width: 70 }}>TIME</th>
              <th style={{ width: 108 }}>SRC IP</th>
              <th>REQUEST / ACTION</th>
              <th style={{ width: 58 }}>STATUS</th>
              <th style={{ width: 88 }}>TYPE</th>
              <th style={{ width: 78 }}>DEFENSE</th>
              <th style={{ width: 165 }}>PAYLOAD</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}>
                  No packets on the wire yet.
                </td>
              </tr>
            ) : (
              filtered.map((log, idx) => {
                const isAttack = Boolean(
                  log.is_suspicious || (log.attack_tag && log.attack_tag !== 'NORMAL'),
                );
                const tag = log.attack_tag || (isAttack ? 'ATTACK' : 'NORMAL');
                const isNonHttp = log.protocol === 'SSH' || log.protocol === 'ARP';
                const statusNum = Number(log.status_code || 200);
                const statusLabel = isNonHttp
                  ? statusNum >= 500
                    ? 'ERR'
                    : statusNum >= 400
                      ? 'BLOCK'
                      : 'OK'
                  : String(statusNum);
                const statusTone =
                  statusNum >= 500 ? 'danger' : statusNum >= 400 ? 'warn' : 'ok';
                const payloadPreview = formatPayloadPreview(log);

                return (
                  <tr
                    key={log.id || `${log.timestamp}-${idx}`}
                    className={isAttack ? 'is-attack' : ''}
                    onClick={() => onSelectLog(log)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectLog(log);
                      }
                    }}
                    tabIndex={0}
                  >
                    <td>{formatTimeOnly(log.timestamp)}</td>
                    <td>{log.client_ip || '--'}</td>
                    <td title={`${log.method || ''} ${log.endpoint || ''}`}>
                      <span className="gv-badge cobalt" style={{ marginRight: 5 }}>
                        {log.method || 'REQ'}
                      </span>
                      <strong>{log.endpoint || '--'}</strong>
                    </td>
                    <td>
                      <span className={`gv-badge ${statusTone}`}>{statusLabel}</span>
                    </td>
                    <td>
                      <span className={`gv-badge tag-${tag}`}>{formatPacketTagLabel(tag)}</span>
                    </td>
                    <td>{formatDefenseActionLabel(log.defense_action)}</td>
                    <td title={payloadPreview}>{payloadPreview}</td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
