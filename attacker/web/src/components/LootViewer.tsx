import { useMemo, useState } from 'react';
import { Copy, Download, Search, X } from 'lucide-react';
import type { RunEventRecord, RunRecord } from '../lib/logClassification';
import { formatTime } from '../lib/logClassification';
import {
  collectS2Packets,
  formatPacketPayload,
  matchesPacketSearch,
  type CapturedHttpPacket,
} from '../lib/lootSearch';

interface LootViewerProps {
  run: RunRecord | null;
  events: RunEventRecord[];
  onPickTargetFile: (filename: string) => void;
  onNotice: (msg: string) => void;
}

export function LootViewer({ run, events, onPickTargetFile, onNotice }: LootViewerProps) {
  const [query, setQuery] = useState('');
  const [selectedPkt, setSelectedPkt] = useState<CapturedHttpPacket | null>(null);
  const [copied, setCopied] = useState(false);

  const capturedFile = run?.result?.measurements?.captured_file as
    | {
        filename?: string;
        remote_path?: string;
        size_bytes?: number;
        truncated?: boolean;
        sha256?: string;
        content?: string;
        available_files?: string[];
      }
    | undefined;

  const hasFile = Boolean(capturedFile && typeof capturedFile.filename === 'string');
  const s2Data = useMemo(
    () => (run?.scenario === 'S2' ? collectS2Packets(run, events) : { packets: [], total: 0, meta: {} }),
    [run, events],
  );
  const filteredPackets = useMemo(
    () => (query.trim() ? s2Data.packets.filter((p) => matchesPacketSearch(p, query)) : s2Data.packets),
    [s2Data.packets, query],
  );

  if (s2Data.packets.length > 0 && run) {
    const exportList = filteredPackets;
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
            flexWrap: 'wrap',
            padding: '7px 9px',
            border: '1px solid var(--border)',
            borderRadius: 4,
            background: 'var(--bg-main)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <span className="wb-badge warn">ARP · HTTP</span>
            <strong className="mono" style={{ color: 'var(--amber)' }}>
              {query.trim()
                ? `${filteredPackets.length}/${s2Data.packets.length} gói HTTP khớp bộ lọc`
                : `${s2Data.packets.length} gói HTTP đọc được qua Attacker`}
            </strong>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(JSON.stringify(exportList, null, 2));
                  setCopied(true);
                  window.setTimeout(() => setCopied(false), 1200);
                } catch {
                  onNotice('Không thể copy vào clipboard.');
                }
              }}
            >
              <Copy size={11} aria-hidden="true" />
              <span>{copied ? 'Copied' : 'Copy JSON'}</span>
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-amber"
              onClick={() => {
                const blob = new Blob(
                  [
                    JSON.stringify(
                      {
                        run_id: run.run_id,
                        scenario: run.scenario,
                        filter: query.trim() || null,
                        total_captured: exportList.length,
                        packets: exportList,
                      },
                      null,
                      2,
                    ),
                  ],
                  { type: 'application/json;charset=utf-8' },
                );
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `s2-packets-${run.run_id.slice(0, 8)}.json`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);
              }}
            >
              <Download size={11} aria-hidden="true" />
              <span>Download</span>
            </button>
          </div>
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            height: 28,
            padding: '0 8px',
            border: '1px solid var(--border)',
            borderRadius: 4,
            background: 'var(--bg-main)',
          }}
        >
          <Search size={12} style={{ color: 'var(--text-dim)' }} aria-hidden="true" />
          <label htmlFor="s2-smart-search" className="sr-only">
            Lọc gói tin HTTP
          </label>
          <input
            id="s2-smart-search"
            type="search"
            autoComplete="off"
            spellCheck={false}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Smart search: login, dir:req, method:post, status:200, -telemetry…"
            style={{
              flex: 1,
              minWidth: 0,
              border: 0,
              background: 'transparent',
              font: '11px/1 var(--font-mono)',
              outline: 'none',
            }}
          />
          {query && (
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() => setQuery('')}
              aria-label="Xóa bộ lọc"
            >
              <X size={11} aria-hidden="true" />
            </button>
          )}
        </div>

        <div style={{ border: '1px solid var(--border)', borderRadius: 4, maxHeight: 320, overflow: 'auto', background: 'var(--bg-main)' }}>
          <table className="dense-table">
            <thead>
              <tr>
                <th style={{ width: 38 }}>#</th>
                <th style={{ width: 68 }}>TIME</th>
                <th style={{ width: 200 }}>SRC → DST</th>
                <th style={{ width: 56 }}>LEN</th>
                <th>INFO</th>
              </tr>
            </thead>
            <tbody>
              {filteredPackets.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', color: 'var(--text-dim)', padding: 14 }}>
                    Không có gói HTTP nào khớp bộ lọc.
                  </td>
                </tr>
              ) : (
                filteredPackets.map((pkt) => (
                  <tr
                    key={pkt.seq}
                    className={selectedPkt?.seq === pkt.seq ? 'is-selected' : ''}
                    onClick={() => setSelectedPkt(pkt)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedPkt(pkt);
                      }
                    }}
                    tabIndex={0}
                  >
                    <td>{pkt.seq}</td>
                    <td>{formatTime(pkt.ts)}</td>
                    <td title={`${pkt.src} → ${pkt.dst}`}>{pkt.src} → {pkt.dst}</td>
                    <td>{pkt.length ?? 0}B</td>
                    <td title={pkt.info || ''}>
                      {pkt.info || ''}
                      {pkt.preview && (
                        <span className="wb-badge ok" style={{ marginLeft: 6, height: 16, fontSize: 9 }}>
                          DATA
                        </span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {selectedPkt && (
          <div
            className="wb-modal-backdrop"
            role="dialog"
            aria-modal="true"
            aria-labelledby="pkt-inspect-modal-title"
            onClick={() => setSelectedPkt(null)}
          >
            <div className="wb-modal" onClick={(e) => e.stopPropagation()}>
              <div className="wb-modal-head">
                <div>
                  <strong id="pkt-inspect-modal-title" className="mono">
                    HTTP PACKET INSPECTOR
                  </strong>
                  <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                    #{selectedPkt.seq} · {selectedPkt.src} → {selectedPkt.dst} · {selectedPkt.length ?? 0}B
                  </div>
                </div>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  onClick={() => setSelectedPkt(null)}
                  aria-label="Đóng"
                >
                  <X size={13} aria-hidden="true" />
                </button>
              </div>
              <div className="wb-modal-body">
                <pre className="wb-pre">{formatPacketPayload(selectedPkt)}</pre>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  if (hasFile && capturedFile) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
            flexWrap: 'wrap',
            padding: '7px 9px',
            border: '1px solid var(--border)',
            borderRadius: 4,
            background: 'var(--bg-main)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <span className="wb-badge err">SFTP EXTRACTED</span>
            <strong className="mono" style={{ color: 'var(--amber)' }}>
              {capturedFile.filename}
            </strong>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(String(capturedFile.content || ''));
                  setCopied(true);
                  window.setTimeout(() => setCopied(false), 1200);
                } catch {
                  onNotice('Không thể copy vào clipboard.');
                }
              }}
            >
              <Copy size={11} aria-hidden="true" />
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-amber"
              onClick={() => {
                const blob = new Blob([String(capturedFile.content || '')], {
                  type: 'text/plain;charset=utf-8',
                });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = capturedFile.filename || 'captured.txt';
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);
              }}
            >
              <Download size={11} aria-hidden="true" />
              <span>Download</span>
            </button>
          </div>
        </div>

        <div
          className="mono"
          style={{
            padding: '6px 9px',
            border: '1px solid var(--border)',
            borderRadius: 4,
            background: 'var(--bg-shell)',
            fontSize: 11,
            display: 'grid',
            gap: 3,
          }}
        >
          <div>
            <strong>PATH:</strong> {capturedFile.remote_path || '—'}
          </div>
          <div>
            <strong>SIZE:</strong> {Number(capturedFile.size_bytes || 0).toLocaleString()} bytes
            {capturedFile.truncated ? ' (truncated to 16 KB)' : ''}
          </div>
          <div>
            <strong>SHA-256:</strong> {capturedFile.sha256 || '—'}
          </div>
        </div>

        <pre className="wb-pre" style={{ maxHeight: 240, overflow: 'auto' }}>
          {String(capturedFile.content || '')}
        </pre>

        {Array.isArray(capturedFile.available_files) && capturedFile.available_files.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
            <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              Files khác trong target-app/server/data/public (click để chọn cho lần chạy sau):
            </span>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
              {capturedFile.available_files.map((candidate) => (
                <button
                  key={candidate}
                  type="button"
                  className={`wb-btn wb-btn-xs ${
                    candidate === capturedFile.filename ? 'wb-btn-amber' : ''
                  }`}
                  onClick={() => onPickTargetFile(candidate)}
                >
                  {candidate}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div style={{ color: 'var(--text-dim)', padding: 10, fontSize: 11.5 }}>
      {!run
        ? 'Chưa có dữ liệu thu được. Chạy S1 để trích xuất file qua SFTP hoặc chạy S2 (ARP Spoof) để xem các gói HTTP đi qua Attacker.'
        : run.scenario === 'S2' && ['STARTING', 'RUNNING'].includes(run.state)
          ? 'Đang lắng nghe các gói HTTP đi qua Attacker giữa Target và Client…'
          : `Lần chạy ${run.scenario} (${run.state}) chưa có dữ liệu trích xuất.`}
    </div>
  );
}
