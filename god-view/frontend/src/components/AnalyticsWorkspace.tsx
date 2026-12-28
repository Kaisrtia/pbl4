import { useEffect, useMemo, useRef } from 'react';
import { FileJson, FileSpreadsheet } from 'lucide-react';
import type {
  AutoMitigationState,
  DefenseLayersState,
  RuleHit,
  RuleStats,
  TelemetryLog,
  TrafficActionBucket,
} from '../types/telemetry';
import {
  computeDemoLayerAnalytics,
  exportSessionCsv,
  exportSessionJson,
} from '../lib/format';

interface AnalyticsWorkspaceProps {
  defense: DefenseLayersState;
  autoMitigation: AutoMitigationState;
  ruleStats: RuleStats;
  ruleHits: RuleHit[];
  logs: TelemetryLog[];
  trafficTimeline: TrafficActionBucket[];
}

const TRAFFIC_SERIES = [
  { key: 'allowed', label: 'Allowed', color: '#38BDF8' },
  { key: 'rate_limited', label: 'Rate Limited', color: '#F59E0B' },
  { key: 'blocked', label: 'Blocked', color: '#0B3AA8' },
] as const;

export function AnalyticsWorkspace({
  defense,
  autoMitigation,
  ruleStats,
  ruleHits,
  logs,
  trafficTimeline,
}: AnalyticsWorkspaceProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const analytics = useMemo(() => computeDemoLayerAnalytics(ruleStats, ruleHits), [ruleStats, ruleHits]);

  const autoCount = autoMitigation.active_blocklist.filter((e) => e.source === 'AUTO_RULE').length;
  const manualCount = autoMitigation.active_blocklist.length - autoCount;
  const metrics = autoMitigation.metrics || {};

  useEffect(() => {
    const c = canvasRef.current;
    if (!c) return;
    const g = c.getContext('2d');
    if (!g) return;

    const w = 460;
    const h = 132;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (c.width !== w * dpr || c.height !== h * dpr) {
      c.width = w * dpr;
      c.height = h * dpr;
    }
    g.setTransform(dpr, 0, 0, dpr, 0, 0);

    const padL = 46;
    const padR = 12;
    const padT = 14;
    const padB = 20;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;

    g.clearRect(0, 0, w, h);
    g.fillStyle = '#FAFCFF';
    g.fillRect(0, 0, w, h);

    const buckets = trafficTimeline.length > 0 ? trafficTimeline : [];
    const totals = buckets.map((b) => b.allowed + b.rate_limited + b.blocked);
    const peak = totals.reduce((m, v) => Math.max(m, v), 0);
    const maxY = Math.max(4, Math.ceil(peak / 2) * 2);

    g.save();
    g.translate(11, padT + plotH / 2);
    g.rotate(-Math.PI / 2);
    g.font = '700 8.5px "JetBrains Mono", monospace';
    g.fillStyle = '#64748B';
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    g.fillText('REQ / S', 0, 0);
    g.restore();

    g.strokeStyle = '#E3E9F3';
    g.lineWidth = 1;
    g.font = '600 9px "JetBrains Mono", monospace';
    g.fillStyle = '#7D96C6';
    g.textAlign = 'right';
    g.textBaseline = 'middle';
    for (let i = 0; i <= 2; i++) {
      const gy = Math.round(padT + (plotH * i) / 2) + 0.5;
      g.beginPath();
      g.moveTo(padL, gy);
      g.lineTo(w - padR, gy);
      g.stroke();
      g.fillText(String(Math.round(maxY * (1 - i / 2))), padL - 6, gy);
    }

    const n = Math.max(1, buckets.length);
    const slotW = plotW / n;
    const barGap = slotW >= 8 ? 2 : 1;
    const barW = Math.max(2, slotW - barGap);
    const baseY = padT + plotH;

    if (peak === 0) {
      g.font = '600 9.5px "JetBrains Mono", monospace';
      g.fillStyle = '#94A3B8';
      g.textAlign = 'center';
      g.textBaseline = 'middle';
      g.fillText('WAITING FOR HTTP TELEMETRY', padL + plotW / 2, padT + plotH / 2);
    } else {
      buckets.forEach((bucket, idx) => {
        const total = bucket.allowed + bucket.rate_limited + bucket.blocked;
        if (total <= 0) return;

        const x = padL + idx * slotW + barGap / 2;
        const segments = [
          { value: bucket.allowed, color: '#38BDF8' },
          { value: bucket.rate_limited, color: '#F59E0B' },
          { value: bucket.blocked, color: '#0B3AA8' },
        ];

        let cursorY = baseY;
        for (const seg of segments) {
          if (seg.value <= 0) continue;
          const rawH = (seg.value / maxY) * plotH;
          const segH = Math.min(cursorY - padT, Math.max(1.5, rawH));
          cursorY -= segH;
          g.fillStyle = seg.color;
          g.fillRect(x, cursorY, barW, segH);
        }
      });
    }

    g.fillStyle = '#7D96C6';
    g.font = '600 9px "JetBrains Mono", monospace';
    g.textBaseline = 'alphabetic';
    g.textAlign = 'left';
    g.fillText('-30s', padL, h - 5);
    g.textAlign = 'center';
    g.fillText('-15s', padL + plotW / 2, h - 5);
    g.textAlign = 'right';
    g.fillText('NOW', w - padR, h - 5);
  }, [trafficTimeline]);

  const rows = [
    { label: 'L1 · NET', ...analytics.l1 },
    { label: 'L2 · OS', ...analytics.l2 },
    { label: 'L3 · APP', ...analytics.l3 },
  ];
  const maxBar = Math.max(4, ...rows.map((r) => Math.max(r.exploited, r.blocked)));

  return (
    <section className="gv-card" style={{ flex: 1 }} aria-label="Thống kê phòng thủ 3 lớp">
      <div className="gv-card-header">
        <div className="gv-card-title">
          <span>DEFENSE ANALYTICS &amp; BEFORE / AFTER</span>
          <span
            className={`gv-badge ${
              analytics.totalAttacks === 0 ? 'ok' : analytics.blockRatePct >= 70 ? 'cobalt' : 'danger'
            }`}
          >
            BLOCK RATE: {analytics.blockRatePct}%
          </span>
        </div>
        <div className="gv-card-badges">
          <button
            type="button"
            className="gv-btn gv-btn-xs"
            onClick={() =>
              exportSessionJson({ analytics, defense, autoMit: autoMitigation, ruleStats, ruleHits, logs })
            }
          >
            <FileJson size={12} aria-hidden="true" />
            <span>JSON</span>
          </button>
          <button
            type="button"
            className="gv-btn gv-btn-xs"
            onClick={() => exportSessionCsv({ analytics, autoMit: autoMitigation, ruleHits, logs })}
          >
            <FileSpreadsheet size={12} aria-hidden="true" />
            <span>CSV</span>
          </button>
        </div>
      </div>

      <div className="gv-side-body">
        <div className="gv-kpi-grid">
          <div className="gv-kpi-card">
            <div className="gv-kpi-label">L1 · NETWORK</div>
            <div className="gv-kpi-val">{analytics.l1.total}</div>
            <div className="gv-kpi-sub">
              Blocked: {analytics.l1.blocked} · Exploited: {analytics.l1.exploited}
            </div>
          </div>
          <div className="gv-kpi-card">
            <div className="gv-kpi-label">L2 · OS KERNEL</div>
            <div className="gv-kpi-val">{analytics.l2.total}</div>
            <div className="gv-kpi-sub">
              Blocked: {analytics.l2.blocked} · Exploited: {analytics.l2.exploited}
            </div>
          </div>
          <div className="gv-kpi-card">
            <div className="gv-kpi-label">L3 · APP L7</div>
            <div className="gv-kpi-val">{analytics.l3.total}</div>
            <div className="gv-kpi-sub">
              Blocked: {analytics.l3.blocked} · Exploited: {analytics.l3.exploited}
            </div>
          </div>
          <div className="gv-kpi-card">
            <div className="gv-kpi-label">BLOCK RATE &amp; BLOCKLIST</div>
            <div className="gv-kpi-val" style={{ color: 'var(--cobalt)' }}>
              {analytics.blockRatePct}%
            </div>
            <div className="gv-kpi-sub">
              Banned: {autoMitigation.active_blocklist.length} (AUTO: {autoCount} · MANUAL: {manualCount})
            </div>
          </div>
          <div className="gv-kpi-card">
            <div className="gv-kpi-label">AUTO-MIT LATENCY</div>
            <div className="gv-kpi-val">
              {typeof metrics.last_reaction_ms === 'number' ? `${metrics.last_reaction_ms} ms` : '-- ms'}
            </div>
            <div className="gv-kpi-sub">
              Avg: {typeof metrics.avg_reaction_ms === 'number' ? `${metrics.avg_reaction_ms} ms` : '-- ms'} · Actions: {metrics.total_auto_actions || 0}
            </div>
          </div>
        </div>

        <div className="gv-charts-grid">
          <div className="gv-chart-box">
            <div className="gv-section-title">
              <span>BEFORE / AFTER DEFENSE BY LAYER</span>
              <span style={{ fontWeight: 600 }}>Red: Exploited · Blue: Blocked</span>
            </div>
            <svg viewBox="0 0 420 132" role="img" aria-label="So sánh trước và sau phòng thủ" style={{ width: '100%', height: 'auto' }}>
              {[0, 1, 2, 3, 4].map((i) => {
                const gx = 100 + (260 * i) / 4;
                return (
                  <line
                    key={i}
                    x1={gx}
                    y1={6}
                    x2={gx}
                    y2={120}
                    stroke="#E2E8F0"
                    strokeWidth="1"
                    strokeDasharray="3 3"
                  />
                );
              })}
              {rows.map((row, idx) => {
                const y = 14 + idx * 37;
                const expW = row.exploited > 0 ? Math.max(6, Math.round((row.exploited / maxBar) * 260)) : 0;
                const blkW = row.blocked > 0 ? Math.max(6, Math.round((row.blocked / maxBar) * 260)) : 0;
                return (
                  <g key={row.label}>
                    <text x="4" y={y + 16} fontSize="10" fontWeight="700" fill="#334155" fontFamily="JetBrains Mono, monospace">
                      {row.label}
                    </text>
                    <rect x="100" y={y} width="260" height="10" rx="2" fill="#E2E8F0" />
                    <rect x="100" y={y + 13} width="260" height="10" rx="2" fill="#E2E8F0" />
                    {expW > 0 && <rect x="100" y={y} width={expW} height="10" rx="2" fill="#EF4444" />}
                    {blkW > 0 && <rect x="100" y={y + 13} width={blkW} height="10" rx="2" fill="#0B3AA8" />}
                    <text x="368" y={y + 9} fontSize="9.5" fontWeight="700" fill="#991B1B" fontFamily="JetBrains Mono, monospace">
                      {row.exploited}
                    </text>
                    <text x="368" y={y + 22} fontSize="9.5" fontWeight="700" fill="#0B3AA8" fontFamily="JetBrains Mono, monospace">
                      {row.blocked}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="gv-chart-box">
            <div className="gv-section-title" style={{ flexWrap: 'wrap', gap: 6 }}>
              <span>TRAFFIC BY DEFENSE ACTION (30s)</span>
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  fontWeight: 600,
                  letterSpacing: '0.02em',
                  color: '#475569',
                }}
              >
                {TRAFFIC_SERIES.map((item) => (
                  <span
                    key={item.key}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
                  >
                    <span
                      aria-hidden="true"
                      style={{
                        width: 8,
                        height: 8,
                        borderRadius: 2,
                        backgroundColor: item.color,
                        display: 'inline-block',
                      }}
                    />
                    <span>{item.label}</span>
                  </span>
                ))}
              </span>
            </div>
            <canvas
              ref={canvasRef}
              width={460}
              height={132}
              role="img"
              aria-label="Biểu đồ cột chồng 30 giây gần nhất phân tách theo Allowed, Rate Limited và Blocked"
              style={{ width: '100%', height: 'auto', aspectRatio: '460 / 132', borderRadius: 4 }}
            />
          </div>
        </div>
      </div>
    </section>
  );
}
