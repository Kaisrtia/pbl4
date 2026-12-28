import { useEffect, useMemo, useRef } from 'react';
import { FileJson, FileSpreadsheet } from 'lucide-react';
import type {
  AutoMitigationState,
  DefenseLayersState,
  NetworkState,
  OsL7State,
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
  networkState: NetworkState;
  osL7State: OsL7State;
  arpAnomalyTimelines: Record<string, number[]>;
  l7RiskTimelines: Record<string, number[]>;
}

const MULTI_LINE_PALETTE = [
  { stroke: '#DC2626', fill: 'rgba(220, 38, 38, 0.10)' },
  { stroke: '#2563EB', fill: 'rgba(37, 99, 235, 0.10)' },
  { stroke: '#D97706', fill: 'rgba(217, 119, 6, 0.10)' },
  { stroke: '#7C3AED', fill: 'rgba(124, 58, 237, 0.10)' },
  { stroke: '#059669', fill: 'rgba(5, 150, 105, 0.10)' },
  { stroke: '#0891B2', fill: 'rgba(8, 145, 178, 0.10)' },
] as const;

interface LineSeries {
  id: string;
  values: number[];
  stroke: string;
  fill: string;
}

interface MultiLineScoreChartProps {
  series: LineSeries[];
  maxY: number;
  thresholdY: number;
  thresholdLabel: string;
  unitLabel: string;
  formatY: (v: number) => string;
  ariaLabel: string;
}

function MultiLineScoreChart({
  series,
  maxY,
  thresholdY,
  thresholdLabel,
  unitLabel,
  formatY,
  ariaLabel,
}: MultiLineScoreChartProps) {
  const w = 460;
  const h = 132;
  const padL = 46;
  const padR = 12;
  const padT = 14;
  const padB = 20;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const baseY = padT + plotH;

  const safeMax = Math.max(1e-6, maxY);
  const threshY = baseY - (Math.min(safeMax, thresholdY) / safeMax) * plotH;
  const activeSeries: LineSeries[] =
    series.length > 0
      ? series
      : [{ id: 'baseline', values: [0, 0], stroke: '#059669', fill: 'rgba(5, 150, 105, 0.08)' }];

  return (
    <svg
      viewBox={`0 0 ${w} ${h}`}
      role="img"
      aria-label={ariaLabel}
      style={{ width: '100%', height: 'auto', display: 'block', borderRadius: 4, background: '#FAFCFF' }}
    >
      <text
        x="11"
        y={padT + plotH / 2}
        transform={`rotate(-90 11 ${padT + plotH / 2})`}
        fontSize="8.5"
        fontWeight="700"
        fill="#64748B"
        textAnchor="middle"
        fontFamily="JetBrains Mono, monospace"
      >
        {unitLabel}
      </text>

      {[0, 0.5, 1].map((ratio) => {
        const gy = Math.round(padT + plotH * ratio) + 0.5;
        const val = safeMax * (1 - ratio);
        return (
          <g key={ratio}>
            <line x1={padL} y1={gy} x2={w - padR} y2={gy} stroke="#E3E9F3" strokeWidth="1" />
            <text
              x={padL - 6}
              y={gy + 3}
              fontSize="9"
              fontWeight="600"
              fill="#7D96C6"
              textAnchor="end"
              fontFamily="JetBrains Mono, monospace"
            >
              {formatY(val)}
            </text>
          </g>
        );
      })}

      {/* Threshold reference line */}
      <line
        x1={padL}
        y1={threshY}
        x2={w - padR}
        y2={threshY}
        stroke="#DC2626"
        strokeWidth="1"
        strokeDasharray="4 3"
        opacity="0.7"
      />
      <text
        x={w - padR - 2}
        y={Math.max(padT + 8, threshY - 3)}
        fontSize="8"
        fontWeight="700"
        fill="#DC2626"
        textAnchor="end"
        fontFamily="JetBrains Mono, monospace"
      >
        {thresholdLabel}
      </text>

      {activeSeries.map((s) => {
        const vals = s.values.length > 0 ? s.values : [0, 0];
        const n = Math.max(2, vals.length);
        const pts = vals.map((v, idx) => {
          const x = padL + (plotW * idx) / (n - 1);
          const clamped = Math.max(0, Math.min(safeMax, v));
          const y = baseY - (clamped / safeMax) * plotH;
          return { x, y };
        });
        const linePoints = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
        const areaPath =
          activeSeries.length === 1 && pts.length > 0
            ? `M ${pts[0].x.toFixed(1)} ${baseY} ` +
              pts.map((p) => `L ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ') +
              ` L ${pts[pts.length - 1].x.toFixed(1)} ${baseY} Z`
            : '';
        const lastPt = pts[pts.length - 1];
        return (
          <g key={s.id}>
            {areaPath && <path d={areaPath} fill={s.fill} />}
            {linePoints && (
              <polyline
                fill="none"
                stroke={s.stroke}
                strokeWidth="2"
                strokeLinejoin="round"
                strokeLinecap="round"
                points={linePoints}
              />
            )}
            {lastPt && (
              <circle
                cx={lastPt.x}
                cy={lastPt.y}
                r="3"
                fill={s.stroke}
                stroke="#FFFFFF"
                strokeWidth="1.5"
              />
            )}
          </g>
        );
      })}

      <text x={padL} y={h - 5} fontSize="9" fontWeight="600" fill="#7D96C6" textAnchor="start" fontFamily="JetBrains Mono, monospace">
        -30s
      </text>
      <text x={padL + plotW / 2} y={h - 5} fontSize="9" fontWeight="600" fill="#7D96C6" textAnchor="middle" fontFamily="JetBrains Mono, monospace">
        -15s
      </text>
      <text x={w - padR} y={h - 5} fontSize="9" fontWeight="600" fill="#7D96C6" textAnchor="end" fontFamily="JetBrains Mono, monospace">
        NOW
      </text>
    </svg>
  );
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
  networkState,
  osL7State,
  arpAnomalyTimelines,
  l7RiskTimelines,
}: AnalyticsWorkspaceProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const analytics = useMemo(() => computeDemoLayerAnalytics(ruleStats, ruleHits), [ruleStats, ruleHits]);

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

  const arpDef = networkState.arp_defense;
  const arpIps = Object.keys(arpAnomalyTimelines).sort();
  const arpSeries: LineSeries[] = arpIps.map((ip, idx) => {
    const vals = arpAnomalyTimelines[ip];
    const latest = vals.length > 0 ? vals[vals.length - 1] : 0;
    if (arpIps.length === 1) {
      const band =
        arpDef?.anomaly_band ||
        (latest >= 0.5 ? 'HIGH' : latest >= 0.25 ? 'ELEVATED' : 'NORMAL');
      const stroke = band === 'HIGH' ? '#DC2626' : band === 'ELEVATED' ? '#D97706' : '#059669';
      const fill =
        band === 'HIGH'
          ? 'rgba(220, 38, 38, 0.14)'
          : band === 'ELEVATED'
            ? 'rgba(217, 119, 6, 0.14)'
            : 'rgba(5, 150, 105, 0.12)';
      return { id: ip, values: vals, stroke, fill };
    }
    const p = MULTI_LINE_PALETTE[idx % MULTI_LINE_PALETTE.length];
    return { id: ip, values: vals, stroke: p.stroke, fill: p.fill };
  });
  const arpServerState = arpDef
    ? String(arpDef.fsm_state || 'UNKNOWN').toUpperCase()
    : defense.l1_network
      ? 'PROTECTED'
      : networkState.mitm_active
        ? 'CONFLICT'
        : 'VERIFIED';
  const arpServerBadgeCls =
    arpServerState === 'PROTECTED'
      ? 'cobalt'
      : arpServerState === 'CONFLICT'
        ? 'danger'
        : arpServerState === 'SUSPICIOUS' || arpServerState === 'RECOVERY'
          ? 'warn'
          : arpServerState === 'VERIFIED'
            ? 'ok'
            : '';
  const arpClientRiskRaw = arpDef
    ? String(arpDef.client_risk || 'NONE').toUpperCase()
    : networkState.mitm_active
      ? 'POSSIBLE_MITM'
      : 'NONE';
  const arpClientRisk = arpClientRiskRaw.replace(/_/g, ' ');
  const arpClientBadgeCls =
    arpClientRiskRaw === 'HIGH'
      ? 'danger'
      : arpClientRiskRaw === 'POSSIBLE_MITM' || arpClientRiskRaw === 'MEDIUM'
        ? 'warn'
        : '';

  const l7Risk = osL7State.l7_risk;
  const l7Threshold = l7Risk && l7Risk.score_threshold > 0 ? l7Risk.score_threshold : 30;
  const l7Ips = Object.keys(l7RiskTimelines).sort();
  const l7Series: LineSeries[] = l7Ips.map((ip, idx) => {
    const vals = l7RiskTimelines[ip];
    const latest = vals.length > 0 ? vals[vals.length - 1] : 0;
    if (l7Ips.length === 1) {
      const stroke =
        latest >= l7Threshold ? '#DC2626' : latest >= l7Threshold * 0.5 ? '#D97706' : '#059669';
      const fill =
        latest >= l7Threshold
          ? 'rgba(220, 38, 38, 0.14)'
          : latest >= l7Threshold * 0.5
            ? 'rgba(217, 119, 6, 0.14)'
            : 'rgba(5, 150, 105, 0.12)';
      return { id: ip, values: vals, stroke, fill };
    }
    const p = MULTI_LINE_PALETTE[idx % MULTI_LINE_PALETTE.length];
    return { id: ip, values: vals, stroke: p.stroke, fill: p.fill };
  });
  const l7Peak = l7Series.reduce(
    (maxVal, s) => s.values.reduce((m, v) => Math.max(m, v), maxVal),
    0,
  );
  const l7MaxY = Math.max(l7Threshold, Math.ceil(l7Peak / 10) * 10);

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

          <div className="gv-chart-box">
            <div className="gv-section-title" style={{ flexWrap: 'wrap', gap: 6 }}>
              <span>L1 ARP ANOMALY (30s)</span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <span className={`gv-badge ${arpServerBadgeCls}`}>SERVER: {arpServerState}</span>
                <span className={`gv-badge ${arpClientBadgeCls}`}>CLIENT: {arpClientRisk}</span>
                {arpSeries.length === 0 ? (
                  <span className="mono" style={{ fontWeight: 700, color: '#059669' }}>
                    0.00
                  </span>
                ) : (
                  arpSeries.map((s) => {
                    const latest = s.values[s.values.length - 1] ?? 0;
                    return (
                      <span
                        key={s.id}
                        className="mono"
                        style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontWeight: 700, color: s.stroke }}
                      >
                        <span
                          aria-hidden="true"
                          style={{ width: 7, height: 7, borderRadius: '50%', backgroundColor: s.stroke }}
                        />
                        <span>{s.id}: {latest.toFixed(2)}</span>
                      </span>
                    );
                  })
                )}
              </span>
            </div>
            <MultiLineScoreChart
              series={arpSeries}
              maxY={1}
              thresholdY={0.5}
              thresholdLabel="HIGH 0.50"
              unitLabel="ANOMALY"
              formatY={(v) => v.toFixed(2)}
              ariaLabel="Biểu đồ đa đường điểm bất thường ARP L1 theo từng IP trong 30 giây gần nhất"
            />
          </div>

          <div className="gv-chart-box">
            <div className="gv-section-title" style={{ flexWrap: 'wrap', gap: 6 }}>
              <span>L3 DDoS RISK SCORE (30s)</span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                {l7Series.length === 0 ? (
                  <span className="mono" style={{ fontWeight: 700, color: '#059669' }}>
                    0.0 / {l7Threshold}
                  </span>
                ) : (
                  l7Series.map((s) => {
                    const latest = s.values[s.values.length - 1] ?? 0;
                    return (
                      <span
                        key={s.id}
                        className="mono"
                        style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontWeight: 700, color: s.stroke }}
                      >
                        <span
                          aria-hidden="true"
                          style={{ width: 7, height: 7, borderRadius: '50%', backgroundColor: s.stroke }}
                        />
                        <span>{s.id}: {latest.toFixed(1)}/{l7Threshold}</span>
                      </span>
                    );
                  })
                )}
              </span>
            </div>
            <MultiLineScoreChart
              series={l7Series}
              maxY={l7MaxY}
              thresholdY={l7Threshold}
              thresholdLabel={`BAN ${l7Threshold}`}
              unitLabel="RISK PTS"
              formatY={(v) => String(Math.round(v))}
              ariaLabel="Biểu đồ đa đường điểm phạt DDoS L3 theo từng IP trong 30 giây gần nhất"
            />
          </div>
        </div>
      </div>
    </section>
  );
}
