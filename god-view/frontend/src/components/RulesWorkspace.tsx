import { useMemo, useState } from 'react';
import { Ban } from 'lucide-react';
import type { DetectionRule, PacketStats, RuleHit, RuleStats } from '../types/telemetry';
import {
  computeDemoLayerAnalytics,
  formatTimeOnly,
  getDemoLayerForRule,
  isVisibleRuleId,
} from '../lib/format';

interface RulesWorkspaceProps {
  packetStats: PacketStats;
  ruleStats: RuleStats;
  ruleHits: RuleHit[];
  detectionRules: DetectionRule[];
  onQuickBlockIp: (ip: string) => Promise<void>;
}

export function RulesWorkspace({
  packetStats,
  ruleStats,
  ruleHits,
  detectionRules,
  onQuickBlockIp,
}: RulesWorkspaceProps) {
  const [layerFilter, setLayerFilter] = useState('ALL');
  const analytics = useMemo(() => computeDemoLayerAnalytics(ruleStats, ruleHits), [ruleStats, ruleHits]);

  const visibleRules = detectionRules.filter((r) => isVisibleRuleId(r.rule_id));
  const activeRulesCount = visibleRules.filter((r) => r.enabled).length;
  const totalRulesCount = visibleRules.length || 3;

  const filteredHits = useMemo(
    () =>
      ruleHits
        .filter((h) => {
          if (!isVisibleRuleId(h.rule_id)) return false;
          if (layerFilter === 'ALL') return true;
          return getDemoLayerForRule(h) === layerFilter;
        })
        .slice(-100)
        .reverse(),
    [ruleHits, layerFilter],
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, minHeight: 0, flex: 1 }}>
      <section className="gv-kpi-grid" aria-label="Pipeline phát hiện và đánh chặn">
        <div className="gv-kpi-card">
          <div className="gv-kpi-label">1. INTERCEPT / OBSERVED</div>
          <div className="gv-kpi-val">{packetStats.observed_count ?? 0}</div>
          <div className="gv-kpi-sub">
            PCAP: {packetStats.pcap_agent_packets ?? 0} · HTTP L7: {packetStats.l7_derived_packets ?? 0}
          </div>
        </div>
        <div className="gv-kpi-card">
          <div className="gv-kpi-label">2. RULE ENGINE FLAGGED</div>
          <div className="gv-kpi-val" style={{ color: 'var(--warn-text)' }}>
            {packetStats.flagged_count ?? 0}
          </div>
          <div className="gv-kpi-sub">
            L1: {analytics.l1.total} · L2: {analytics.l2.total} · L3: {analytics.l3.total}
          </div>
        </div>
        <div className="gv-kpi-card">
          <div className="gv-kpi-label">3. BLOCK / DROPPED</div>
          <div className="gv-kpi-val" style={{ color: 'var(--cobalt)' }}>
            {packetStats.dropped_count ?? 0}
          </div>
          <div className="gv-kpi-sub">Total packets: {packetStats.total_packets ?? 0}</div>
        </div>
        <div className="gv-kpi-card">
          <div className="gv-kpi-label">ACTIVE RULES ({activeRulesCount}/{totalRulesCount})</div>
          <div className="gv-kpi-val">{analytics.totalAttacks}</div>
          <div className="gv-kpi-sub">S1 SSH · S2 ARP · S3 DDoS</div>
        </div>
      </section>

      <section className="gv-card" style={{ flex: 1 }} aria-label="Cảnh báo luật phát hiện">
        <div className="gv-card-header">
          <div className="gv-card-title">
            <span>RULE ALERTS</span>
            <span className="gv-badge cobalt">{filteredHits.length} alerts</span>
          </div>
          <select
            aria-label="Lọc cảnh báo theo lớp"
            value={layerFilter}
            onChange={(e) => setLayerFilter(e.target.value)}
            className="gv-select"
            style={{ width: 130, height: 24, fontSize: 10.5 }}
          >
            <option value="ALL">ALL LAYERS</option>
            <option value="L1_NETWORK">L1 · NET</option>
            <option value="L2_OS">L2 · OS</option>
            <option value="L3_APP">L3 · APP</option>
          </select>
        </div>

        <div className="gv-side-body">
          {filteredHits.length === 0 ? (
            <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>
              Standby · No rule violations recorded yet.
            </div>
          ) : (
            <div className="alerts-list">
              {filteredHits.map((hit, idx) => {
                const mitigated = Boolean(hit.mitigation_applied && hit.mitigation_applied !== 'NONE');
                return (
                  <div
                    key={hit.hit_id || `${hit.timestamp}-${idx}`}
                    className={`insp-item-card ${mitigated ? '' : 'is-danger'}`}
                  >
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        flexWrap: 'wrap',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <span className="gv-badge cobalt">{hit.rule_id}</span>
                        <span className={`gv-badge ${mitigated ? 'ok' : 'danger'}`}>
                          {mitigated ? hit.mitigation_applied : 'EXPLOITED'}
                        </span>
                        <strong className="mono">{hit.src_ip}</strong>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className="mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                          {formatTimeOnly(hit.timestamp)}
                        </span>
                        {hit.src_ip && (
                          <button
                            type="button"
                            className="gv-btn gv-btn-xs gv-btn-danger gv-btn-icon"
                            title={`Chặn nhanh IP ${hit.src_ip}`}
                            aria-label={`Chặn nhanh IP ${hit.src_ip}`}
                            onClick={() => void onQuickBlockIp(hit.src_ip)}
                          >
                            <Ban size={12} aria-hidden="true" />
                          </button>
                        )}
                      </div>
                    </div>
                    {hit.payload_preview && (
                      <div className="mono" style={{ marginTop: 4, fontSize: 10.5, color: 'var(--text-secondary)' }}>
                        {hit.payload_preview}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
