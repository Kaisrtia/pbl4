import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Check, X } from 'lucide-react';
import type { TelemetryLog, WorkspaceTab } from './types/telemetry';
import { computeDemoLayerAnalytics } from './lib/format';
import { useGodViewStore } from './state/useGodViewStore';
import { Topbar } from './components/Topbar';
import { ShieldSidebar } from './components/ShieldSidebar';
import { TopologyStage } from './components/TopologyStage';
import { PacketFlowTable } from './components/PacketFlowTable';
import { RulesWorkspace } from './components/RulesWorkspace';
import { AnalyticsWorkspace } from './components/AnalyticsWorkspace';
import { SshGuardWorkspace } from './components/SshGuardWorkspace';
import { InspectorSidebar } from './components/InspectorSidebar';
import { LanConfigModal } from './components/LanConfigModal';
import { PacketInspectorModal } from './components/PacketInspectorModal';
import { ConfirmDialog } from './components/ConfirmDialog';

const SPLIT_STORAGE_KEY = 'cyber_topology_split';

function readInitialTab(): WorkspaceTab {
  const v = new URLSearchParams(window.location.search).get('view');
  if (v === 'packets' || v === 'analytics' || v === 'ssh') return v;
  return 'topology';
}

export function App() {
  const store = useGodViewStore();
  const [activeTab, setActiveTab] = useState<WorkspaceTab>(readInitialTab);
  const [leftCollapsed, setLeftCollapsed] = useState(false);
  const [rightCollapsed, setRightCollapsed] = useState(false);
  const [lanModalOpen, setLanModalOpen] = useState(false);
  const [confirmResetOpen, setConfirmResetOpen] = useState(false);
  const [selectedLog, setSelectedLog] = useState<TelemetryLog | null>(null);

  const [topoSplit, setTopoSplit] = useState<number>(() => {
    const saved = Number(localStorage.getItem(SPLIT_STORAGE_KEY));
    return Number.isFinite(saved) && saved >= 20 && saved <= 85 ? saved : 60;
  });

  const stackRef = useRef<HTMLDivElement>(null);

  const handleSelectTab = useCallback((tab: WorkspaceTab) => {
    setActiveTab(tab);
    const sp = new URLSearchParams(window.location.search);
    if (tab === 'topology') sp.delete('view');
    else sp.set('view', tab);
    const q = sp.toString();
    window.history.replaceState(null, '', `${window.location.pathname}${q ? `?${q}` : ''}`);
  }, []);

  useEffect(() => {
    const onPop = () => setActiveTab(readInitialTab());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  useEffect(() => {
    if (activeTab === 'ssh') {
      void store.refreshSshOverview();
    }
  }, [activeTab, store.refreshSshOverview]);

  const rulesHitCount = useMemo(
    () => computeDemoLayerAnalytics(store.ruleStats, store.ruleHits).totalAttacks,
    [store.ruleStats, store.ruleHits],
  );
  const sshSessionsCount = store.sshSecurity.sessions.length;
  const sshSuspiciousCount = useMemo(
    () => store.sshSecurity.sessions.filter((s) => s.suspicious).length,
    [store.sshSecurity.sessions],
  );

  const startVerticalResize = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || !stackRef.current) return;
    e.preventDefault();
    const el = e.currentTarget;
    el.setPointerCapture(e.pointerId);
    const onMove = (ev: PointerEvent) => {
      const rect = stackRef.current?.getBoundingClientRect();
      if (!rect || rect.height <= 0) return;
      const pct = Math.max(20, Math.min(82, ((ev.clientY - rect.top) / rect.height) * 100));
      setTopoSplit(Math.round(pct * 10) / 10);
    };
    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      setTopoSplit((cur) => {
        try {
          localStorage.setItem(SPLIT_STORAGE_KEY, String(cur));
        } catch {}
        return cur;
      });
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  return (
    <div className="gv-root">
      <Topbar
        activeTab={activeTab}
        rulesHitCount={rulesHitCount}
        sshSuspiciousCount={sshSuspiciousCount}
        sshSessionsCount={sshSessionsCount}
        connected={store.connected}
        bufferCount={store.logs.length}
        bufferCapacity={store.maxLogs}
        lanHeartbeat={store.lanHeartbeat}
        onSelectTab={handleSelectTab}
        onProbeLan={store.probeLan}
        onOpenLanModal={() => setLanModalOpen(true)}
        onRequestReset={() => setConfirmResetOpen(true)}
      />

      {store.warning.visible && (
        <div className="gv-floating-alert" role="alert">
          <AlertTriangle size={15} aria-hidden="true" />
          <span style={{ flex: 1 }}>
            <strong>ALERT:</strong> {store.warning.text}
          </span>
          <button
            type="button"
            className="gv-btn gv-btn-xs gv-btn-icon"
            onClick={store.dismissWarning}
            aria-label="Đóng cảnh báo"
          >
            <X size={12} aria-hidden="true" />
          </button>
        </div>
      )}

      {store.resetToast.visible && (
        <div className="gv-reset-toast" role="status" aria-live="polite">
          <Check size={16} aria-hidden="true" />
          <div style={{ flex: 1 }}>
            <strong>{store.resetToast.title}</strong>
            <div>{store.resetToast.detail}</div>
          </div>
          <button
            type="button"
            className="gv-btn gv-btn-xs gv-btn-icon"
            onClick={store.dismissResetToast}
            aria-label="Đóng thông báo reset"
          >
            <X size={12} aria-hidden="true" />
          </button>
        </div>
      )}

      <main
        className={`gv-shell ${leftCollapsed ? 'is-left-collapsed' : ''} ${
          rightCollapsed ? 'is-right-collapsed' : ''
        }`}
      >
        <ShieldSidebar
          collapsed={leftCollapsed}
          onToggleCollapse={() => setLeftCollapsed((v) => !v)}
          defense={store.defense}
          defenseError={store.defenseError}
          autoMitigation={store.autoMitigation}
          metrics={store.metrics}
          onToggleLayer={store.toggleDefenseLayer}
          onEnableAll={store.enableAllShields}
          onUpdateAutoMit={store.updateAutoMitigation}
          onBlockIp={store.blockIp}
          onUnblockIp={store.unblockIp}
          onClearBlocklist={store.clearBlocklist}
        />

        <section className="gv-center-stage" aria-label="Khu vực làm việc trung tâm">
          {activeTab === 'topology' && (
            <div
              ref={stackRef}
              className="gv-topo-stack"
              style={{ ['--topo-split' as string]: topoSplit }}
            >
              <TopologyStage
                visible={activeTab === 'topology'}
                nodes={store.nodes}
                defense={store.defense}
                networkState={store.networkState}
                osL7State={store.osL7State}
                lanHeartbeat={store.lanHeartbeat}
                subscribePacket={store.subscribePacket}
                clearParticlesSignal={store.clearParticlesSignal}
              />

              <div
                className="gv-split-handle"
                role="separator"
                aria-orientation="horizontal"
                aria-label="Thay đổi tỷ lệ chiều cao Topology và Packet Flow"
                aria-valuemin={20}
                aria-valuemax={82}
                aria-valuenow={Math.round(topoSplit)}
                tabIndex={0}
                onPointerDown={startVerticalResize}
                onDoubleClick={() => {
                  setTopoSplit(60);
                  try {
                    localStorage.setItem(SPLIT_STORAGE_KEY, '60');
                  } catch {}
                }}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowUp') {
                    e.preventDefault();
                    setTopoSplit((p) => Math.max(20, p - 4));
                  } else if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    setTopoSplit((p) => Math.min(82, p + 4));
                  }
                }}
              >
                <span className="gv-split-grip" aria-hidden="true" />
              </div>

              <PacketFlowTable
                logs={store.logs}
                onSelectLog={(log) => setSelectedLog(log)}
                onClearLogs={store.clearLogsTable}
              />
            </div>
          )}

          {activeTab === 'packets' && (
            <RulesWorkspace
              packetStats={store.packetStats}
              ruleStats={store.ruleStats}
              ruleHits={store.ruleHits}
              detectionRules={store.detectionRules}
              onQuickBlockIp={async (ip) => {
                await store.blockIp(ip, 'BOTH', 'Quick block from Rule Alerts');
              }}
            />
          )}

          {activeTab === 'analytics' && (
            <AnalyticsWorkspace
              defense={store.defense}
              autoMitigation={store.autoMitigation}
              ruleStats={store.ruleStats}
              ruleHits={store.ruleHits}
              logs={store.logs}
              trafficTimeline={store.trafficTimeline}
            />
          )}

          {activeTab === 'ssh' && (
            <SshGuardWorkspace
              sshSecurity={store.sshSecurity}
              defenseL2Active={store.defense.l2_os}
              attackerIp={store.nodes.attacker}
              onRefresh={store.refreshSshOverview}
              onContain={store.containSsh}
              onRevokeKey={store.revokeSshKey}
              onAddKey={store.addSshKey}
              onBackdoorScan={store.runBackdoorScan}
            />
          )}
        </section>

        <InspectorSidebar
          collapsed={rightCollapsed}
          onToggleCollapse={() => setRightCollapsed((v) => !v)}
          defenseL1Active={store.defense.l1_network}
          sshSessionsCount={sshSessionsCount}
          activeBlocklist={store.autoMitigation.active_blocklist}
          onBlockIp={store.blockIp}
          networkState={store.networkState}
          osL7State={store.osL7State}
          incidents={store.incidents}
          correlationSummary={store.correlationSummary}
        />
      </main>

      <LanConfigModal
        open={lanModalOpen}
        lanConfig={store.lanConfig}
        lanHeartbeat={store.lanHeartbeat}
        detectedMonitorIps={store.detectedMonitorIps}
        onClose={() => setLanModalOpen(false)}
        onProbe={store.probeLan}
        onSave={store.saveLanConfig}
      />

      <PacketInspectorModal entry={selectedLog} onClose={() => setSelectedLog(null)} />

      <ConfirmDialog
        open={confirmResetOpen}
        title="Reset toàn bộ trạng thái Lab?"
        description="Thao tác này sẽ xóa log, đặt lại bộ đếm thống kê, gỡ IP blocklist và đưa 3 lớp khiên về trạng thái sạch."
        confirmLabel="Reset Lab"
        onCancel={() => setConfirmResetOpen(false)}
        onConfirm={async () => {
          setConfirmResetOpen(false);
          await store.resetLab();
        }}
      />
    </div>
  );
}
