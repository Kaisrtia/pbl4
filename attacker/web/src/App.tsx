import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDownToLine,
  Box,
  CheckCircle2,
  Clock,
  Cpu,
  History,
  KeyRound,
  Loader2,
  PanelLeftClose,
  PanelLeftOpen,
  Pause,
  Play,
  Plug,
  PlugZap,
  Radar,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Terminal,
  Trash2,
  Wifi,
  WifiOff,
  X,
  XCircle,
} from 'lucide-react';
import {
  controllerApi,
  DEFAULT_SCENARIOS,
  TARGET_FILE_SUGGESTIONS,
  type ControllerConfig,
  type ScenarioDefinition,
} from './lib/api';
import {
  classifyLogLine,
  formatDuration,
  formatEventSummary,
  formatRunSummary,
  formatTime,
  summarizeResult,
  type RunEventRecord,
  type RunRecord,
} from './lib/logClassification';
import { collectS2Packets } from './lib/lootSearch';
import { LootViewer } from './components/LootViewer';

type ConsoleTab = 'events' | 'response' | 'loot';

function readInitialScenario(): string {
  return new URLSearchParams(window.location.search).get('scenario') || 'S1';
}

function StatusIcon({ state }: { state: string }) {
  if (state === 'COMPLETED') {
    return (
      <span className="wb-badge ok" title={`Status: ${state}`}>
        <CheckCircle2 size={11} aria-hidden="true" />
      </span>
    );
  }
  if (state === 'RUNNING' || state === 'STARTING') {
    return (
      <span className="wb-badge ok" title={`Status: ${state}`}>
        <Loader2 size={11} className="spin" aria-hidden="true" />
      </span>
    );
  }
  if (state === 'FAILED') {
    return (
      <span className="wb-badge err" title={`Status: ${state}`}>
        <XCircle size={11} aria-hidden="true" />
      </span>
    );
  }
  if (state === 'STOPPING') {
    return (
      <span className="wb-badge warn" title={`Status: ${state}`}>
        <Clock size={11} aria-hidden="true" />
      </span>
    );
  }
  return (
    <span className="wb-badge" title={`Status: ${state || 'UNKNOWN'}`}>
      <Square size={10} aria-hidden="true" />
    </span>
  );
}

export function App() {
  const [token, setToken] = useState('');
  const [connected, setConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const [scenarios, setScenarios] = useState<ScenarioDefinition[]>(DEFAULT_SCENARIOS);
  const [currentScenarioId, setCurrentScenarioId] = useState<string>(readInitialScenario);
  const [paramValues, setParamValues] = useState<Record<string, string | number>>({});
  const [s1PlantBackdoor, setS1PlantBackdoor] = useState(false);
  const [fileSuggestions, setFileSuggestions] = useState<string[]>(TARGET_FILE_SUGGESTIONS);

  const [config, setConfig] = useState<ControllerConfig | null>(null);
  const [runs, setRuns] = useState<RunRecord[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [events, setEvents] = useState<RunEventRecord[]>([]);
  const [clearedOffsets, setClearedOffsets] = useState<Record<string, number>>({});
  const [preflightOutput, setPreflightOutput] = useState<string | null>(null);

  const [consoleTab, setConsoleTab] = useState<ConsoleTab>('events');
  const [autoScroll, setAutoScroll] = useState(true);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);

  const [topHeightPct, setTopHeightPct] = useState<number>(() => {
    const saved = Number(localStorage.getItem('attacker_top_height_pct'));
    return Number.isFinite(saved) && saved >= 22 && saved <= 80 ? saved : 58;
  });
  const [leftWidthPct, setLeftWidthPct] = useState<number>(() => {
    const saved = Number(localStorage.getItem('attacker_split_left_pct'));
    return Number.isFinite(saved) && saved >= 20 && saved <= 78 ? saved : 46;
  });

  const requestedRunRef = useRef<string | null>(null);
  const tokenInputRef = useRef<HTMLInputElement>(null);
  const consoleScrollRef = useRef<HTMLDivElement>(null);
  const workspaceRef = useRef<HTMLDivElement>(null);
  const splitTopRef = useRef<HTMLDivElement>(null);

  const currentScenario = useMemo(
    () => scenarios.find((s) => s.id === currentScenarioId) || scenarios[0],
    [scenarios, currentScenarioId],
  );

  // Sync default parameters when scenario changes
  useEffect(() => {
    if (!currentScenario) return;
    setParamValues({ ...currentScenario.defaults });
  }, [currentScenario]);

  const selectScenario = useCallback((id: string) => {
    setCurrentScenarioId(id);
    setNotice('');
    const sp = new URLSearchParams(window.location.search);
    sp.set('scenario', id);
    window.history.replaceState(null, '', `${window.location.pathname}?${sp.toString()}`);
  }, []);

  const activeRun = useMemo(
    () => runs.find((r) => ['STARTING', 'RUNNING', 'STOPPING'].includes(r.state)) || null,
    [runs],
  );

  const selectedRun = useMemo(
    () => runs.find((r) => r.run_id === selectedRunId) || runs[0] || null,
    [runs, selectedRunId],
  );

  const refresh = useCallback(async (authToken: string, overrideRunId?: string) => {
    const [runsList, cfg] = await Promise.all([
      controllerApi.getRuns(authToken),
      controllerApi.getConfig(authToken),
    ]);
    setConnected(true);
    setConfig(cfg);
    setRuns(runsList);

    const preferredId = overrideRunId ?? selectedRunId;
    const effectiveId =
      preferredId && runsList.some((r) => r.run_id === preferredId)
        ? preferredId
        : runsList[0]?.run_id || null;
    if (effectiveId !== selectedRunId) setSelectedRunId(effectiveId);

    const targetRun = runsList.find((r) => r.run_id === effectiveId) || null;
    if (targetRun) {
      const evs = await controllerApi.getEvents(authToken, targetRun.run_id);
      setEvents(evs);

      const capFile = targetRun.result?.measurements?.captured_file as
        | { available_files?: string[] }
        | undefined;
      if (Array.isArray(capFile?.available_files) && capFile.available_files.length > 0) {
        setFileSuggestions((prev) => Array.from(new Set([...prev, ...capFile.available_files!])));
      }

      if (
        requestedRunRef.current === targetRun.run_id &&
        ['COMPLETED', 'FAILED', 'STOPPED'].includes(targetRun.state)
      ) {
        requestedRunRef.current = null;
        setNotice(
          `Lần chạy ${targetRun.scenario}: ${targetRun.state}.${
            targetRun.cleanup_pending ? ' Cần kiểm tra dọn dẹp phía Target.' : ''
          }`,
        );
        const hasLoot =
          Boolean(capFile) ||
          (targetRun.scenario === 'S2' && collectS2Packets(targetRun, evs).packets.length > 0);
        if (hasLoot) setConsoleTab('loot');
      }
    } else {
      setEvents([]);
    }
  }, [selectedRunId]);

  useEffect(() => {
    if (!connected) return;
    const id = window.setInterval(() => {
      void refresh(token).catch((err) => {
        setConnected(false);
        setNotice(err instanceof Error ? err.message : String(err));
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [connected, token, refresh]);

  const visibleEvents = useMemo(() => {
    if (!selectedRun) return [];
    const offset = clearedOffsets[selectedRun.run_id] || 0;
    return offset > 0 ? events.slice(offset) : events;
  }, [events, selectedRun, clearedOffsets]);

  useEffect(() => {
    if (autoScroll && consoleTab === 'events' && consoleScrollRef.current) {
      consoleScrollRef.current.scrollTop = consoleScrollRef.current.scrollHeight;
    }
  }, [visibleEvents.length, autoScroll, consoleTab]);

  const lootBadgeCount = useMemo(() => {
    if (!selectedRun) return 0;
    const file = selectedRun.result?.measurements?.captured_file as { filename?: string } | undefined;
    if (file?.filename) return 1;
    if (selectedRun.scenario === 'S2') return collectS2Packets(selectedRun, events).total;
    return 0;
  }, [selectedRun, events]);

  const showLootTab =
    lootBadgeCount > 0 || (selectedRun ? selectedRun.scenario !== 'S3' : currentScenarioId !== 'S3');

  useEffect(() => {
    if (!showLootTab && consoleTab === 'loot') setConsoleTab('events');
  }, [showLootTab, consoleTab]);

  const handleConnect = async () => {
    try {
      const defs = await controllerApi.getScenarios(token);
      if (Array.isArray(defs) && defs.length > 0) setScenarios(defs);
      setNotice('');
      await refresh(token);
    } catch (err) {
      setConnected(false);
      setNotice(err instanceof Error ? err.message : String(err));
    }
  };

  const handlePreflight = async () => {
    try {
      const data = await controllerApi.getPreflight(token);
      setNotice('Preflight check completed.');
      setPreflightOutput(JSON.stringify(data, null, 2));
      setConsoleTab('response');
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    }
  };

  const handleStart = async () => {
    if (!currentScenario) return;
    setBusy(true);
    try {
      const cleaned: Record<string, string | number> = {};
      for (const [k, defVal] of Object.entries(currentScenario.defaults)) {
        const cur = paramValues[k] ?? defVal;
        cleaned[k] = typeof defVal === 'string' ? String(cur).trim() : Number(cur);
      }
      if (currentScenario.id === 'S1' && s1PlantBackdoor) {
        cleaned.plant_backdoor = 1;
        cleaned.backdoor_port = 4444;
      }
      const run = await controllerApi.startRun(token, currentScenario.id, cleaned);
      requestedRunRef.current = run.run_id;
      setSelectedRunId(run.run_id);
      setPreflightOutput(null);
      setConsoleTab('events');
      setNotice('Đã nhận yêu cầu; đang chờ worker.');
      await refresh(token);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    if (!activeRun) return;
    try {
      await controllerApi.stopRun(token, activeRun.run_id);
      setNotice('Đã gửi yêu cầu dừng; chờ xác nhận kết thúc và dọn dẹp.');
      await refresh(token);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    }
  };

  const handleClearHistory = async () => {
    setBusy(true);
    try {
      const res = await controllerApi.clearRuns(token);
      setSelectedRunId(null);
      setClearedOffsets({});
      setNotice(
        res.cleared > 0
          ? `Đã xóa ${res.cleared} lịch sử chạy${res.active_kept ? ' (giữ phiên đang chạy)' : ''}.`
          : 'Không có lịch sử đã kết thúc để xóa.',
      );
      await refresh(token);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const startHorizontalResize = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || !workspaceRef.current) return;
    e.preventDefault();
    const onMove = (ev: PointerEvent) => {
      const rect = workspaceRef.current?.getBoundingClientRect();
      if (!rect || rect.height <= 0) return;
      const pct = Math.max(22, Math.min(80, ((ev.clientY - rect.top) / rect.height) * 100));
      setTopHeightPct(Math.round(pct * 10) / 10);
    };
    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      setTopHeightPct((cur) => {
        try { localStorage.setItem('attacker_top_height_pct', String(cur)); } catch {}
        return cur;
      });
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  const startVerticalResize = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || !splitTopRef.current) return;
    e.preventDefault();
    const onMove = (ev: PointerEvent) => {
      const rect = splitTopRef.current?.getBoundingClientRect();
      if (!rect || rect.width <= 0) return;
      const pct = Math.max(20, Math.min(78, ((ev.clientX - rect.left) / rect.width) * 100));
      setLeftWidthPct(Math.round(pct * 10) / 10);
    };
    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      setLeftWidthPct((cur) => {
        try { localStorage.setItem('attacker_split_left_pct', String(cur)); } catch {}
        return cur;
      });
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  const clearableCount = runs.filter(
    (r) => !['STARTING', 'RUNNING', 'STOPPING'].includes(r.state),
  ).length;

  return (
    <div className={`wb-shell ${sidebarCollapsed ? 'is-collapsed' : ''}`}>
      {/* LEFT SIDEBAR — 100% DATA-DRIVEN FROM /api/v1/scenarios */}
      <aside className="wb-sidebar" aria-label="Điều hướng Attacker Lab">
        <div className="sb-brand">
          <div className="sb-brand-left">
            <span className="sb-logo" aria-hidden="true">
              <Box size={13} />
            </span>
            <span className="sb-brand-text">
              <span className="sb-title" translate="no">ATTACKER LAB</span>
              <span className="sb-sub">{scenarios.map((s) => s.id).join(' · ')}</span>
            </span>
          </div>
        </div>

        <nav className="sb-nav">
          <div>
            <div className="sb-group-label">TARGET</div>
            <button
              type="button"
              className="sb-item"
              onClick={() => tokenInputRef.current?.focus()}
            >
              <Radar size={14} aria-hidden="true" />
              <span className="sb-item-text">Preflight / Conn</span>
            </button>
          </div>

          <div>
            <div className="sb-group-label">SCENARIOS ({scenarios.length})</div>
            {scenarios.map((sc) => {
              const Icon = sc.id === 'S1' ? Terminal : sc.id === 'S2' ? Radar : Cpu;
              return (
                <button
                  key={sc.id}
                  type="button"
                  className={`sb-item ${currentScenario?.id === sc.id ? 'is-active' : ''}`}
                  onClick={() => selectScenario(sc.id)}
                  title={`${sc.id} · ${sc.name}`}
                >
                  <Icon size={14} aria-hidden="true" />
                  <span className="sb-item-text">
                    <strong className="mono" style={{ marginRight: 5 }}>
                      {sc.id}
                    </strong>
                    {sc.name}
                  </span>
                  {sc.layer && <span className="sb-layer-tag">{sc.layer}</span>}
                </button>
              );
            })}
          </div>
        </nav>

        <div className="sb-footer">
          <button
            type="button"
            className="sb-item"
            onClick={() => setSidebarCollapsed((c) => !c)}
            aria-label={sidebarCollapsed ? 'Mở rộng sidebar' : 'Thu gọn sidebar'}
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen size={14} aria-hidden="true" />
            ) : (
              <PanelLeftClose size={14} aria-hidden="true" />
            )}
            <span className="sb-item-text">Collapse</span>
          </button>
        </div>
      </aside>

      {/* RIGHT WORKBENCH */}
      <div className="wb-main">
        <header className="wb-topbar">
          <div className="tb-token-wrap">
            <span className="tb-token-icon" aria-hidden="true">
              <KeyRound size={13} />
            </span>
            <label htmlFor="attacker-api-token" className="sr-only">
              API Token
            </label>
            <input
              ref={tokenInputRef}
              id="attacker-api-token"
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void handleConnect();
              }}
              placeholder="API Token (LAB_ATTACKER_TOKEN)…"
            />
          </div>

          <button
            type="button"
            className="wb-btn wb-btn-amber wb-btn-icon"
            onClick={() => void handleConnect()}
            aria-label="Connect to Attacker Controller"
            title={connected ? 'Connected (click to reconnect)' : 'Connect to Attacker Controller'}
          >
            {connected ? <PlugZap size={14} aria-hidden="true" /> : <Plug size={14} aria-hidden="true" />}
          </button>

          <button
            type="button"
            className="wb-btn wb-btn-icon"
            onClick={() => void handlePreflight()}
            aria-label="Run preflight check"
            title="Run Target preflight & reachability check"
          >
            <Radar size={14} aria-hidden="true" />
          </button>

          <div className="tb-spacer" />

          <span className={`wb-badge ${connected ? 'ok' : 'err'}`}>
            {connected ? <Wifi size={12} aria-hidden="true" /> : <WifiOff size={12} aria-hidden="true" />}
            <span>{connected ? 'OK' : 'OFF'}</span>
          </span>

          <button
            type="button"
            className="wb-btn wb-btn-launch"
            disabled={!connected || busy || Boolean(activeRun)}
            onClick={() => void handleStart()}
          >
            {activeRun || busy ? (
              <Loader2 size={12} className="spin" aria-hidden="true" />
            ) : (
              <Play size={12} aria-hidden="true" />
            )}
            <span>{activeRun || busy ? 'RUNNING' : 'LAUNCH'}</span>
          </button>

          <button
            type="button"
            className="wb-btn wb-btn-stop wb-btn-icon"
            disabled={!connected || !activeRun || activeRun.state === 'STOPPING'}
            onClick={() => void handleStop()}
            aria-label="Stop active run"
            title="Stop active run"
          >
            <Square size={12} aria-hidden="true" />
          </button>
        </header>

        <div className="tb-strip">
          <span>
            {config
              ? `Attacker ${config.attacker_ip} → Target ${config.target_ip} · SSH :${config.ssh_port} · HTTP :${config.http_port} | Pending telemetry: ${config.telemetry.pending}${config.telemetry.delivery_error ? ` · God-View err: ${config.telemetry.delivery_error}` : ''}`
              : 'Waiting for controller connection…'}
          </span>
          {notice && (
            <button
              type="button"
              role="status"
              aria-live="polite"
              onClick={() => setNotice('')}
              style={{
                border: 0,
                background: 'transparent',
                color: 'var(--warn)',
                cursor: 'pointer',
                padding: 0,
                font: 'inherit',
              }}
              title="Click to dismiss"
            >
              {notice}
            </button>
          )}
        </div>

        <main
          ref={workspaceRef}
          className="wb-workspace"
          style={{ ['--top-h' as string]: `${topHeightPct}%` }}
        >
          <section
            ref={splitTopRef}
            className="wb-split-top"
            style={{ ['--left-w' as string]: `${leftWidthPct}%` }}
          >
            {/* LEFT: SCENARIO PARAMETERS */}
            <div className="wb-pane">
              <div className="wb-pane-bar">
                <div className="wb-tabs">
                  <span className="wb-tab is-active">
                    <SlidersHorizontal size={12} aria-hidden="true" />
                    <span>Params</span>
                  </span>
                </div>
                <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                  Scenario Config
                </span>
              </div>

              <div className="wb-pane-body">
                {currentScenario && (
                  <>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        padding: '6px 9px',
                        marginBottom: 8,
                        border: '1px solid var(--border)',
                        borderRadius: 4,
                        background: 'var(--bg-main)',
                      }}
                    >
                      <span className="wb-badge warn">{currentScenario.id}</span>
                      <strong style={{ flex: 1 }}>{currentScenario.name}</strong>
                      {currentScenario.layer && (
                        <span className="wb-badge">{currentScenario.layer}</span>
                      )}
                    </div>

                    <p
                      style={{
                        margin: '0 0 10px',
                        padding: '7px 9px',
                        borderLeft: '2px solid var(--amber)',
                        background: 'var(--bg-main)',
                        color: 'var(--text-muted)',
                        fontSize: 11.5,
                      }}
                    >
                      {currentScenario.description}
                    </p>

                    <div className="param-grid">
                      {Object.entries(currentScenario.defaults).map(([name, defVal]) => {
                        const isStr = typeof defVal === 'string';
                        const val = paramValues[name] ?? defVal;
                        return (
                          <label key={name} className={`param-field ${isStr ? 'is-wide' : ''}`}>
                            <span>{name}</span>
                            <input
                              type={isStr ? 'text' : 'number'}
                              spellCheck={false}
                              autoComplete="off"
                              list={name === 'target_file' ? 'target-file-suggestions' : undefined}
                              step={name === 'interval_ms' ? 50 : name === 'iterations' ? 10000 : 1}
                              min={
                                isStr
                                  ? undefined
                                  : name === 'interval_ms'
                                    ? 50
                                    : name === 'iterations'
                                      ? 10000
                                      : name === 'observe' || (currentScenario.id === 'S1' && name === 'hold_sec')
                                        ? 0
                                        : 1
                              }
                              value={val}
                              onChange={(e) =>
                                setParamValues((prev) => ({
                                  ...prev,
                                  [name]: isStr ? e.target.value : Number(e.target.value),
                                }))
                              }
                            />
                          </label>
                        );
                      })}
                      {currentScenario.id === 'S1' && (
                        <label
                          className="param-field is-wide"
                          style={{
                            flexDirection: 'row',
                            alignItems: 'center',
                            gap: 6,
                            cursor: 'pointer',
                          }}
                        >
                          <input
                            type="checkbox"
                            id="s1-plant-backdoor"
                            checked={s1PlantBackdoor}
                            onChange={(e) => setS1PlantBackdoor(e.target.checked)}
                            style={{ width: 'auto' }}
                          />
                          <span>
                            Cài Backdoor demo (chèn SSH key lạ + mở cổng :4444 để test QUÉT BACKDOOR)
                          </span>
                        </label>
                      )}
                    </div>

                    <datalist id="target-file-suggestions">
                      {fileSuggestions.map((f) => (
                        <option key={f} value={f} />
                      ))}
                    </datalist>

                    <p style={{ margin: 0, fontSize: 11, color: 'var(--text-dim)' }}>
                      Chế độ thực thi: <code>real</code>. Khiên phòng thủ do God-View điều khiển.
                    </p>
                  </>
                )}
              </div>
            </div>

            <div
              className="wb-resizer-v"
              role="separator"
              aria-orientation="vertical"
              aria-label="Resize Params and Console panes"
              tabIndex={0}
              onPointerDown={startVerticalResize}
              onDoubleClick={() => setLeftWidthPct(46)}
            />

            {/* RIGHT: CONSOLE / RES / LOOT */}
            <div className="wb-pane" style={{ background: 'var(--bg-console)' }}>
              <div className="wb-pane-bar">
                <div className="wb-tabs" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={consoleTab === 'events'}
                    className={`wb-tab ${consoleTab === 'events' ? 'is-active' : ''}`}
                    onClick={() => setConsoleTab('events')}
                  >
                    <Terminal size={12} aria-hidden="true" />
                    <span>Log</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={consoleTab === 'response'}
                    className={`wb-tab ${consoleTab === 'response' ? 'is-active' : ''}`}
                    onClick={() => setConsoleTab('response')}
                  >
                    <ShieldCheck size={12} aria-hidden="true" />
                    <span>Res</span>
                  </button>
                  {showLootTab && (
                    <button
                      type="button"
                      role="tab"
                      aria-selected={consoleTab === 'loot'}
                      className={`wb-tab ${consoleTab === 'loot' ? 'is-active' : ''}`}
                      onClick={() => setConsoleTab('loot')}
                    >
                      <Box size={12} aria-hidden="true" />
                      <span>Loot</span>
                      {lootBadgeCount > 0 && <span className="wb-badge warn">{lootBadgeCount}</span>}
                    </button>
                  )}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-dim)' }}>
                    {selectedRun ? selectedRun.run_id.slice(0, 12) : '—'}
                  </span>
                  <span
                    className={`wb-badge ${
                      selectedRun?.state === 'COMPLETED' || selectedRun?.state === 'RUNNING'
                        ? 'ok'
                        : selectedRun?.state === 'FAILED'
                          ? 'err'
                          : ''
                    }`}
                  >
                    {selectedRun?.state || '—'}
                  </span>
                  <button
                    type="button"
                    className={`wb-btn wb-btn-xs ${autoScroll ? 'wb-btn-amber' : ''}`}
                    onClick={() => setAutoScroll((v) => !v)}
                    aria-label={autoScroll ? 'Pause auto-scroll' : 'Enable auto-scroll'}
                    title={autoScroll ? 'Auto-scroll ON' : 'Auto-scroll PAUSED'}
                  >
                    {autoScroll ? (
                      <ArrowDownToLine size={12} aria-hidden="true" />
                    ) : (
                      <Pause size={12} aria-hidden="true" />
                    )}
                  </button>
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs"
                    onClick={() => {
                      if (!selectedRun) return;
                      setClearedOffsets((prev) => ({ ...prev, [selectedRun.run_id]: events.length }));
                    }}
                    aria-label="Clear visible console log"
                    title="Clear visible console log"
                  >
                    <Trash2 size={12} aria-hidden="true" />
                  </button>
                </div>
              </div>

              <div ref={consoleScrollRef} className="wb-pane-body">
                {consoleTab === 'events' && (
                  <div>
                    {visibleEvents.length === 0 ? (
                      <div className="mono" style={{ color: 'var(--text-dim)' }}>
                        Standby · Waiting for run events.
                      </div>
                    ) : (
                      visibleEvents.map((ev, idx) => {
                        const [cls, tag] = classifyLogLine(ev.payload);
                        return (
                          <span key={ev.event_id || ev.id || idx} className={`log-line ${cls}`}>
                            <span style={{ color: 'var(--text-dim)' }}>
                              {formatTime(ev.timestamp)}
                            </span>
                            <span className="log-tag">{tag}</span>
                            <span>{formatEventSummary(ev.payload)}</span>
                          </span>
                        );
                      })
                    )}
                  </div>
                )}

                {consoleTab === 'response' && (
                  <pre className="wb-pre">
                    {preflightOutput ?? formatRunSummary(selectedRun)}
                  </pre>
                )}

                {consoleTab === 'loot' && (
                  <LootViewer
                    run={selectedRun}
                    events={events}
                    onNotice={(msg) => setNotice(msg)}
                    onPickTargetFile={(candidate) => {
                      selectScenario('S1');
                      setParamValues((prev) => ({ ...prev, target_file: candidate }));
                      setNotice(`Đã chọn target_file = ${candidate}. Bấm LAUNCH để lấy file này.`);
                    }}
                  />
                )}
              </div>
            </div>
          </section>

          <div
            className="wb-resizer-h"
            role="separator"
            aria-orientation="horizontal"
            aria-label="Resize Top and History panels"
            tabIndex={0}
            onPointerDown={startHorizontalResize}
            onDoubleClick={() => setTopHeightPct(58)}
          />

          {/* BOTTOM: RUN HISTORY */}
          <section className="wb-pane" aria-label="Run History Table">
            <div className="wb-pane-bar">
              <div className="wb-tabs">
                <span className="wb-tab is-active">
                  <History size={12} aria-hidden="true" />
                  <span>History</span>
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                  {runs.length} run{runs.length === 1 ? '' : 's'}
                </span>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  disabled={!connected || busy || clearableCount === 0}
                  onClick={() => setConfirmClearOpen(true)}
                >
                  <Trash2 size={11} aria-hidden="true" />
                  <span>Clear</span>
                </button>
              </div>
            </div>

            <div style={{ flex: 1, minHeight: 0, overflow: 'auto', background: 'var(--bg-main)' }}>
              <table className="dense-table">
                <thead>
                  <tr>
                    <th style={{ width: 84 }}>ID</th>
                    <th style={{ width: 88 }}>TIME</th>
                    <th style={{ width: 120 }}>SCENARIO</th>
                    <th style={{ width: 135 }}>TARGET</th>
                    <th style={{ width: 76 }}>DURATION</th>
                    <th style={{ width: 48 }}>ST</th>
                    <th>RESULT</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-dim)', padding: 14 }}>
                        {connected
                          ? 'No runs yet. Select a scenario and press LAUNCH.'
                          : 'Connect with API token to load run history.'}
                      </td>
                    </tr>
                  ) : (
                    runs.map((run) => (
                      <tr
                        key={run.run_id}
                        className={selectedRun?.run_id === run.run_id ? 'is-selected' : ''}
                        onClick={() => {
                          setPreflightOutput(null);
                          setSelectedRunId(run.run_id);
                          void refresh(token, run.run_id);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setPreflightOutput(null);
                            setSelectedRunId(run.run_id);
                          }
                        }}
                        tabIndex={0}
                      >
                        <td>{run.run_id.slice(0, 8)}</td>
                        <td>{formatTime(run.started_at)}</td>
                        <td>{run.scenario}</td>
                        <td>
                          {config
                            ? `${config.target_ip}:${run.scenario === 'S1' ? config.ssh_port : config.http_port}`
                            : '—'}
                        </td>
                        <td>{formatDuration(run)}</td>
                        <td>
                          <StatusIcon state={run.state} />
                        </td>
                        <td title={summarizeResult(run)}>{summarizeResult(run)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </main>
      </div>

      {/* Confirmation Modal for Clear History */}
      {confirmClearOpen && (
        <div
          className="wb-modal-backdrop"
          role="alertdialog"
          aria-modal="true"
          aria-labelledby="clear-history-title"
          onClick={() => setConfirmClearOpen(false)}
        >
          <div className="wb-modal" style={{ maxWidth: 400 }} onClick={(e) => e.stopPropagation()}>
            <div className="wb-modal-head">
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, color: 'var(--red)', fontWeight: 700 }}>
                <AlertTriangle size={15} aria-hidden="true" />
                <span id="clear-history-title">Xóa lịch sử chạy?</span>
              </div>
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                onClick={() => setConfirmClearOpen(false)}
                aria-label="Đóng"
              >
                <X size={12} aria-hidden="true" />
              </button>
            </div>
            <div className="wb-modal-body">
              <p style={{ margin: '0 0 12px', color: 'var(--text-muted)' }}>
                Xóa {clearableCount} phiên chạy đã kết thúc khỏi lịch sử? (Phiên đang chạy sẽ được giữ lại.)
              </p>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button
                  type="button"
                  className="wb-btn"
                  onClick={() => setConfirmClearOpen(false)}
                >
                  Hủy
                </button>
                <button
                  type="button"
                  className="wb-btn wb-btn-launch"
                  onClick={async () => {
                    setConfirmClearOpen(false);
                    await handleClearHistory();
                  }}
                >
                  Xóa lịch sử
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
