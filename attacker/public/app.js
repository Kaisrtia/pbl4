const $ = id => document.getElementById(id);
let selected = null, selectedScenario = 'S2', definitions = [], mixDefinitions = [], edgeCatalog = [], connected = false, busy = false, active = null, mixStatus = null, requested = null, lastViewMode = 'run';
let logAutoScroll = true;

const SCENARIO_TO_EDGE_KEY = {
  S1: 'S1',
  S2: 'S2',
  S3: 'S3',
  S5: 'S5',
  L7_SQLI: 'SQLI',
  L7_DOS: 'HEAVY_DOS',
};

const UI_ICON_PATHS = {
  'wifi': '<path d="M12 20h.01"/><path d="M2 8.82a15 15 0 0 1 20 0"/><path d="M5 12.859a10 10 0 0 1 14 0"/><path d="M8.5 16.429a5 5 0 0 1 7 0"/>',
  'wifi-off': '<path d="M12 20h.01"/><path d="M8.5 16.429a5 5 0 0 1 7 0"/><path d="M5 12.859a10 10 0 0 1 5.17-2.69"/><path d="M19 12.859a10 10 0 0 0-2.007-1.523"/><path d="M2 8.82a15 15 0 0 1 4.177-2.643"/><path d="M22 8.82a15 15 0 0 0-11.288-3.764"/><path d="m2 2 20 20"/>',
  'check-circle-2': '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
  'x-circle': '<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
  'loader-2': '<path d="M21 12a9 9 0 1 1-6.219-8.56"/>',
  'clock': '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
  'square': '<rect x="5" y="5" width="14" height="14" rx="2"/>',
  'arrow-down-to-line': '<path d="M12 17V3"/><path d="m6 11 6 6 6-6"/><path d="M19 21H5"/>',
  'pause': '<rect x="14" y="4" width="4" height="16" rx="1"/><rect x="6" y="4" width="4" height="16" rx="1"/>',
  'panel-left-close': '<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M9 3v18"/><path d="m16 15-3-3 3-3"/>',
  'panel-left-open': '<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M9 3v18"/><path d="m14 9 3 3-3 3"/>',
  'plug': '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>',
  'plug-zap': '<path d="M6.3 20.3a2.4 2.4 0 0 0 3.4 0L12 18l-6-6-2.3 2.3a2.4 2.4 0 0 0 0 3.4Z"/><path d="m2 22 3-3"/><path d="M7.5 13.5 10 11"/><path d="M10.5 16.5 13 14"/><path d="m18 3-4 4h6l-4 4"/>',
  'play': '<polygon points="6 3 20 12 6 21 6 3"/>',
};

function uiIcon(name, size = 12, extraCls = '') {
  const body = UI_ICON_PATHS[name] || UI_ICON_PATHS['square'];
  const cls = extraCls ? `caido-svg ${extraCls}` : 'caido-svg';
  return `<svg class="${cls}" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

function makeStatusIconPill(state) {
  const pill = document.createElement('span');
  pill.title = `Status: ${state || 'UNKNOWN'}`;
  if (state === 'COMPLETED') {
    pill.className = 'st-icon-pill ok';
    pill.innerHTML = uiIcon('check-circle-2', 12);
  } else if (state === 'RUNNING' || state === 'STARTING') {
    pill.className = 'st-icon-pill ok';
    pill.innerHTML = uiIcon('loader-2', 12, 'caido-spin');
  } else if (state === 'FAILED') {
    pill.className = 'st-icon-pill err';
    pill.innerHTML = uiIcon('x-circle', 12);
  } else if (state === 'STOPPING') {
    pill.className = 'st-icon-pill warn';
    pill.innerHTML = uiIcon('clock', 12);
  } else {
    pill.className = 'st-icon-pill';
    pill.innerHTML = uiIcon('square', 10);
  }
  return pill;
}

const DEFAULT_MIX_SCENARIOS = [
  { id: 'S2', layer: 'L1', name: 'TCP SYN Flood' },
  { id: 'S5', layer: 'L1', name: 'ARP Spoofing' },
  { id: 'S1', layer: 'L2', name: 'Chuỗi SSH Lab' },
  { id: 'S3', layer: 'L2', name: 'FD Exhaustion' },
  { id: 'L7_SQLI', layer: 'L3', name: 'SQL Injection' },
  { id: 'L7_DOS', layer: 'L3', name: 'Heavy CPU DoS' },
];

const PRESETS = {
  'concurrent-3layer': { mode: 'concurrent', scenarios: ['S2', 'S3', 'L7_SQLI', 'L7_DOS'], duration_sec: 15, phase_duration_sec: 4, switch_gap_ms: 300, rounds: 1 },
  'rotation-fast': { mode: 'rotation', scenarios: ['S2', 'S3', 'L7_SQLI', 'L7_DOS'], duration_sec: 20, phase_duration_sec: 4, switch_gap_ms: 300, rounds: 2 },
  'rotation-all6': { mode: 'rotation', scenarios: ['S1', 'S2', 'S3', 'S5', 'L7_SQLI', 'L7_DOS'], duration_sec: 30, phase_duration_sec: 4, switch_gap_ms: 300, rounds: 0 },
};

async function api(path, method = 'GET', body, timeoutMs = 5000) {
  const fullPath = path.startsWith('/') ? path : '/api/v1/' + path;
  const headers = { Authorization: 'Bearer ' + $('token').value.trim() };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(fullPath, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function notice(error) { $('notice').textContent = error instanceof Error ? error.message : error; }

function setConnectionBadge(isReachable) {
  const el = $('connection');
  if (el) {
    el.innerHTML = isReachable
      ? `${uiIcon('wifi', 12)}<span>OK</span>`
      : `${uiIcon('wifi-off', 12)}<span>OFF</span>`;
    el.title = isReachable ? 'Controller reachable' : 'Controller unreachable';
    el.className = 'badge has-icon ' + (isReachable ? 'is-reachable' : 'is-unreachable');
  }
  const connectBtn = $('connect');
  if (connectBtn) {
    connectBtn.innerHTML = uiIcon(isReachable ? 'plug-zap' : 'plug', 14);
    connectBtn.title = isReachable ? 'Connected (click to reconnect)' : 'Connect to Attacker Controller';
  }
}

function isMixActive() {
  return Boolean(mixStatus && ['STARTING', 'RUNNING', 'STOPPING'].includes(mixStatus.state));
}

function switchTab(attrBtn, attrPane, target) {
  document.querySelectorAll(`[${attrBtn}]`).forEach(btn => {
    btn.classList.toggle('is-active', btn.getAttribute(attrBtn) === target);
  });
  document.querySelectorAll(`[${attrPane}]`).forEach(pane => {
    pane.classList.toggle('is-active', pane.getAttribute(attrPane) === target);
  });
}

function syncSidebarScenario(scenarioId) {
  document.querySelectorAll('[data-nav-scenario]').forEach(btn => {
    btn.classList.toggle('is-active', btn.getAttribute('data-nav-scenario') === scenarioId);
  });
  if ($('nav-mix')) $('nav-mix').classList.remove('is-active');
}

function renderMixScenarioCards(items, checkedSet) {
  const container = $('mix-scenarios');
  const currentChecked = checkedSet || new Set(
    [...container.querySelectorAll('input[data-mix-scenario]:checked')].map(el => el.value),
  );
  const initialDefault = currentChecked.size === 0 ? new Set(['S2', 'S3', 'L7_SQLI', 'L7_DOS']) : currentChecked;
  container.replaceChildren();
  for (const item of items) {
    const label = document.createElement('label');
    label.className = 'scenario-card';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.value = item.id;
    cb.dataset.mixScenario = item.id;
    cb.checked = initialDefault.has(item.id);
    const info = document.createElement('div');
    const title = document.createElement('div');
    const badge = document.createElement('span');
    badge.className = 'layer';
    badge.textContent = item.layer;
    title.append(badge, document.createTextNode(' ' + item.id));
    const sub = document.createElement('small');
    sub.textContent = item.name;
    info.append(title, sub);
    label.append(cb, info);
    container.append(label);
  }
}

function getEdgeCasesForScenario(scenarioId) {
  const key = SCENARIO_TO_EDGE_KEY[scenarioId] || scenarioId;
  const group = edgeCatalog.find(sc => sc.scenario === key);
  return Array.isArray(group?.cases) ? group.cases : [];
}

function getMainDefinition(scenarioId) {
  return definitions.find(s => s.id === scenarioId)
    || mixDefinitions.find(s => s.id === scenarioId)
    || DEFAULT_MIX_SCENARIOS.find(s => s.id === scenarioId)
    || null;
}

function populateCaseOptions(preferredValue = 'MAIN') {
  const select = $('scenario');
  if (!select) return;
  const def = getMainDefinition(selectedScenario);
  const mainLabel = def
    ? `[MAIN] ${selectedScenario} · ${def.name}`
    : `[MAIN] ${selectedScenario}`;
  const options = [new Option(mainLabel, 'MAIN')];
  const cases = getEdgeCasesForScenario(selectedScenario);
  for (const c of cases) {
    const mark = c.last_result
      ? (c.last_result.status === 'PASS' ? ' ✓' : ' ✗')
      : '';
    options.push(new Option(`[EDGE] ${c.case_id} · ${c.title}${mark}`, c.case_id));
  }
  if (cases.length === 0 && !connected) {
    const hintOpt = new Option('— Bấm Connect để tải [EDGE] cases —', '__hint__');
    hintOpt.disabled = true;
    options.push(hintOpt);
  }
  select.replaceChildren(...options);
  if ([...select.options].some(opt => opt.value === preferredValue)) {
    select.value = preferredValue;
  } else {
    select.value = 'MAIN';
  }
}

function renderParameters() {
  const caseVal = $('scenario').value || 'MAIN';
  const paramsEl = $('parameters');
  paramsEl.replaceChildren();

  if (caseVal !== 'MAIN') {
    const edgeCase = getEdgeCasesForScenario(selectedScenario).find(c => c.case_id === caseVal);
    $('description').textContent = edgeCase?.flow_description || 'Edge case kiểm thử qua God-View.';
    if (edgeCase) {
      const meta = document.createElement('div');
      meta.className = 'hint-line';
      meta.style.margin = '4px 0 0';
      const lastText = edgeCase.last_result
        ? `${edgeCase.last_result.status} (${edgeCase.last_result.summary || ''})`
        : 'Chưa chạy';
      meta.textContent = `Expected: ${edgeCase.expected || 'PASS'} · Last: ${lastText}`;
      paramsEl.append(meta);
    }
    if (selectedScenario) syncSidebarScenario(selectedScenario);
    return;
  }

  const definition = definitions.find(s => s.id === selectedScenario);
  if (!definition) {
    const mixDef = mixDefinitions.find(s => s.id === selectedScenario);
    $('description').textContent = mixDef
      ? `${mixDef.description} (Chạy main case L7 ở tab Mix; ở đây bạn có thể chọn [EDGE] phía trên để test trực tiếp.)`
      : 'Select a scenario from the left sidebar after connecting to edit its parameters.';
    if (selectedScenario) syncSidebarScenario(selectedScenario);
    return;
  }
  $('description').textContent = definition.description || '';
  for (const [name, value] of Object.entries(definition.defaults || {})) {
    const label = document.createElement('label');
    label.textContent = name;
    const input = document.createElement('input');
    input.type = 'number';
    input.step = '1';
    input.min = (name === 'observe' || (val === 'S1' && name === 'hold_sec')) ? '0' : '1';
    input.value = value;
    input.dataset.parameter = name;
    label.append(input);
    paramsEl.append(label);
  }
  if (selectedScenario) syncSidebarScenario(selectedScenario);
}

function applyBadgeClass(el, state) {
  el.className = 'badge';
  if (state === 'RUNNING' || state === 'STARTING') el.classList.add('running');
  else if (state === 'COMPLETED') el.classList.add('completed');
  else if (state === 'STOPPING') el.classList.add('stopping');
  else if (state === 'FAILED') el.classList.add('failed');
  else if (state === 'STOPPED') el.classList.add('stopped');
}

function statusPillClass(state) {
  if (state === 'COMPLETED' || state === 'RUNNING' || state === 'STARTING') return 'st-pill ok';
  if (state === 'FAILED') return 'st-pill err';
  if (state === 'STOPPING') return 'st-pill warn';
  return 'st-pill';
}

function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19) || '—';
  return d.toTimeString().slice(0, 8);
}

function formatDuration(run) {
  if (!run.started_at) return '—';
  const start = new Date(run.started_at).getTime();
  const end = run.ended_at ? new Date(run.ended_at).getTime() : Date.now();
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return '—';
  const sec = (end - start) / 1000;
  return sec >= 10 ? `${Math.round(sec)}s` : `${sec.toFixed(1)}s`;
}

function summarizeResult(run) {
  if (run.error) return run.error;
  if (run.cleanup_pending) return 'Cleanup pending';
  if (run.result && typeof run.result === 'object') {
    if (run.result.summary) return String(run.result.summary);
    if (run.result.outcome) return String(run.result.outcome);
    if (run.result.status) return String(run.result.status);
  }
  return run.state === 'RUNNING' ? 'In progress…' : '—';
}

function classifyLogLine(payload) {
  const txt = JSON.stringify(payload || {}).toUpperCase();
  if (txt.includes('BLOCKED') || txt.includes('DROPPED') || txt.includes('MITIGAT')) return ['is-blocked', 'BLOCKED'];
  if (txt.includes('ERROR') || txt.includes('FAILED') || txt.includes('TIMEOUT')) return ['is-error', 'ERROR'];
  if (txt.includes('EXPLOIT') || txt.includes('COMPROMIS') || txt.includes('SUCCESS') || txt.includes('BYPASS')) return ['is-exploited', 'EXPLOIT'];
  if (txt.includes('COMPLETED') || txt.includes('DONE') || txt.includes('CLEAN')) return ['is-ok', 'OK'];
  return ['is-sent', 'SENT'];
}

function renderEvents(events) {
  const el = $('events');
  if (!el) return;
  el.replaceChildren();
  if (!Array.isArray(events) || events.length === 0) {
    el.textContent = 'No events recorded for this run yet.';
    return;
  }
  for (const e of events) {
    const line = document.createElement('span');
    const [cls, tag] = classifyLogLine(e.payload);
    line.className = `log-line ${cls}`;

    const ts = document.createElement('span');
    ts.className = 'log-ts';
    ts.textContent = formatTime(e.timestamp);

    const badge = document.createElement('span');
    badge.className = 'log-tag';
    badge.textContent = tag;

    const body = document.createElement('span');
    body.className = 'log-json';
    body.textContent = JSON.stringify(e.payload);

    line.append(ts, badge, body);
    el.append(line);
  }
  if (logAutoScroll) {
    const wrap = $('console-scroll');
    if (wrap) wrap.scrollTop = wrap.scrollHeight;
  }
}

function renderMixStatus() {
  const status = mixStatus;
  const stateEl = $('mix-state');
  const metaEl = $('mix-meta');
  const tbody = $('mix-children');
  if (!status || !status.campaign_id) {
    stateEl.textContent = 'IDLE';
    applyBadgeClass(stateEl, 'IDLE');
    metaEl.textContent = 'Chưa chạy chiến dịch Mix nào.';
    tbody.innerHTML = '<tr><td colspan="6" class="muted">Chưa có kịch bản con.</td></tr>';
    return;
  }
  stateEl.textContent = status.state;
  applyBadgeClass(stateEl, status.state);
  const activeText = status.active_scenarios.length ? status.active_scenarios.join(', ') : '—';
  const roundText = status.mode === 'rotation'
    ? ` · Vòng ${status.round}/${status.rounds === 0 ? '∞' : status.rounds} · Pha ${status.phase_index}`
    : '';
  metaEl.textContent = `Campaign ${status.campaign_id.slice(0, 8)} · ${status.mode.toUpperCase()}${roundText} · Đang chạy: ${activeText}`;

  tbody.replaceChildren();
  if (!status.child_runs || status.child_runs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">Đang khởi tạo kịch bản con…</td></tr>';
    return;
  }
  for (const child of status.child_runs) {
    const tr = document.createElement('tr');
    const detailParts = [];
    if (child.summary) detailParts.push(child.summary);
    if (child.error) detailParts.push('Lỗi: ' + child.error);
    if (child.cleanup_pending) detailParts.push('Cần kiểm tra dọn dẹp Target');
    const cells = [
      `${child.scenario} (${child.execution_mode})`,
      child.layer,
      `P${child.phase_index} / R${child.round}`,
      child.state,
      child.outcome || '—',
      detailParts.join(' · ') || '—',
    ];
    cells.forEach((text, idx) => {
      const td = document.createElement('td');
      if (idx === 3) {
        td.append(makeStatusIconPill(child.state));
      } else {
        td.textContent = text;
        td.title = text;
      }
      tr.append(td);
    });
    tbody.append(tr);
  }
}

function buttons() {
  const mixRunning = isMixActive();
  const anyActive = Boolean(active) || mixRunning;
  const startBtn = $('start');
  startBtn.disabled = !connected || busy || anyActive;
  startBtn.innerHTML = anyActive || busy
    ? `${uiIcon('loader-2', 12, 'caido-spin')}<span>RUNNING</span>`
    : `${uiIcon('play', 12)}<span>LAUNCH</span>`;
  $('stop').disabled = !connected || !active || active.state === 'STOPPING';
  $('mix-start').disabled = !connected || busy || anyActive;
  $('mix-stop').disabled = !connected || !mixRunning || mixStatus?.state === 'STOPPING';
  $('stop-all').disabled = !connected || !anyActive;
}

async function refresh() {
  const [runs, config, currentMix] = await Promise.all([api('runs'), api('config'), api('mix/status')]);
  connected = true;
  if (edgeCatalog.length === 0) {
    const edgeData = await api('edge-cases').catch(() => null);
    if (Array.isArray(edgeData?.scenarios) && edgeData.scenarios.length > 0) {
      edgeCatalog = edgeData.scenarios;
      populateCaseOptions($('scenario').value || 'MAIN');
      renderParameters();
    }
  }
  setConnectionBadge(true);
  mixStatus = currentMix;
  active = runs.find(r => !r.campaign_id && ['STARTING', 'RUNNING', 'STOPPING'].includes(r.state));
  $('target').textContent = `Attacker ${config.attacker_ip} -> Target ${config.target_ip} · SSH :${config.ssh_port} · HTTP :${config.http_port} | Pending telemetry: ${config.telemetry.pending}${config.telemetry.delivery_error ? ' · God-View err: ' + config.telemetry.delivery_error : ''}`;

  const countLabel = $('run-count-label');
  if (countLabel) countLabel.textContent = `${runs.length} run${runs.length === 1 ? '' : 's'}`;

  selected ||= runs[0]?.run_id;
  const tbody = $('runs');
  tbody.replaceChildren();
  if (runs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted">No runs yet. Select a scenario and press LAUNCH ATTACK.</td></tr>';
  } else {
    for (const run of runs) {
      const tr = document.createElement('tr');
      if (run.run_id === selected) tr.classList.add('is-selected');
      const tag = run.campaign_id ? ` [MIX:${run.mix_mode}]` : '';
      const cells = [
        run.run_id.slice(0, 8),
        formatTime(run.started_at),
        `${run.scenario}${tag}`,
        `${config.target_ip}:${config.http_port}`,
        formatDuration(run),
        run.state,
        summarizeResult(run),
      ];
      cells.forEach((text, idx) => {
        const td = document.createElement('td');
        if (idx === 5) {
          td.append(makeStatusIconPill(run.state));
        } else {
          td.textContent = text;
          td.title = text;
        }
        tr.append(td);
      });
      tr.onclick = () => { lastViewMode = 'run'; selected = run.run_id; void update(); };
      tbody.append(tr);
    }
  }

  const run = runs.find(r => r.run_id === selected);
  if (run && lastViewMode === 'run') {
    if (run.run_id === requested && ['COMPLETED', 'FAILED', 'STOPPED'].includes(run.state)) {
      notice(`Lần chạy ${run.scenario}: ${run.state}.${run.cleanup_pending ? ' Cần kiểm tra dọn dẹp phía Target.' : ''}`);
      requested = null;
    }
    $('run-id').textContent = run.run_id.slice(0, 12);
    $('run-id').title = run.run_id;
    $('state').textContent = run.state;
    applyBadgeClass($('state'), run.state);
    $('result').textContent = JSON.stringify({ state: run.state, error: run.error, cleanup_pending: run.cleanup_pending, result: run.result || null }, null, 2);
    const events = await api('events?run_id=' + encodeURIComponent(run.run_id));
    renderEvents(events);
  }
  renderMixStatus();
  buttons();
}

async function update() {
  try { await refresh(); }
  catch (error) {
    connected = false;
    setConnectionBadge(false);
    notice(error);
    buttons();
  }
}

/* ── UI NAVIGATION & TABS ────────────────────────────────────────────────── */
renderMixScenarioCards(DEFAULT_MIX_SCENARIOS);

document.querySelectorAll('[data-history-tab]').forEach(btn => {
  btn.addEventListener('click', () => switchTab('data-history-tab', 'data-history-pane', btn.dataset.historyTab));
});

document.querySelectorAll('[data-editor-tab]').forEach(btn => {
  btn.addEventListener('click', () => {
    const target = btn.dataset.editorTab;
    switchTab('data-editor-tab', 'data-editor-pane', target);
    if (target === 'mix') {
      document.querySelectorAll('[data-nav-scenario]').forEach(b => b.classList.remove('is-active'));
      if ($('nav-mix')) $('nav-mix').classList.add('is-active');
    } else {
      syncSidebarScenario(selectedScenario);
    }
  });
});

document.querySelectorAll('[data-console-tab]').forEach(btn => {
  btn.addEventListener('click', () => switchTab('data-console-tab', 'data-console-pane', btn.dataset.consoleTab));
});

document.querySelectorAll('[data-nav-scenario]').forEach(btn => {
  btn.addEventListener('click', () => {
    const id = btn.dataset.navScenario;
    selectedScenario = id;
    switchTab('data-editor-tab', 'data-editor-pane', 'single');
    syncSidebarScenario(id);
    populateCaseOptions('MAIN');
    renderParameters();
    if (!connected) {
      notice(`Connect first to load parameters and edge cases for ${id}.`);
    }
  });
});

if ($('nav-mix')) {
  $('nav-mix').addEventListener('click', () => {
    switchTab('data-editor-tab', 'data-editor-pane', 'mix');
    switchTab('data-history-tab', 'data-history-pane', 'mix');
    document.querySelectorAll('[data-nav-scenario]').forEach(b => b.classList.remove('is-active'));
    $('nav-mix').classList.add('is-active');
  });
}

if ($('nav-preflight')) {
  $('nav-preflight').addEventListener('click', () => $('token').focus());
}
if ($('nav-history')) {
  $('nav-history').addEventListener('click', () => switchTab('data-history-tab', 'data-history-pane', 'runs'));
}
if ($('nav-console')) {
  $('nav-console').addEventListener('click', () => switchTab('data-console-tab', 'data-console-pane', 'events'));
}
if ($('btn-collapse-sidebar')) {
  $('btn-collapse-sidebar').addEventListener('click', () => {
    const collapsed = $('caido-shell').classList.toggle('is-collapsed');
    const icon = $('collapse-icon');
    if (icon) {
      icon.innerHTML = collapsed
        ? UI_ICON_PATHS['panel-left-open']
        : UI_ICON_PATHS['panel-left-close'];
    }
  });
}
if ($('btn-log-autoscroll')) {
  $('btn-log-autoscroll').addEventListener('click', () => {
    logAutoScroll = !logAutoScroll;
    const btn = $('btn-log-autoscroll');
    btn.classList.toggle('btn-active', logAutoScroll);
    btn.innerHTML = uiIcon(logAutoScroll ? 'arrow-down-to-line' : 'pause', 12);
    btn.title = logAutoScroll ? 'Auto-scroll ON (click to pause)' : 'Auto-scroll PAUSED (click to resume)';
  });
}
if ($('btn-log-clear')) {
  $('btn-log-clear').addEventListener('click', () => {
    $('events').textContent = 'Console cleared. Waiting for next update…';
  });
}
if ($('notice')) {
  $('notice').addEventListener('click', () => notice(''));
}

/* ── HORIZONTAL PANE RESIZER (VS Code terminal style) ────────────────────── */
(function initPaneResizer() {
  const workspace = $('caido-workspace');
  const resizer = $('pane-resizer');
  if (!workspace || !resizer) return;

  const STORAGE_KEY = 'attacker_history_height_pct';
  const DEFAULT_PCT = 42;
  const MIN_TOP_PX = 110;
  const MIN_BOTTOM_PX = 140;
  const RESIZER_PX = 5;

  function applyPct(pct, save = false) {
    const clamped = Math.max(12, Math.min(82, Number(pct) || DEFAULT_PCT));
    workspace.style.setProperty('--history-h', `${clamped.toFixed(2)}%`);
    if (save) {
      try { localStorage.setItem(STORAGE_KEY, clamped.toFixed(2)); } catch {}
    }
  }

  function applyPx(topPx, save = false) {
    const rect = workspace.getBoundingClientRect();
    if (!rect.height) return;
    const maxTop = Math.max(MIN_TOP_PX, rect.height - MIN_BOTTOM_PX - RESIZER_PX);
    const clampedPx = Math.max(MIN_TOP_PX, Math.min(maxTop, topPx));
    applyPct((clampedPx / rect.height) * 100, save);
  }

  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved) applyPct(parseFloat(saved), false);
  } catch {}

  let dragging = false;
  let lastTopPx = null;

  resizer.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    dragging = true;
    lastTopPx = null;
    resizer.classList.add('is-dragging');
    document.body.classList.add('is-resizing-split');
    resizer.setPointerCapture(e.pointerId);
    e.preventDefault();
  });

  resizer.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    const rect = workspace.getBoundingClientRect();
    lastTopPx = e.clientY - rect.top;
    applyPx(lastTopPx, false);
  });

  function stopDrag(e) {
    if (!dragging) return;
    dragging = false;
    resizer.classList.remove('is-dragging');
    document.body.classList.remove('is-resizing-split');
    try { resizer.releasePointerCapture(e.pointerId); } catch {}
    if (lastTopPx !== null) applyPx(lastTopPx, true);
  }

  resizer.addEventListener('pointerup', stopDrag);
  resizer.addEventListener('pointercancel', stopDrag);

  resizer.addEventListener('dblclick', () => {
    applyPct(DEFAULT_PCT, true);
  });

  resizer.addEventListener('keydown', (e) => {
    const rect = workspace.getBoundingClientRect();
    const curPx = resizer.getBoundingClientRect().top - rect.top;
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      applyPx(curPx - 24, true);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      applyPx(curPx + 24, true);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      applyPct(DEFAULT_PCT, true);
    }
  });
})();

/* ── PRESETS & CONTROLLER ACTIONS ────────────────────────────────────────── */
document.querySelectorAll('[data-preset]').forEach(btn => {
  btn.addEventListener('click', () => {
    const preset = PRESETS[btn.dataset.preset];
    if (!preset) return;
    $('mix-mode').value = preset.mode;
    $('mix-duration').value = preset.duration_sec;
    $('mix-phase').value = preset.phase_duration_sec;
    $('mix-gap').value = preset.switch_gap_ms;
    $('mix-rounds').value = preset.rounds;
    renderMixScenarioCards(mixDefinitions.length ? mixDefinitions : DEFAULT_MIX_SCENARIOS, new Set(preset.scenarios));
    notice(`Đã chọn preset: ${btn.textContent}`);
  });
});

$('connect').onclick = async () => {
  try {
    const [scData, mixData, edgeData] = await Promise.all([
      api('scenarios'),
      api('mix/scenarios'),
      api('edge-cases').catch(() => null),
    ]);
    definitions = scData;
    mixDefinitions = mixData;
    edgeCatalog = Array.isArray(edgeData?.scenarios) ? edgeData.scenarios : [];
    const previousCase = $('scenario').value || 'MAIN';
    if (!selectedScenario || !getMainDefinition(selectedScenario)) {
      selectedScenario = definitions[0]?.id || 'S2';
    }
    populateCaseOptions(previousCase);
    renderMixScenarioCards(mixDefinitions);
    renderParameters();
    notice(edgeData ? '' : 'Connected (không tải được edge cases từ God-View).');
    await update();
  } catch (error) {
    setConnectionBadge(false);
    notice(error);
  }
};

$('scenario').onchange = renderParameters;

$('preflight').onclick = async () => {
  try {
    const data = await api('preflight');
    notice(JSON.stringify(data));
    $('result').textContent = JSON.stringify(data, null, 2);
    switchTab('data-console-tab', 'data-console-pane', 'result');
  } catch (error) { notice(error); }
};

$('start').onclick = async () => {
  busy = true; buttons();
  try {
    const caseVal = $('scenario').value || 'MAIN';
    if (caseVal !== 'MAIN') {
      lastViewMode = 'edge';
      notice(`Đang chạy Edge Case ${caseVal} qua God-View…`);
      const res = await api('edge-cases/run', 'POST', { case_id: caseVal }, 25000);
      if (Array.isArray(res?.catalog?.scenarios)) {
        edgeCatalog = res.catalog.scenarios;
      }
      const item = Array.isArray(res?.results) ? res.results[0] : null;
      $('run-id').textContent = caseVal;
      $('run-id').title = `Edge Case ${caseVal}`;
      const statusText = item?.status === 'PASS' ? 'COMPLETED' : 'FAILED';
      $('state').textContent = item?.status || statusText;
      applyBadgeClass($('state'), statusText);
      $('result').textContent = JSON.stringify(item || res, null, 2);
      const stepEvents = (item?.steps || []).map(step => ({
        timestamp: step.timestamp || new Date().toISOString(),
        payload: { case_id: caseVal, step: step.step || step.label, status: step.status, detail: step.detail },
      }));
      renderEvents(stepEvents);
      populateCaseOptions(caseVal);
      renderParameters();
      switchTab('data-console-tab', 'data-console-pane', 'events');
      notice(`Edge Case ${caseVal}: ${item?.status || 'DONE'}${item?.summary ? ' · ' + item.summary : ''}`);
      return;
    }

    if (!definitions.some(s => s.id === selectedScenario)) {
      notice(`${selectedScenario} là kịch bản L7 — hãy chạy main case ở tab Mix hoặc chọn [EDGE] phía trên.`);
      return;
    }

    lastViewMode = 'run';
    const parameters = {};
    document.querySelectorAll('[data-parameter]').forEach(input => { parameters[input.dataset.parameter] = Number(input.value); });
    const run = await api('runs', 'POST', { scenario: selectedScenario, parameters });
    selected = run.run_id; requested = run.run_id;
    notice('Đã nhận yêu cầu; đang chờ worker.');
    switchTab('data-console-tab', 'data-console-pane', 'events');
    await update();
  } catch (error) { notice(error); }
  finally { busy = false; buttons(); }
};

$('stop').onclick = async () => {
  if (!active) return;
  try { await api(`runs/${active.run_id}/stop`, 'POST', {}); notice('Đã gửi yêu cầu dừng; chờ xác nhận kết thúc và dọn dẹp.'); await update(); }
  catch (error) { notice(error); }
};

$('mix-start').onclick = async () => {
  busy = true; buttons();
  try {
    const scenarios = [...document.querySelectorAll('input[data-mix-scenario]:checked')].map(el => el.value);
    if (scenarios.length === 0) throw new Error('Hãy chọn ít nhất 1 kịch bản trong Mix Controller.');
    const body = {
      mode: $('mix-mode').value,
      scenarios,
      duration_sec: Number($('mix-duration').value),
      phase_duration_sec: Number($('mix-phase').value),
      switch_gap_ms: Number($('mix-gap').value),
      rounds: Number($('mix-rounds').value),
      parameters: {},
    };
    const status = await api('mix/start', 'POST', body);
    mixStatus = status;
    notice(`Đã khởi chạy chiến dịch Mix (${status.mode}): ${status.scenarios.join(', ')}`);
    switchTab('data-history-tab', 'data-history-pane', 'mix');
    await update();
  } catch (error) { notice(error); }
  finally { busy = false; buttons(); }
};

$('mix-stop').onclick = async () => {
  try {
    await api('mix/stop', 'POST', {});
    notice('Đã gửi yêu cầu dừng chiến dịch Mix; đang chờ các tiến trình con kết thúc sạch.');
    await update();
  } catch (error) { notice(error); }
};

$('stop-all').onclick = async () => {
  try {
    await api('/api/runs/stop-all', 'POST', {});
    notice('Đã gửi lệnh Stop All cho toàn bộ phiên đơn lẻ & chiến dịch Mix.');
    await update();
  } catch (error) { notice(error); }
};

async function poll() { if (connected) await update(); setTimeout(poll, 1000); }
void poll();
