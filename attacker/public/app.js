const $ = id => document.getElementById(id);
let selected = null, currentScenarioId = 'S1', definitions = [], connected = false, busy = false, active = null, requested = null;
let logAutoScroll = true;
let lootContextMode = 'run';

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

const TARGET_FILE_SUGGESTIONS = [
  'rd-confidential-hardware-blueprint.pdf',
  'sample_report.txt',
  'arduino-uno-r4-datasheet.pdf',
  'esp32-technical-reference.pdf',
  'hc-sr04-ultrasonic-pinout.pdf',
  'lm2596-buck-schematic.pdf',
];

const DEFAULT_SCENARIOS = [
  { id: 'S1', layer: 'L2', name: 'SSH tới máy server', description: 'Kết nối SSH thật tới Target Server, đọc file theo tên hoặc đường dẫn tùy chọn qua SFTP và giữ phiên.', defaults: { hold_sec: 5, target_file: 'rd-confidential-hardware-blueprint.pdf' } },
  { id: 'S2', layer: 'L1', name: 'ARP Spoofing (L2 MitM)', description: 'ARP hai chiều giữa Target và Client, khôi phục ánh xạ từng phía khi kết thúc hoặc dừng.', defaults: { duration_sec: 8, interval_sec: 2, observe: 1 } },
  { id: 'S3', layer: 'L3', name: 'DDoS tầng ứng dụng (L7)', description: 'Bắn đồng thời nhiều luồng HTTP nặng (GET /api/reports/analytics) kiểm chứng Khiên L3 Rate Limit & Auto-Block.', defaults: { concurrency: 6, duration_sec: 8, interval_ms: 200, iterations: 80000 } },
];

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
}

function updateLootTabVisibility(scenarioId) {
  const hide = scenarioId === 'S3';
  const lootBtn = document.querySelector('[data-console-tab="loot"]');
  const lootPane = $('loot-pane');
  if (lootBtn) lootBtn.hidden = hide;
  if (hide && (lootBtn?.classList.contains('is-active') || lootPane?.classList.contains('is-active'))) {
    switchTab('data-console-tab', 'data-console-pane', 'events');
  }
}

function selectScenario(scenarioId) {
  const activeDefs = definitions.length ? definitions : DEFAULT_SCENARIOS;
  const definition = activeDefs.find(s => s.id === scenarioId) || activeDefs[0];
  if (!definition) return;
  currentScenarioId = definition.id;
  lootContextMode = definition.id === 'S3' ? 'scenario' : 'run';
  if ($('active-scenario-code')) $('active-scenario-code').textContent = definition.id;
  if ($('active-scenario-name')) $('active-scenario-name').textContent = definition.name;
  if ($('active-scenario-layer')) $('active-scenario-layer').textContent = definition.layer || '';
  updateLootTabVisibility(definition.id);
  renderParameters();
}

function populateTargetFileSuggestions(extraFiles = []) {
  const list = $('target-file-suggestions');
  if (!list) return;
  const merged = [...new Set([...TARGET_FILE_SUGGESTIONS, ...extraFiles])];
  list.replaceChildren();
  for (const name of merged) {
    const opt = document.createElement('option');
    opt.value = name;
    list.append(opt);
  }
}

function renderParameters() {
  const val = currentScenarioId;
  const activeDefs = definitions.length ? definitions : DEFAULT_SCENARIOS;
  const definition = activeDefs.find(s => s.id === val);
  $('description').textContent = definition?.description || 'Chọn kịch bản từ thanh SCENARIOS bên trái.';
  $('parameters').replaceChildren();
  populateTargetFileSuggestions();
  for (const [name, value] of Object.entries(definition?.defaults || {})) {
    const label = document.createElement('label');
    label.textContent = name;
    const input = document.createElement('input');
    if (typeof value === 'string') {
      label.className = 'param-wide';
      input.type = 'text';
      input.value = value;
      input.dataset.paramType = 'string';
      input.spellcheck = false;
      input.autocomplete = 'off';
      if (name === 'target_file') {
        input.setAttribute('list', 'target-file-suggestions');
        input.placeholder = 'Tên file trong data/public hoặc đường dẫn đầy đủ (vd: /app/package.json, ~/test.txt)';
      }
    } else {
      input.type = 'number';
      input.dataset.paramType = 'number';
      input.step = name === 'interval_ms' ? '50' : name === 'iterations' ? '10000' : '1';
      input.min = name === 'interval_ms'
        ? '50'
        : name === 'iterations'
          ? '10000'
          : (name === 'observe' || (val === 'S1' && name === 'hold_sec')) ? '0' : '1';
      input.value = value;
    }
    input.dataset.parameter = name;
    label.append(input);
    $('parameters').append(label);
  }
  if (val === 'S1') {
    const bdLabel = document.createElement('label');
    bdLabel.className = 'param-wide';
    bdLabel.style.flexDirection = 'row';
    bdLabel.style.alignItems = 'center';
    bdLabel.style.gap = '6px';
    bdLabel.style.cursor = 'pointer';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.id = 's1-plant-backdoor';
    chk.style.width = 'auto';
    const txt = document.createElement('span');
    txt.textContent = 'Cài Backdoor demo (chèn SSH key lạ + mở cổng :4444 để test QUÉT BACKDOOR)';
    bdLabel.append(chk, txt);
    $('parameters').append(bdLabel);
  }
  if (val) syncSidebarScenario(val);
}

function applyBadgeClass(el, state) {
  el.className = 'badge';
  if (state === 'RUNNING' || state === 'STARTING') el.classList.add('running');
  else if (state === 'COMPLETED') el.classList.add('completed');
  else if (state === 'STOPPING') el.classList.add('stopping');
  else if (state === 'FAILED') el.classList.add('failed');
  else if (state === 'STOPPED') el.classList.add('stopped');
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
  }
  return run.state === 'RUNNING' ? 'In progress…' : '—';
}

function classifyLogLine(payload) {
  const data = payload && typeof payload === 'object' ? payload : {};
  const normalize = value => typeof value === 'string' ? value.toUpperCase() : '';
  const state = normalize(data.state);
  const type = normalize(data.type);
  const outcome = normalize(data.outcome || data.result?.outcome);

  // Use event fields, so counters such as blocked=0 and errors=0 do not set the label.
  if (state === 'FAILED' || type === 'ERROR' || data.error || ['ERROR', 'FAILED', 'TIMEOUT'].includes(outcome)) return ['is-error', 'ERROR'];
  // A lifecycle event describes completion separately from the result event's outcome.
  if (state === 'COMPLETED') return ['is-ok', 'COMPLETED'];
  if (state === 'STOPPED' || state === 'STOPPING') return ['is-sent', state];
  if (['BLOCKED', 'DROPPED', 'RATE_LIMITED', 'IP_BANNED'].includes(outcome)) return ['is-blocked', 'BLOCKED'];
  if (outcome === 'OBSERVED' || outcome === 'INCONCLUSIVE') return ['is-sent', outcome];
  if (outcome === 'ALLOWED') return ['is-ok', 'ALLOWED'];
  const stage = normalize(data.stage).replace(/^\d+_/, '');
  if (['SSH_CONNECTED', 'FILE_EXTRACTED', 'ARP_REPLY', 'ARP_PACKET'].includes(stage)) return ['is-exploited', 'ACTIVE'];
  return ['is-sent', 'SENT'];
}

function renderEvents(events, runId = '') {
  const el = $('events');
  if (!el) return;
  const list = Array.isArray(events) ? events : [];
  const offset = Math.min(list.length, clearedEventsOffsetByRun.get(runId) || 0);
  const visible = offset > 0 ? list.slice(offset) : list;
  const last = visible.length > 0 ? visible[visible.length - 1] : null;
  const key = `${runId}:${offset}:${visible.length}:${last?.timestamp || ''}:${last?.id ?? ''}`;
  lastSeenEventCount = list.length;
  lastRenderedEventsRunId = runId;
  if (key === lastRenderedEventsKey) return;

  const isSameRunAppend =
    runId === lastRenderedEventsAppliedRunId &&
    offset === lastRenderedEventsOffset &&
    lastRenderedVisibleCount > 0 &&
    visible.length > lastRenderedVisibleCount &&
    el.childElementCount === lastRenderedVisibleCount;

  lastRenderedEventsKey = key;
  lastRenderedEventsAppliedRunId = runId;
  lastRenderedEventsOffset = offset;

  if (visible.length === 0) {
    lastRenderedVisibleCount = 0;
    el.replaceChildren();
    el.textContent = offset > 0
      ? 'Console cleared. Waiting for new events…'
      : 'No events recorded for this run yet.';
    return;
  }

  const startIdx = isSameRunAppend ? lastRenderedVisibleCount : 0;
  if (!isSameRunAppend) el.replaceChildren();

  const frag = document.createDocumentFragment();
  for (let i = startIdx; i < visible.length; i++) {
    const e = visible[i];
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
    body.textContent = formatEventSummary(e.payload);

    line.append(ts, badge, body);
    frag.append(line);
  }
  el.append(frag);
  lastRenderedVisibleCount = visible.length;

  if (logAutoScroll && el.classList.contains('is-active')) {
    scrollLogToBottom();
  }
}

function formatEventSummary(payload) {
  const p = payload && typeof payload === 'object' ? payload : {};
  const state = typeof p.state === 'string' ? p.state.toUpperCase() : '';
  const type = typeof p.type === 'string' ? p.type.toUpperCase() : '';
  const stage = typeof p.stage === 'string' ? p.stage : '';
  const m = p.measurements && typeof p.measurements === 'object' ? p.measurements : {};

  if (state) {
    const out = { state };
    if (p.error) out.error = p.error;
    if (p.result?.outcome) out.outcome = p.result.outcome;
    if (p.result?.summary) out.summary = p.result.summary;
    return JSON.stringify(out);
  }

  if (type === 'READY') return JSON.stringify({ ready: stage || p.scenario || true });
  if (type === 'ERROR') return JSON.stringify({ error: p.message || p.error || 'Unknown error' });
  if (type === 'RESULT') {
    const out = {};
    if (p.result?.outcome) out.outcome = p.result.outcome;
    if (p.result?.summary) out.summary = p.result.summary;
    return JSON.stringify(out);
  }

  if (stage === '1_SSH_BANNER') return JSON.stringify({ stage: 'SSH_BANNER', banner: m.ssh_banner });
  if (stage === '2_SSH_CONNECTED') {
    return JSON.stringify({
      stage: 'SSH_CONNECTED',
      ...(m.hostname ? { hostname: m.hostname } : {}),
      ...(m.auth_method ? { auth: m.auth_method } : {}),
      ...(m.uid != null ? { uid: m.uid } : {}),
    });
  }
  if (stage === '3_FILE_EXTRACTED') {
    return JSON.stringify({
      stage: 'FILE_EXTRACTED',
      file: m.filename,
      size_bytes: m.size_bytes,
      ...(m.remote_path ? { path: m.remote_path } : {}),
    });
  }
  if (stage === '3B_BACKDOOR_PLANTED') {
    return JSON.stringify({
      stage: 'BACKDOOR_PLANTED',
      key_comment: m.backdoor_comment,
      port: m.backdoor_port,
    });
  }
  if (stage === '4_SESSION_HOLD') return JSON.stringify({ stage: 'SESSION_HOLD', hold_sec: m.hold_sec });

  if (stage === 'ARP_BASELINE') {
    return JSON.stringify({
      stage: 'ARP_START',
      iface: m.interface,
      target: m.target_ip,
      client: m.client_ip,
    });
  }
  if (stage === 'ARP_REPLY_SENT') {
    return JSON.stringify({
      stage: 'ARP_SENT',
      arp_sent: m.send_calls_succeeded ?? 0,
      http_captured: m.captured_packet_total ?? 0,
    });
  }
  if (stage === 'ARP_PACKET_CAPTURED') {
    return JSON.stringify({
      stage: 'HTTP_CAPTURED',
      new: Array.isArray(p.packets) ? p.packets.length : 0,
      total: p.total_captured ?? 0,
    });
  }

  if (p.attempt != null || p.status != null) {
    const out = {};
    if (p.attempt != null) out.attempt = p.attempt;
    if (p.status != null) out.status = p.status;
    if (p.latency_ms != null) out.latency_ms = p.latency_ms;
    if (p.outcome) out.outcome = p.outcome;
    if (p.rule_id) out.rule_id = p.rule_id;
    if (p.detail && p.outcome !== 'ALLOWED') out.detail = p.detail;
    return JSON.stringify(out);
  }

  const { run_id: _r, type: _t, ...rest } = p;
  return JSON.stringify(rest);
}

function formatRunSummary(run) {
  if (!run) return 'No run selected yet.';
  const res = run.result && typeof run.result === 'object' ? run.result : {};
  const m = res.measurements && typeof res.measurements === 'object' ? res.measurements : {};

  const out = {
    scenario: run.scenario,
    state: run.state,
    ...(res.outcome ? { outcome: res.outcome } : {}),
    duration: formatDuration(run),
    ...(run.parameters && Object.keys(run.parameters).length ? { parameters: run.parameters } : {}),
    ...(res.summary ? { summary: res.summary } : {}),
    ...(run.error ? { error: run.error } : {}),
  };

  if (run.scenario === 'S1') {
    const file = m.captured_file;
    if (file && typeof file === 'object') {
      out.captured_file = {
        filename: file.filename,
        remote_path: file.remote_path,
        size_bytes: file.size_bytes,
      };
    } else if (m.authentication) {
      out.authentication = m.authentication;
    }
  } else if (run.scenario === 'S2' && Object.keys(m).length > 0) {
    out.stats = {
      ...(m.interface ? { interface: m.interface } : {}),
      ...(m.target_ip ? { target_ip: m.target_ip } : {}),
      ...(m.client_ip ? { client_ip: m.client_ip } : {}),
      ...(m.send_calls_succeeded != null ? { arp_sent: m.send_calls_succeeded } : {}),
      ...(m.restore_send_calls_succeeded != null ? { arp_restored: m.restore_send_calls_succeeded } : {}),
      ...(m.captured_packet_total != null ? { http_captured: m.captured_packet_total } : {}),
      ...(m.forwarding_path_verified != null ? { forwarding_verified: m.forwarding_path_verified } : {}),
    };
  } else if (run.scenario === 'S3' && m.sent != null) {
    const blocked = (Number(m.blocked_4xx) || 0) + (Number(m.rate_limited_429) || 0) + (Number(m.ip_banned_403) || 0);
    out.stats = {
      sent: m.sent,
      rps: m.rps,
      allowed: m.allowed ?? 0,
      blocked,
      ...(Number(m.rate_limited_429) > 0 ? { rate_limited_429: m.rate_limited_429 } : {}),
      ...(Number(m.ip_banned_403) > 0 ? { ip_banned_403: m.ip_banned_403 } : {}),
      ...(Number(m.errors) > 0 ? { errors: m.errors } : {}),
      avg_latency_ms: m.avg_latency_ms,
      max_latency_ms: m.max_latency_ms,
    };
  }

  return JSON.stringify(out, null, 2);
}

let lastRenderedEventsKey = '';
let lastRenderedEventsRunId = '';
let lastRenderedEventsAppliedRunId = '';
let lastRenderedEventsOffset = 0;
let lastRenderedVisibleCount = 0;
let lastSeenEventCount = 0;
const clearedEventsOffsetByRun = new Map();
let programmaticConsoleScroll = false;

function scrollLogToBottom() {
  const wrap = $('console-scroll');
  if (!wrap) return;
  programmaticConsoleScroll = true;
  wrap.scrollTop = wrap.scrollHeight;
  requestAnimationFrame(() => { programmaticConsoleScroll = false; });
}

function setLogAutoScroll(enabled) {
  logAutoScroll = Boolean(enabled);
  const btn = $('btn-log-autoscroll');
  if (!btn) return;
  btn.classList.toggle('btn-active', logAutoScroll);
  btn.innerHTML = uiIcon(logAutoScroll ? 'arrow-down-to-line' : 'pause', 12);
  btn.title = logAutoScroll ? 'Auto-scroll ON (click to pause)' : 'Auto-scroll PAUSED (click to resume)';
}

let lastRenderedLootKey = '';
let selectedPacketRunId = null;
let selectedPacketSeq = null;
let s2LootView = null;

function tokenizePacketQuery(rawQuery) {
  const query = String(rawQuery || '').trim();
  if (!query) return [];
  const tokens = [];
  const re = /([-!]?)(?:([a-zA-Z]+):)?(?:"([^"]*)"|'([^']*)'|(\S+))/g;
  let match;
  while ((match = re.exec(query)) !== null) {
    const value = (match[3] ?? match[4] ?? match[5] ?? '').trim().toLowerCase();
    if (!value) continue;
    tokens.push({
      negate: Boolean(match[1]),
      key: (match[2] || '').toLowerCase(),
      value,
    });
  }
  return tokens;
}

function matchesPacketSearch(pkt, rawQuery) {
  const tokens = tokenizePacketQuery(rawQuery);
  if (tokens.length === 0) return true;

  const info = String(pkt?.info || '');
  const infoLower = info.toLowerCase();
  const previewLower = String(pkt?.preview || '').toLowerCase();
  const srcLower = String(pkt?.src || '').toLowerCase();
  const dstLower = String(pkt?.dst || '').toLowerCase();
  const dirLower = String(pkt?.direction || '').toLowerCase();
  const protoLower = String(pkt?.proto || '').toLowerCase();
  const seqStr = String(pkt?.seq ?? '');
  const infoParts = infoLower.split(/\s+/);
  const isResponse = infoLower.startsWith('http/');
  const method = isResponse ? '' : (infoParts[0] || '');
  const status = isResponse ? (infoParts[1] || '') : '';
  const reqPath = isResponse ? '' : (infoParts[1] || '');
  const srcPort = srcLower.includes(':') ? srcLower.slice(srcLower.lastIndexOf(':') + 1) : '';
  const dstPort = dstLower.includes(':') ? dstLower.slice(dstLower.lastIndexOf(':') + 1) : '';
  const haystack = `#${seqStr} ${protoLower} ${dirLower} ${srcLower} ${dstLower} ${infoLower} ${previewLower}`;

  for (const { negate, key, value } of tokens) {
    let hit = false;
    if (!key) {
      hit = haystack.includes(value);
    } else if (key === 'method' || key === 'm') {
      hit = method === value || method.startsWith(value);
    } else if (key === 'status' || key === 'code') {
      hit = status.startsWith(value);
    } else if (key === 'dir' || key === 'direction') {
      if (['req', 'request', 'client', 'in', 'c2s'].includes(value)) {
        hit = dirLower.startsWith('client->') || (!dirLower && !isResponse);
      } else if (['res', 'resp', 'response', 'server', 'target', 'out', 's2c'].includes(value)) {
        hit = dirLower.startsWith('target->') || (!dirLower && isResponse);
      } else {
        hit = dirLower.includes(value);
      }
    } else if (key === 'src') {
      hit = srcLower.includes(value);
    } else if (key === 'dst') {
      hit = dstLower.includes(value);
    } else if (key === 'port') {
      hit = srcPort === value || dstPort === value;
    } else if (key === 'path' || key === 'url') {
      hit = (reqPath || infoLower).includes(value);
    } else if (key === 'body' || key === 'payload') {
      hit = previewLower.includes(value);
    } else if (key === 'seq') {
      hit = seqStr === value.replace(/^#/, '');
    } else {
      hit = haystack.includes(`${key}:${value}`);
    }
    if (negate ? hit : !hit) return false;
  }
  return true;
}

function collectS2Packets(run, events) {
  const bySeq = new Map();
  const measurements = run?.result?.measurements || {};
  let baseline = measurements;

  const acceptHttp = (pkt) =>
    Boolean(pkt && typeof pkt === 'object' && pkt.seq != null && String(pkt.proto || '').toUpperCase() === 'HTTP');

  if (Array.isArray(events)) {
    for (const ev of events) {
      const p = ev?.payload;
      if (!p || typeof p !== 'object') continue;
      if (p.stage === 'ARP_BASELINE' && p.measurements && typeof p.measurements === 'object') {
        baseline = { ...p.measurements, ...measurements };
      }
      if (p.stage === 'ARP_PACKET_CAPTURED' && Array.isArray(p.packets)) {
        for (const pkt of p.packets) {
          if (acceptHttp(pkt)) {
            bySeq.set(pkt.seq, pkt);
          }
        }
      }
    }
  }

  if (Array.isArray(measurements.captured_packets)) {
    for (const pkt of measurements.captured_packets) {
      if (acceptHttp(pkt)) {
        bySeq.set(pkt.seq, pkt);
      }
    }
  }

  const packets = [...bySeq.values()].sort((a, b) => Number(a.seq) - Number(b.seq));
  return { packets, total: packets.length, truncated: false, meta: baseline };
}

let modalPacketRunId = null;
let modalPacketSeq = null;
let modalPacketSig = '';

function formatPacketPayload(pkt) {
  if (!pkt?.preview) {
    return pkt?.info || 'Gói tin không có raw payload (chỉ gồm header TCP/ICMP).';
  }
  const raw = String(pkt.preview);
  const sepIdx = raw.indexOf('\r\n\r\n');
  const sepLen = sepIdx >= 0 ? 4 : 2;
  const splitAt = sepIdx >= 0 ? sepIdx : raw.indexOf('\n\n');
  if (splitAt < 0) return raw;
  const headers = raw.slice(0, splitAt);
  const body = raw.slice(splitAt + sepLen).trim();
  if (!body || (body[0] !== '{' && body[0] !== '[')) return raw;
  try {
    return `${headers}\n\n${JSON.stringify(JSON.parse(body), null, 2)}`;
  } catch {
    return raw;
  }
}

function isPacketModalOpen() {
  const modal = $('pkt-modal');
  return Boolean(modal && !modal.classList.contains('hidden'));
}

function openPacketModal(runId, pkt, { resetScroll = true } = {}) {
  const modal = $('pkt-modal');
  const metaEl = $('pkt-modal-meta');
  const bodyEl = $('pkt-modal-body');
  const preEl = $('pkt-modal-pre');
  if (!modal || !metaEl || !bodyEl || !preEl || !pkt) return;
  const sig = `${runId}:${pkt.seq}:${pkt.length}:${pkt.preview || ''}`;
  const samePkt = modalPacketRunId === runId && modalPacketSeq === pkt.seq;
  modal.classList.remove('hidden');
  if (samePkt && modalPacketSig === sig) return;
  const prevScrollTop = bodyEl.scrollTop;
  modalPacketRunId = runId;
  modalPacketSeq = pkt.seq;
  modalPacketSig = sig;
  metaEl.textContent = `#${pkt.seq} · ${pkt.src} → ${pkt.dst} · ${pkt.length}B`;
  preEl.textContent = formatPacketPayload(pkt);
  bodyEl.scrollTop = (!resetScroll && samePkt) ? prevScrollTop : 0;
}

function closePacketModal() {
  const modal = $('pkt-modal');
  if (modal) modal.classList.add('hidden');
  modalPacketRunId = null;
  modalPacketSeq = null;
  modalPacketSig = '';
}

function createS2PacketRow(pkt, onSelect) {
  const tr = document.createElement('tr');
  tr.dataset.seq = String(pkt.seq);

  const tdSeq = document.createElement('td');
  tdSeq.textContent = String(pkt.seq);

  const tdTime = document.createElement('td');
  tdTime.textContent = formatTime(pkt.ts);

  const tdEndpoints = document.createElement('td');
  tdEndpoints.textContent = `${pkt.src} → ${pkt.dst}`;
  tdEndpoints.title = tdEndpoints.textContent;

  const tdLen = document.createElement('td');
  tdLen.textContent = `${pkt.length}B`;

  const tdInfo = document.createElement('td');
  tdInfo.className = 'pkt-info-cell';
  const infoSpan = document.createElement('span');
  infoSpan.textContent = String(pkt.info || '');
  infoSpan.title = String(pkt.info || '');
  tdInfo.append(infoSpan);

  const dataChip = document.createElement('span');
  dataChip.className = 'pkt-data-chip';
  dataChip.textContent = 'DATA';
  dataChip.hidden = !pkt.preview;
  tdInfo.append(dataChip);

  tr.append(tdSeq, tdTime, tdEndpoints, tdLen, tdInfo);
  tr.onclick = () => onSelect(pkt.seq);
  return { tr, tdLen, infoSpan, dataChip };
}

function mountS2PacketLoot(container, run) {
  const card = document.createElement('div');
  card.className = 'cf-card';

  const head = document.createElement('div');
  head.className = 'cf-head';

  const titleWrap = document.createElement('div');
  titleWrap.className = 'cf-title-row';

  const tag = document.createElement('span');
  tag.className = 'cf-pill is-arp';
  tag.textContent = 'ARP · HTTP';

  const nameEl = document.createElement('span');
  nameEl.className = 'cf-filename';
  titleWrap.append(tag, nameEl);

  const actions = document.createElement('div');
  actions.className = 'cf-actions';

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'btn btn-xs';
  copyBtn.textContent = 'Copy JSON';

  const dlBtn = document.createElement('button');
  dlBtn.type = 'button';
  dlBtn.className = 'btn btn-xs btn-amber';
  dlBtn.textContent = 'Download';

  actions.append(copyBtn, dlBtn);
  head.append(titleWrap, actions);

  const metaGrid = document.createElement('div');
  metaGrid.className = 'cf-meta-grid';
  const makeMetaRow = (label) => {
    const row = document.createElement('div');
    row.className = 'cf-meta-row';
    const k = document.createElement('span');
    k.className = 'cf-meta-key';
    k.textContent = label;
    const v = document.createElement('span');
    v.className = 'cf-meta-val';
    v.textContent = '—';
    row.append(k, v);
    metaGrid.append(row);
    return v;
  };
  const ifaceValEl = makeMetaRow('INTERFACE');
  const pairValEl = makeMetaRow('ENDPOINTS');
  const fwdValEl = makeMetaRow('FORWARDING');

  const searchBar = document.createElement('div');
  searchBar.className = 'pkt-search-bar';
  searchBar.title = 'Smart search: nhập từ khóa tự do hoặc kết hợp method:post, status:200, dir:req|res, src:, dst:, port:, path:, body:, -từ_loại_trừ';

  const searchIcon = document.createElement('span');
  searchIcon.className = 'pkt-search-icon';
  searchIcon.setAttribute('aria-hidden', 'true');
  searchIcon.innerHTML = '<svg class="caido-svg" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>';

  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.className = 'pkt-search-input';
  searchInput.placeholder = 'Smart search: login, dir:req, method:post, status:200, -telemetry…';
  searchInput.spellcheck = false;
  searchInput.autocomplete = 'off';
  searchInput.setAttribute('aria-label', 'Smart search HTTP packets');

  const searchCountEl = document.createElement('span');
  searchCountEl.className = 'pkt-search-count';

  const searchClearBtn = document.createElement('button');
  searchClearBtn.type = 'button';
  searchClearBtn.className = 'pkt-search-clear';
  searchClearBtn.textContent = '×';
  searchClearBtn.title = 'Xóa bộ lọc';
  searchClearBtn.hidden = true;

  searchBar.append(searchIcon, searchInput, searchCountEl, searchClearBtn);

  const tableWrap = document.createElement('div');
  tableWrap.className = 'pkt-table-wrap';

  const table = document.createElement('table');
  table.className = 'pkt-table';
  table.innerHTML = '<thead><tr><th style="width:36px">#</th><th style="width:66px">TIME</th><th style="width:210px">SRC → DST</th><th style="width:54px">LEN</th><th>INFO</th></tr></thead>';
  const tbody = document.createElement('tbody');
  const emptyRow = document.createElement('tr');
  emptyRow.className = 'pkt-empty-row';
  emptyRow.hidden = true;
  emptyRow.innerHTML = '<td colspan="5">Không có gói HTTP nào khớp bộ lọc.</td>';
  tbody.append(emptyRow);
  table.append(tbody);
  tableWrap.append(table);

  card.append(head, metaGrid, searchBar, tableWrap);
  container.replaceChildren(card);

  const view = {
    runId: run.run_id,
    run,
    meta: {},
    packets: [],
    query: '',
    rowsBySeq: new Map(),
    pktsBySeq: new Map(),
    card,
    nameEl,
    ifaceValEl,
    pairValEl,
    fwdValEl,
    searchInput,
    searchCountEl,
    searchClearBtn,
    tableWrap,
    tbody,
    emptyRow,
  };

  const getExportPackets = () => (view.query
    ? view.packets.filter(pkt => matchesPacketSearch(pkt, view.query))
    : view.packets);

  copyBtn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(getExportPackets(), null, 2));
      copyBtn.textContent = 'Copied';
      setTimeout(() => { copyBtn.textContent = 'Copy JSON'; }, 1200);
    } catch {
      notice('Không thể copy vào clipboard.');
    }
  };

  dlBtn.onclick = () => {
    const exported = getExportPackets();
    const blob = new Blob([JSON.stringify({
      run_id: view.run.run_id,
      scenario: view.run.scenario,
      interface: view.meta.interface || null,
      target_ip: view.meta.target_ip || null,
      client_ip: view.meta.client_ip || null,
      filter: view.query || null,
      total_captured: exported.length,
      packets: exported,
    }, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `s2-packets-${view.run.run_id.slice(0, 8)}.json`;
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const applyFilter = () => {
    let matchedCount = 0;
    for (const pkt of view.packets) {
      const row = view.rowsBySeq.get(pkt.seq);
      if (!row) continue;
      const visible = matchesPacketSearch(pkt, view.query);
      row.tr.hidden = !visible;
      if (visible) matchedCount++;
    }
    view.emptyRow.hidden = matchedCount > 0;
    view.searchClearBtn.hidden = !view.query;
    view.searchCountEl.textContent = view.query ? `${matchedCount}/${view.packets.length}` : '';
    view.nameEl.textContent = view.query
      ? `${matchedCount}/${view.packets.length} gói HTTP khớp bộ lọc`
      : `${view.packets.length} gói HTTP đọc được qua Attacker`;

    syncSelectedRowHighlight();
    if (isPacketModalOpen() && modalPacketRunId === view.runId && modalPacketSeq != null) {
      const activePkt = view.pktsBySeq.get(modalPacketSeq);
      if (activePkt) openPacketModal(view.runId, activePkt, { resetScroll: false });
    }
  };

  const syncSelectedRowHighlight = () => {
    for (const [seq, row] of view.rowsBySeq) {
      row.tr.classList.toggle('is-selected', seq === selectedPacketSeq);
    }
  };

  const selectPacket = (seq) => {
    selectedPacketSeq = seq;
    syncSelectedRowHighlight();
    const pkt = seq == null ? null : (view.pktsBySeq.get(seq) || null);
    if (pkt) openPacketModal(view.runId, pkt, { resetScroll: true });
  };

  view.applyFilter = applyFilter;
  view.selectPacket = selectPacket;

  searchInput.addEventListener('input', () => {
    view.query = searchInput.value.trim();
    applyFilter();
  });

  searchClearBtn.addEventListener('click', () => {
    searchInput.value = '';
    view.query = '';
    applyFilter();
    searchInput.focus();
  });

  return view;
}

function renderS2PacketLoot(container, run, s2Data) {
  const { packets, meta } = s2Data;
  const isNewRun = selectedPacketRunId !== run.run_id;
  if (isNewRun) {
    selectedPacketRunId = run.run_id;
    selectedPacketSeq = null;
  }

  if (!s2LootView || s2LootView.runId !== run.run_id || !container.contains(s2LootView.card)) {
    s2LootView = mountS2PacketLoot(container, run);
  }

  const view = s2LootView;
  view.run = run;
  view.meta = meta;
  view.packets = packets;
  view.ifaceValEl.textContent = String(meta.interface || '—');
  view.pairValEl.textContent = meta.target_ip && meta.client_ip ? `${meta.target_ip} ↔ ${meta.client_ip}` : '—';
  view.fwdValEl.textContent = meta.forwarding_path_verified
    ? 'VERIFIED · Đã thấy gói tin đi qua Attacker'
    : (run.state === 'RUNNING' ? 'OBSERVING · Đang lắng nghe...' : 'OBSERVED');

  for (const pkt of packets) {
    view.pktsBySeq.set(pkt.seq, pkt);
    const existing = view.rowsBySeq.get(pkt.seq);
    if (!existing) {
      const row = createS2PacketRow(pkt, seq => view.selectPacket(seq));
      view.rowsBySeq.set(pkt.seq, row);
      view.tbody.insertBefore(row.tr, view.emptyRow);
    } else {
      const lenText = `${pkt.length}B`;
      if (existing.tdLen.textContent !== lenText) existing.tdLen.textContent = lenText;
      const infoText = String(pkt.info || '');
      if (existing.infoSpan.textContent !== infoText) {
        existing.infoSpan.textContent = infoText;
        existing.infoSpan.title = infoText;
      }
      existing.dataChip.hidden = !pkt.preview;
    }
  }

  view.applyFilter();
}

function renderLoot(run, events = []) {
  const container = $('loot-pane');
  const badge = $('loot-badge');
  if (!container) return;

  const file = run?.result?.measurements?.captured_file;
  const hasFile = Boolean(file && typeof file === 'object' && typeof file.filename === 'string');
  const isS2 = run?.scenario === 'S2';
  const s2Data = isS2 ? collectS2Packets(run, events) : { packets: [], total: 0, truncated: false, meta: {} };
  const hasPackets = s2Data.packets.length > 0;

  if (badge) {
    if (hasFile) {
      badge.textContent = '1';
      badge.hidden = false;
    } else if (hasPackets) {
      badge.textContent = s2Data.truncated ? `${s2Data.packets.length}+` : String(s2Data.total);
      badge.hidden = false;
    } else {
      badge.hidden = true;
    }
  }

  const lastPkt = hasPackets ? s2Data.packets[s2Data.packets.length - 1] : null;
  const previewLenSum = hasPackets ? s2Data.packets.reduce((sum, p) => sum + String(p.preview || '').length, 0) : 0;
  const renderKey = hasFile
    ? `file:${run.run_id}:${file.filename}:${file.sha256 || ''}`
    : hasPackets
      ? `pkts:${run.run_id}:${run.state}:${s2Data.total}:${lastPkt?.seq || 0}:${previewLenSum}:${Boolean(s2Data.meta?.forwarding_path_verified)}`
      : `empty:${run?.run_id || ''}:${run?.scenario || ''}:${run?.state || ''}`;
  if (renderKey === lastRenderedLootKey) return;
  lastRenderedLootKey = renderKey;

  if (hasPackets) {
    renderS2PacketLoot(container, run, s2Data);
    return;
  }

  s2LootView = null;
  container.replaceChildren();

  if (!hasFile) {
    const empty = document.createElement('div');
    empty.className = 'cf-empty';
    if (!run) {
      empty.textContent = 'Chưa có dữ liệu thu được. Chạy S1 để trích xuất file qua SFTP hoặc chạy S2 (ARP Spoof) để xem các gói HTTP đi qua Attacker.';
    } else if (isS2 && ['STARTING', 'RUNNING'].includes(run.state)) {
      empty.textContent = 'Đang lắng nghe các gói HTTP đi qua Attacker (giữa Target và Client)… Hãy truy cập web/API giữa Target và Client để thấy gói HTTP tại đây.';
    } else if (isS2) {
      empty.textContent = `Lần chạy S2 (${run.state}) chưa bắt được gói HTTP nào giữa Target và Client (có thể Khiên L1 Static ARP đang chặn hoặc chưa có lưu lượng HTTP trong thời gian chạy).`;
    } else {
      empty.textContent = `Lần chạy ${run.scenario} (${run.state}) chưa có dữ liệu trích xuất.`;
    }
    container.append(empty);
    return;
  }

  if (Array.isArray(file.available_files) && file.available_files.length) {
    populateTargetFileSuggestions(file.available_files);
  }

  const card = document.createElement('div');
  card.className = 'cf-card';

  const head = document.createElement('div');
  head.className = 'cf-head';

  const titleWrap = document.createElement('div');
  titleWrap.className = 'cf-title-row';

  const tag = document.createElement('span');
  tag.className = 'cf-pill';
  tag.textContent = 'SFTP EXTRACTED';

  const nameEl = document.createElement('span');
  nameEl.className = 'cf-filename';
  nameEl.textContent = file.filename;

  titleWrap.append(tag, nameEl);

  const actions = document.createElement('div');
  actions.className = 'cf-actions';

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'btn btn-xs';
  copyBtn.textContent = 'Copy';
  copyBtn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(String(file.content || ''));
      copyBtn.textContent = 'Copied';
      setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1200);
    } catch {
      notice('Không thể copy vào clipboard.');
    }
  };

  const dlBtn = document.createElement('button');
  dlBtn.type = 'button';
  dlBtn.className = 'btn btn-xs btn-amber';
  dlBtn.textContent = 'Download';
  dlBtn.onclick = () => {
    const blob = new Blob([String(file.content || '')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.filename;
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  actions.append(copyBtn, dlBtn);
  head.append(titleWrap, actions);

  const meta = document.createElement('div');
  meta.className = 'cf-meta-grid';
  const rows = [
    ['REMOTE PATH', String(file.remote_path || '—')],
    ['SIZE', `${Number(file.size_bytes || 0).toLocaleString()} bytes${file.truncated ? ' (truncated to 16 KB)' : ''}`],
    ['SHA-256', String(file.sha256 || '—')],
  ];
  for (const [label, value] of rows) {
    const row = document.createElement('div');
    row.className = 'cf-meta-row';
    const k = document.createElement('span');
    k.className = 'cf-meta-key';
    k.textContent = label;
    const v = document.createElement('span');
    v.className = 'cf-meta-val';
    v.textContent = value;
    row.append(k, v);
    meta.append(row);
  }

  const contentPre = document.createElement('pre');
  contentPre.className = 'cf-content';
  contentPre.textContent = String(file.content || '');

  card.append(head, meta, contentPre);

  if (Array.isArray(file.available_files) && file.available_files.length) {
    const avail = document.createElement('div');
    avail.className = 'cf-avail-wrap';
    const availLabel = document.createElement('span');
    availLabel.className = 'cf-avail-label';
    availLabel.textContent = 'Files khác trong target-app/server/data/public (click để chọn cho lần chạy sau):';
    avail.append(availLabel);

    const chips = document.createElement('div');
    chips.className = 'cf-chips';
    for (const candidate of file.available_files) {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'cf-file-chip' + (candidate === file.filename ? ' is-current' : '');
      chip.textContent = candidate;
      chip.title = `Chọn ${candidate} làm target_file cho S1`;
      chip.onclick = () => {
        if (currentScenarioId !== 'S1') selectScenario('S1');
        const input = document.querySelector('[data-parameter="target_file"]');
        if (input) input.value = candidate;
        notice(`Đã chọn target_file = ${candidate}. Bấm LAUNCH để lấy file này.`);
      };
      chips.append(chip);
    }
    avail.append(chips);
    card.append(avail);
  }

  container.append(card);
}

function buttons() {
  const anyActive = Boolean(active);
  const startBtn = $('start');
  startBtn.disabled = !connected || busy || anyActive;
  startBtn.innerHTML = anyActive || busy
    ? `${uiIcon('loader-2', 12, 'caido-spin')}<span>RUNNING</span>`
    : `${uiIcon('play', 12)}<span>LAUNCH</span>`;
  $('stop').disabled = !connected || !active || active.state === 'STOPPING';
}

async function refresh() {
  const [runs, config] = await Promise.all([api('runs'), api('config')]);
  connected = true;
  setConnectionBadge(true);
  active = runs.find(r => ['STARTING', 'RUNNING', 'STOPPING'].includes(r.state));
  $('target').textContent = `Attacker ${config.attacker_ip} -> Target ${config.target_ip} · SSH :${config.ssh_port} · HTTP :${config.http_port} | Pending telemetry: ${config.telemetry.pending}${config.telemetry.delivery_error ? ' · God-View err: ' + config.telemetry.delivery_error : ''}`;

  const countLabel = $('run-count-label');
  if (countLabel) countLabel.textContent = `${runs.length} run${runs.length === 1 ? '' : 's'}`;
  const clearHistoryBtn = $('btn-clear-history');
  const clearableCount = runs.filter(r => !['STARTING', 'RUNNING', 'STOPPING'].includes(r.state)).length;
  if (clearHistoryBtn) clearHistoryBtn.disabled = !connected || busy || clearableCount === 0;

  if (selected && !runs.some(r => r.run_id === selected)) selected = null;
  selected ||= runs[0]?.run_id;
  const tbody = $('runs');
  tbody.replaceChildren();
  if (runs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted">No runs yet. Select S1, S2, or S3 and press LAUNCH.</td></tr>';
  } else {
    for (const run of runs) {
      const tr = document.createElement('tr');
      if (run.run_id === selected) tr.classList.add('is-selected');
      const cells = [
        run.run_id.slice(0, 8),
        formatTime(run.started_at),
        run.scenario,
        `${config.target_ip}:${run.scenario === 'S1' ? config.ssh_port : config.http_port}`,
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
      tr.onclick = () => {
        lootContextMode = 'run';
        clearedEventsOffsetByRun.delete(run.run_id);
        lastRenderedEventsKey = '';
        selected = run.run_id;
        void update();
      };
      tbody.append(tr);
    }
  }

  const run = runs.find(r => r.run_id === selected);
  const effectiveScenario = (lootContextMode === 'scenario' && currentScenarioId === 'S3')
    ? 'S3'
    : (run?.scenario || currentScenarioId);
  updateLootTabVisibility(effectiveScenario);

  if (run) {
    const justFinishedRequested = run.run_id === requested && ['COMPLETED', 'FAILED', 'STOPPED'].includes(run.state);
    if (justFinishedRequested) {
      notice(`Lần chạy ${run.scenario}: ${run.state}.${run.cleanup_pending ? ' Cần kiểm tra dọn dẹp phía Target.' : ''}`);
      requested = null;
    }
    $('run-id').textContent = run.run_id.slice(0, 12);
    $('run-id').title = run.run_id;
    $('state').textContent = run.state;
    applyBadgeClass($('state'), run.state);
    const resultText = formatRunSummary(run);
    if ($('result').textContent !== resultText) $('result').textContent = resultText;
    const events = await api('events?run_id=' + encodeURIComponent(run.run_id));
    renderEvents(events, run.run_id);
    renderLoot(run, events);
    const hasS1Loot = Boolean(run.result?.measurements?.captured_file);
    const hasS2Loot = run.scenario === 'S2' && collectS2Packets(run, events).packets.length > 0;
    if (justFinishedRequested && (hasS1Loot || hasS2Loot) && effectiveScenario !== 'S3') {
      switchTab('data-console-tab', 'data-console-pane', 'loot');
    }
  } else {
    $('run-id').textContent = '—';
    $('run-id').title = 'Selected Run ID';
    $('state').textContent = '—';
    applyBadgeClass($('state'), '');
    if ($('result').textContent !== 'No run selected yet.') $('result').textContent = 'No run selected yet.';
    renderEvents([], '');
    renderLoot(null, []);
  }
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
definitions = [...DEFAULT_SCENARIOS];
selectScenario(currentScenarioId);

document.querySelectorAll('[data-console-tab]').forEach(btn => {
  btn.addEventListener('click', () => {
    const target = btn.dataset.consoleTab;
    switchTab('data-console-tab', 'data-console-pane', target);
    const wrap = $('console-scroll');
    if (!wrap) return;
    if (target === 'events' && logAutoScroll) {
      scrollLogToBottom();
    } else {
      programmaticConsoleScroll = true;
      wrap.scrollTop = 0;
      requestAnimationFrame(() => { programmaticConsoleScroll = false; });
    }
  });
});

document.querySelectorAll('[data-nav-scenario]').forEach(btn => {
  btn.addEventListener('click', () => {
    selectScenario(btn.dataset.navScenario);
    notice('');
  });
});

if ($('nav-preflight')) $('nav-preflight').addEventListener('click', () => $('token').focus());

if ($('btn-collapse-sidebar')) {
  $('btn-collapse-sidebar').addEventListener('click', () => {
    const collapsed = $('caido-shell').classList.toggle('is-collapsed');
    const icon = $('collapse-icon');
    if (icon) icon.innerHTML = collapsed ? UI_ICON_PATHS['panel-left-open'] : UI_ICON_PATHS['panel-left-close'];
  });
}

if ($('console-scroll')) {
  $('console-scroll').addEventListener('scroll', () => {
    if (programmaticConsoleScroll) return;
    const eventsEl = $('events');
    if (!eventsEl || !eventsEl.classList.contains('is-active')) return;
    const wrap = $('console-scroll');
    const atBottom = wrap.scrollHeight - wrap.scrollTop - wrap.clientHeight <= 24;
    if (!atBottom && logAutoScroll) {
      setLogAutoScroll(false);
    } else if (atBottom && !logAutoScroll) {
      setLogAutoScroll(true);
    }
  }, { passive: true });
}

if ($('btn-log-autoscroll')) {
  $('btn-log-autoscroll').addEventListener('click', () => {
    setLogAutoScroll(!logAutoScroll);
    if (logAutoScroll && $('events')?.classList.contains('is-active')) {
      scrollLogToBottom();
    }
  });
}

if ($('btn-log-clear')) {
  $('btn-log-clear').addEventListener('click', () => {
    if (lastRenderedEventsRunId) {
      clearedEventsOffsetByRun.set(lastRenderedEventsRunId, lastSeenEventCount);
    }
    lastRenderedEventsKey = `${lastRenderedEventsRunId}:${lastSeenEventCount}:0::`;
    lastRenderedEventsAppliedRunId = lastRenderedEventsRunId;
    lastRenderedEventsOffset = lastSeenEventCount;
    lastRenderedVisibleCount = 0;
    $('events').replaceChildren();
    $('events').textContent = 'Console cleared. Waiting for new events…';
  });
}

if ($('btn-clear-history')) {
  $('btn-clear-history').addEventListener('click', async () => {
    busy = true; buttons();
    try {
      const res = await api('runs', 'DELETE');
      selected = null;
      clearedEventsOffsetByRun.clear();
      lastRenderedEventsKey = '';
      lastRenderedEventsRunId = '';
      lastRenderedEventsAppliedRunId = '';
      lastRenderedEventsOffset = 0;
      lastRenderedVisibleCount = 0;
      lastSeenEventCount = 0;
      lastRenderedLootKey = '';
      selectedPacketRunId = null;
      selectedPacketSeq = null;
      s2LootView = null;
      closePacketModal();
      notice(res.cleared > 0
        ? `Đã xóa ${res.cleared} lịch sử chạy${res.active_kept ? ' (giữ phiên đang chạy)' : ''}.`
        : 'Không có lịch sử đã kết thúc để xóa.');
      await update();
    } catch (error) {
      notice(error);
    } finally {
      busy = false; buttons();
    }
  });
}

if ($('notice')) $('notice').addEventListener('click', () => notice(''));
if ($('pkt-modal-close')) $('pkt-modal-close').addEventListener('click', closePacketModal);
if ($('pkt-modal-backdrop')) $('pkt-modal-backdrop').addEventListener('click', closePacketModal);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && isPacketModalOpen()) closePacketModal();
});

/* ── HORIZONTAL PANE RESIZER ─────────────────────────────────────────────── */
(function initPaneResizer() {
  const workspace = $('caido-workspace');
  const resizer = $('pane-resizer');
  if (!workspace || !resizer) return;

  const STORAGE_KEY = 'attacker_top_height_pct';
  const DEFAULT_PCT = 58;
  const MIN_TOP_PX = 180;
  const MIN_BOTTOM_PX = 110;
  const RESIZER_PX = 5;

  function applyPct(pct, save = false) {
    const clamped = Math.max(20, Math.min(82, Number(pct) || DEFAULT_PCT));
    workspace.style.setProperty('--top-pane-h', `${clamped.toFixed(2)}%`);
    if (save) { try { localStorage.setItem(STORAGE_KEY, clamped.toFixed(2)); } catch {} }
  }

  function applyPx(topPx, save = false) {
    const rect = workspace.getBoundingClientRect();
    if (!rect.height) return;
    const maxTop = Math.max(MIN_TOP_PX, rect.height - MIN_BOTTOM_PX - RESIZER_PX);
    applyPct((Math.max(MIN_TOP_PX, Math.min(maxTop, topPx)) / rect.height) * 100, save);
  }

  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved) applyPct(parseFloat(saved), false);
  } catch {}

  let dragging = false, lastTopPx = null;
  resizer.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    dragging = true; lastTopPx = null;
    resizer.classList.add('is-dragging');
    document.body.classList.add('is-resizing-split');
    resizer.setPointerCapture(e.pointerId);
    e.preventDefault();
  });
  resizer.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    lastTopPx = e.clientY - workspace.getBoundingClientRect().top;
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
  resizer.addEventListener('dblclick', () => applyPct(DEFAULT_PCT, true));
  resizer.addEventListener('keydown', (e) => {
    const rect = workspace.getBoundingClientRect();
    const curPx = resizer.getBoundingClientRect().top - rect.top;
    if (e.key === 'ArrowUp') { e.preventDefault(); applyPx(curPx - 24, true); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); applyPx(curPx + 24, true); }
    else if (e.key === 'Enter') { e.preventDefault(); applyPct(DEFAULT_PCT, true); }
  });
})();

/* ── CONTROLLER ACTIONS ──────────────────────────────────────────────────── */
$('connect').onclick = async () => {
  try {
    definitions = await api('scenarios');
    selectScenario(currentScenarioId);
    notice('');
    await update();
  } catch (error) {
    setConnectionBadge(false);
    notice(error);
  }
};

$('preflight').onclick = async () => {
  try {
    const data = await api('preflight');
    notice(JSON.stringify(data));
    $('result').textContent = JSON.stringify(data, null, 2);
    switchTab('data-console-tab', 'data-console-pane', 'response');
  } catch (error) { notice(error); }
};

$('start').onclick = async () => {
  busy = true; buttons();
  try {
    const parameters = {};
    document.querySelectorAll('[data-parameter]').forEach(input => {
      parameters[input.dataset.parameter] = input.dataset.paramType === 'string'
        ? input.value.trim()
        : Number(input.value);
    });
    if (currentScenarioId === 'S1' && $('s1-plant-backdoor')?.checked) {
      parameters.plant_backdoor = 1;
      parameters.backdoor_port = 4444;
    }
    const run = await api('runs', 'POST', { scenario: currentScenarioId, parameters });
    lootContextMode = 'run';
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

function initSplitResizer() {
  const split = $('pane-split');
  const resizer = $('split-resizer');
  if (!split || !resizer) return;

  const STORAGE_KEY = 'attacker_split_left_pct';
  const MIN_PX = 220;

  const applyPct = (pct) => {
    const clamped = Math.max(18, Math.min(82, pct));
    split.style.setProperty('--split-left-w', `${clamped.toFixed(2)}%`);
    return clamped;
  };

  try {
    const saved = Number(localStorage.getItem(STORAGE_KEY));
    if (Number.isFinite(saved) && saved >= 18 && saved <= 82) {
      applyPct(saved);
    }
  } catch {}

  const updateFromClientX = (clientX) => {
    const rect = split.getBoundingClientRect();
    if (rect.width <= MIN_PX * 2) return;
    const rawPx = clientX - rect.left;
    const clampedPx = Math.max(MIN_PX, Math.min(rect.width - MIN_PX, rawPx));
    const pct = applyPct((clampedPx / rect.width) * 100);
    try { localStorage.setItem(STORAGE_KEY, String(pct.toFixed(2))); } catch {}
  };

  let dragging = false;
  resizer.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    dragging = true;
    resizer.classList.add('is-dragging');
    document.body.classList.add('is-resizing-col');
    resizer.setPointerCapture?.(e.pointerId);
    e.preventDefault();
  });

  resizer.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    updateFromClientX(e.clientX);
  });

  const endDrag = () => {
    if (!dragging) return;
    dragging = false;
    resizer.classList.remove('is-dragging');
    document.body.classList.remove('is-resizing-col');
  };
  resizer.addEventListener('pointerup', endDrag);
  resizer.addEventListener('pointercancel', endDrag);

  resizer.addEventListener('dblclick', () => {
    const pct = applyPct(50);
    try { localStorage.setItem(STORAGE_KEY, String(pct)); } catch {}
  });

  resizer.addEventListener('keydown', (e) => {
    const cur = parseFloat(getComputedStyle(split).getPropertyValue('--split-left-w')) || 50;
    if (e.key === 'ArrowLeft') {
      const pct = applyPct(cur - 2);
      try { localStorage.setItem(STORAGE_KEY, String(pct.toFixed(2))); } catch {}
      e.preventDefault();
    } else if (e.key === 'ArrowRight') {
      const pct = applyPct(cur + 2);
      try { localStorage.setItem(STORAGE_KEY, String(pct.toFixed(2))); } catch {}
      e.preventDefault();
    } else if (e.key === 'Enter') {
      const pct = applyPct(50);
      try { localStorage.setItem(STORAGE_KEY, String(pct)); } catch {}
      e.preventDefault();
    }
  });
}

initSplitResizer();

async function poll() { if (connected) await update(); setTimeout(poll, 1000); }
void poll();
