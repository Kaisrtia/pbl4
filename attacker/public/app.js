const $ = id => document.getElementById(id);
let selected = null, definitions = [], mixDefinitions = [], connected = false, busy = false, active = null, mixStatus = null, requested = null;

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

async function api(path, method = 'GET', body) {
  const fullPath = path.startsWith('/') ? path : '/api/v1/' + path;
  const headers = { Authorization: 'Bearer ' + $('token').value };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(fullPath, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function notice(error) { $('notice').textContent = error instanceof Error ? error.message : error; }

function isMixActive() {
  return Boolean(mixStatus && ['STARTING', 'RUNNING', 'STOPPING'].includes(mixStatus.state));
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

function renderParameters() {
  const definition = definitions.find(s => s.id === $('scenario').value);
  $('description').textContent = definition?.description || '';
  $('parameters').replaceChildren();
  for (const [name, value] of Object.entries(definition?.defaults || {})) {
    const label = document.createElement('label'); label.textContent = name;
    const input = document.createElement('input'); input.type = 'number'; input.step = '1'; input.min = name === 'observe' ? '0' : '1'; input.value = value;
    input.dataset.parameter = name; label.append(input); $('parameters').append(label);
  }
}

function applyBadgeClass(el, state) {
  el.className = 'badge';
  if (state === 'RUNNING' || state === 'STARTING') el.classList.add('running');
  else if (state === 'STOPPING') el.classList.add('stopping');
  else if (state === 'FAILED') el.classList.add('failed');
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
    for (const text of cells) {
      const td = document.createElement('td');
      td.textContent = text;
      tr.append(td);
    }
    tbody.append(tr);
  }
}

function buttons() {
  const mixRunning = isMixActive();
  const anyActive = Boolean(active) || mixRunning;
  $('start').disabled = !connected || busy || anyActive;
  $('stop').disabled = !connected || !active || active.state === 'STOPPING';
  $('mix-start').disabled = !connected || busy || anyActive;
  $('mix-stop').disabled = !connected || !mixRunning || mixStatus?.state === 'STOPPING';
  $('stop-all').disabled = !connected || !anyActive;
}

async function refresh() {
  const [runs, config, currentMix] = await Promise.all([api('runs'), api('config'), api('mix/status')]);
  connected = true; $('connection').textContent = 'Đã kết nối';
  mixStatus = currentMix;
  active = runs.find(r => !r.campaign_id && ['STARTING', 'RUNNING', 'STOPPING'].includes(r.state));
  $('target').textContent = `Attacker ${config.attacker_ip} → Target ${config.target_ip} · SSH ${config.ssh_port} · HTTP ${config.http_port} | Telemetry đang chờ: ${config.telemetry.pending}${config.telemetry.delivery_error ? ' · God-View chưa nhận: ' + config.telemetry.delivery_error : ''}`;
  $('runs').replaceChildren();
  for (const run of runs) {
    const button = document.createElement('button');
    const tag = run.campaign_id ? ` [MIX:${run.mix_mode}]` : '';
    button.textContent = `${run.scenario}${tag} · ${run.state} · ${run.started_at} · ${run.run_id.slice(0, 8)}`;
    button.onclick = () => { selected = run.run_id; void update(); };
    $('runs').append(button);
  }
  selected ||= runs[0]?.run_id;
  const run = runs.find(r => r.run_id === selected);
  if (run) {
    if (run.run_id === requested && ['COMPLETED', 'FAILED', 'STOPPED'].includes(run.state)) {
      notice(`Lần chạy ${run.scenario}: ${run.state}.${run.cleanup_pending ? ' Cần kiểm tra dọn dẹp phía Target.' : ''}`);
      requested = null;
    }
    $('run-id').textContent = run.run_id;
    $('state').textContent = run.state;
    applyBadgeClass($('state'), run.state);
    $('result').textContent = JSON.stringify({ state: run.state, error: run.error, cleanup_pending: run.cleanup_pending, result: run.result || null }, null, 2);
    $('events').textContent = (await api('events?run_id=' + encodeURIComponent(run.run_id))).map(e => `${e.timestamp} ${JSON.stringify(e.payload)}`).join('\n');
  }
  renderMixStatus();
  buttons();
}

async function update() {
  try { await refresh(); }
  catch (error) { connected = false; $('connection').textContent = 'Mất kết nối · Dữ liệu dưới đây có thể đã cũ'; notice(error); buttons(); }
}

renderMixScenarioCards(DEFAULT_MIX_SCENARIOS);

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
    [definitions, mixDefinitions] = await Promise.all([api('scenarios'), api('mix/scenarios')]);
    const previous = $('scenario').value;
    $('scenario').replaceChildren(...definitions.map(s => new Option(s.id + ' · ' + s.name, s.id)));
    if (definitions.some(s => s.id === previous)) $('scenario').value = previous;
    renderMixScenarioCards(mixDefinitions);
    renderParameters();
    notice('');
    await update();
  } catch (error) { notice(error); }
};

$('scenario').onchange = renderParameters;

$('preflight').onclick = async () => {
  try { notice(JSON.stringify(await api('preflight'), null, 2)); } catch (error) { notice(error); }
};

$('start').onclick = async () => {
  busy = true; buttons();
  try {
    const parameters = {};
    document.querySelectorAll('[data-parameter]').forEach(input => { parameters[input.dataset.parameter] = Number(input.value); });
    const run = await api('runs', 'POST', { scenario: $('scenario').value, parameters });
    selected = run.run_id; requested = run.run_id; notice('Đã nhận yêu cầu; đang chờ worker.'); await update();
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
