// RE Toolkit dashboard front end. No framework, no network access beyond this server.
//
// Everything that came from a capture or an app (hosts, paths, file names, YARA output)
// is untrusted. It's only ever inserted as text (textContent) or through esc(), never
// as raw HTML, so a hostile string in a capture can't run script here.
'use strict';

// ---- token: read once from the URL, then drop it from the address bar -----------------
const params = new URLSearchParams(location.search);
if (params.get('token')) {
  sessionStorage.setItem('RE Toolkit-token', params.get('token'));
  history.replaceState(null, '', location.pathname);
}
const TOKEN = sessionStorage.getItem('RE Toolkit-token') || '';

const $ = (sel) => document.querySelector(sel);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { 'X-RE-Toolkit-Token': TOKEN, ...(opts.body ? { 'Content-Type': 'application/json' } : {}) },
  });
  const type = res.headers.get('Content-Type') || '';
  const body = type.includes('json') ? await res.json() : await res.text();
  if (!res.ok) throw new Error(body.error || body || res.statusText);
  return body;
}

function toast(msg, kind = 'error') {
  const t = $('#toast');
  t.textContent = msg;
  t.className = `toast show ${kind === 'info' ? 'info' : ''}`;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.className = 'toast'; }, 5000);
}

// ---- status chips and playbook buttons -------------------------------------------------
let STATUS = null;

async function loadStatus() {
  STATUS = await api('/api/status');
  const box = $('#tools');
  box.replaceChildren();
  for (const [name, ok] of Object.entries(STATUS.tools)) {
    const c = document.createElement('span');
    c.className = `chip ${ok ? 'on' : 'off'}`;
    c.textContent = name;
    c.title = ok ? `${name}: installed` : `${name}: not found on PATH`;
    box.append(c);
  }
  const vt = document.createElement('span');
  vt.className = `chip ${STATUS.vt_key ? 'on' : 'off'}`;
  vt.textContent = 'VT key';
  vt.title = STATUS.vt_key ? 'VT_API_KEY is set' : 'VT_API_KEY not set: live VirusTotal disabled';
  box.append(vt);
  const llm = STATUS.llm || {};
  const lc = document.createElement('span');
  lc.className = `chip ${llm.ready ? 'on' : 'off'}`;
  lc.textContent = llm.ready ? `model: ${llm.model}` : 'model: off';
  lc.title = llm.model
    ? `${llm.provider} ${llm.base_url} (${llm.local ? 'local' : 'remote'})${llm.ready ? '' : ': remote needs --allow-remote-llm'}`
    : 'Set RE_TOOLKIT_LLM_MODEL (and provider/base URL) before starting the server';
  box.append(lc);
  $('#vtnote').textContent = STATUS.vt_key
    ? 'VirusTotal: key loaded from the server environment. Lookups only; nothing is uploaded.'
    : 'VirusTotal: no key in the server environment, so only the dry-run plan is available.';
}

async function loadPlaybooks() {
  const books = await api('/api/playbooks');
  const groups = {};
  for (const pb of books) (groups[pb.group || 'Other'] ||= []).push(pb);
  const box = $('#playbooks');
  box.replaceChildren();
  for (const [group, list] of Object.entries(groups)) {
    const g = document.createElement('div');
    g.className = 'group';
    g.innerHTML = `<h3>${esc(group)}</h3>`;
    for (const pb of list) {
      const b = document.createElement('button');
      b.className = 'pb';
      b.type = 'button';
      b.dataset.id = pb.id;
      b.innerHTML = `<strong>${esc(pb.name)}</strong><span>${esc(pb.description || '')}</span>`
        + (pb.needs && pb.needs.length ? `<span class="needs">needs: ${esc(pb.needs.join(', '))}</span>` : '');
      if (pb.needs?.includes('VT_API_KEY') && !STATUS?.vt_key) {
        b.disabled = true;
        b.title = 'Start the server with VT_API_KEY set to enable live lookups';
      }
      if (pb.needs?.includes('model') && !STATUS?.llm?.ready) {
        b.disabled = true;
        b.title = 'Set RE_TOOLKIT_LLM_MODEL (local endpoint, or --allow-remote-llm) before starting the server';
      }
      b.addEventListener('click', () => startRun(pb.id));
      g.append(b);
    }
    box.append(g);
  }
}

// ---- inputs ----------------------------------------------------------------------------
const lines = (v) => v.split('\n').map((s) => s.trim()).filter(Boolean);

function readInputs() {
  return {
    capture: $('#capture').value.trim(),
    apps: lines($('#apps').value),
    keylog: $('#keylog').value.trim(),
    hashes: lines($('#hashes').value),
    pid: $('#pid').value.trim(),
  };
}

const INPUT_KEY = 'RE Toolkit-inputs';
function saveInputs() { try { localStorage.setItem(INPUT_KEY, JSON.stringify(readInputs())); } catch { /* storage off */ } }
function restoreInputs() {
  try {
    const v = JSON.parse(localStorage.getItem(INPUT_KEY) || '{}');
    $('#capture').value = v.capture || '';
    $('#apps').value = (v.apps || []).join('\n');
    $('#keylog').value = v.keylog || '';
    $('#hashes').value = (v.hashes || []).join('\n');
    $('#pid').value = v.pid || '';
  } catch { /* nothing saved */ }
}

// ---- browser cases (capture_web.sh + capture-web.ps1 folders) -------------------------
const CASE_RE = /(^|\/)(upstream|wire)\.pcap$/;

// Show the hint and light up the Web playbooks when the capture is a browser case.
function markCase() {
  const isCase = CASE_RE.test($('#capture').value.trim());
  $('#casehint').hidden = !isCase;
  for (const b of document.querySelectorAll('.pb')) {
    b.classList.toggle('suggest', isCase && /^web-(trace|quick)/.test(b.dataset.id));
  }
}

async function loadCases() {
  const box = $('#cases');
  let cases;
  try { cases = await api('/api/cases'); } catch (e) { return toast(e.message); }
  box.replaceChildren();
  if (!cases.length) {
    const p = document.createElement('p');
    p.className = 'note';
    p.textContent = 'No case folders under the allowed roots yet. Start one with bash scripts/capture_web.sh --case <root>/web1 (or use "Browser capture commands").';
    box.append(p);
    return;
  }
  for (const c of cases) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = `case ${c.keylog && c.secrets ? '' : 'nokeys'}`;
    const keys = c.keylog ? `${c.secrets} TLS secrets` : 'no keys.log yet';
    const who = c.program ? `${c.program}${c.browser === false ? ' (program)' : ''}` : '';
    const when = new Date(c.modified * 1000).toLocaleString();
    // Text only: paths and URLs come from the case files.
    const strong = document.createElement('strong');
    strong.textContent = c.path;
    const meta = document.createElement('span');
    meta.textContent = [human(c.bytes), keys, c.tunnels ? `${c.tunnels} connections` : '', who,
      c.traced ? 'traced' : '', when].filter(Boolean).join(' · ');
    b.append(strong, meta);
    if (c.urls && c.urls.length) {
      const u = document.createElement('span');
      u.textContent = c.urls.join('  ');
      b.append(u);
    }
    b.title = c.keylog ? 'Load this case as the capture' : 'keys.log is missing: copy it in (capture-web.ps1 -SendTo) before tracing';
    b.addEventListener('click', () => {
      $('#capture').value = c.capture;
      $('#keylog').value = '';
      saveInputs();
      markCase();
      toast(c.keylog ? 'Case loaded: run Web trace or What the page sent' : 'Case loaded, but keys.log is missing',
        c.keylog ? 'info' : 'error');
    });
    box.append(b);
  }
}

// ---- capture a website: the recording proxy, and the optional Windows launcher --------
let CAP = null;            // last /api/capture status
let capTimer = null;

function capCommands() {
  if (!CAP || !CAP.case) return;
  const login = $('#cap-login').value.trim();
  const d = CAP.dashboard_port, c = CAP.port;
  $('#cap-ssh').textContent = login
    ? `ssh -L ${d}:127.0.0.1:${d} -L ${c}:127.0.0.1:${c} ${login}`
    : 'WSL2: nothing to do (Windows reaches 127.0.0.1 in WSL by itself).\nSSH: type you@server above.';
  const send = login ? `${login}:${CAP.case}` : `wsl:${CAP.case}`;
  $('#cap-ps').textContent = `.\\windows\\capture-web.ps1 -Proxy 127.0.0.1:${c} -Url https://example.com -SendTo ${send}`;
  $('#cap-launcher-cmd').textContent =
    `.\\windows\\launcher.ps1 -SendTo ${login || 'wsl'} -Proxy 127.0.0.1:${c} -DashboardPort ${d}`;
}

async function loadCapture() {
  let st;
  try { st = await api('/api/capture'); } catch { $('#capture-panel').hidden = true; return; }
  CAP = st;
  $('#cap-start').disabled = st.running;
  $('#cap-stop').disabled = !st.running;
  const box = $('#cap-status');
  box.replaceChildren();
  if (st.case) {
    const keys = st.keylog ? `keys.log arrived (${st.secrets} TLS secrets)` : 'waiting for keys.log';
    box.textContent = `${st.running ? 'Recording' : 'Stopped'}: ${st.case} · proxy 127.0.0.1:${st.port} · `
      + `${st.tunnels || 0} connections · ${human(st.bytes || 0)} · ${keys}`;
    if (st.capture && st.keylog) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'ghost';
      b.textContent = 'Load this case';
      b.addEventListener('click', () => {
        $('#capture').value = st.capture;
        $('#keylog').value = '';
        saveInputs();
        markCase();
        toast('Case loaded: run Web trace', 'info');
      });
      box.append(' ', b);
    }
    $('#cap-cmds').hidden = false;
    capCommands();
  } else {
    box.textContent = `Nothing recording. Cases go to ${st.cases_dir}.`;
    $('#cap-cmds').hidden = true;
  }
  clearTimeout(capTimer);
  if (st.running || (st.case && !st.keylog)) capTimer = setTimeout(loadCapture, 3000);
}

async function capStart() {
  try {
    await api('/api/capture/start', { method: 'POST', body: JSON.stringify({ name: $('#cap-name').value.trim() }) });
    toast('Recording proxy started', 'info');
  } catch (e) { toast(e.message); }
  loadCapture();
}

async function capStop() {
  try {
    await api('/api/capture/stop', { method: 'POST', body: '{}' });
    toast('Stopped. Load the case and run Web trace once keys.log is there.', 'info');
  } catch (e) { toast(e.message); }
  await loadCapture();
  loadCases();
}

// The launcher listens on the PC's own 127.0.0.1 (windows/launcher.ps1). Only this page
// may call it (it checks the Origin) and only with its token.
const LN_KEY = 'RE Toolkit-launcher';
let lnTimer = null;

async function launcher(path, opts = {}) {
  const base = $('#ln-url').value.trim().replace(/\/$/, '');
  if (!/^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(base)) throw new Error('launcher address must be http://127.0.0.1:PORT');
  const res = await fetch(base + path, {
    ...opts,
    headers: { 'X-Launcher-Token': $('#ln-token').value.trim(), ...(opts.body ? { 'Content-Type': 'application/json' } : {}) },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

function renderJobs(jobs) {
  const box = $('#ln-jobs');
  box.replaceChildren();
  for (const j of [...jobs].reverse()) {
    const d = document.createElement('div');
    d.className = `job ${j.state}`;
    d.textContent = `#${j.id} ${j.state}${j.exit != null ? ` (exit ${j.exit})` : ''}: ${j.what}\n${j.tail || ''}`;
    box.append(d);
  }
}

async function lnConnect(quiet = false) {
  try {
    const st = await launcher('/status');
    try { sessionStorage.setItem(LN_KEY, JSON.stringify({ url: $('#ln-url').value.trim(), token: $('#ln-token').value.trim() })); } catch { /* off */ }
    const sel = $('#ln-browser');
    sel.replaceChildren(...st.browsers.map((b) => Object.assign(document.createElement('option'), { value: b, textContent: b })));
    const apps = $('#ln-app');
    apps.replaceChildren(...st.apps.map((a) => Object.assign(document.createElement('option'), { value: a.index, textContent: a.name, title: a.path })));
    $('#ln-apps-row').hidden = !st.apps.length;
    $('#ln-form').hidden = false;
    renderJobs(st.jobs || []);
    if (!quiet) toast(`Launcher connected: sends keys.log to ${st.sendTo}`, 'info');
    clearTimeout(lnTimer);
    if ((st.jobs || []).some((j) => j.state === 'running')) lnTimer = setTimeout(() => lnConnect(true), 3000);
  } catch (e) {
    $('#ln-form').hidden = true;
    if (!quiet) toast(`Launcher: ${e.message}. Is windows\\launcher.ps1 running, with this token?`);
  }
}

async function lnLaunch(kind) {
  if (!CAP || !CAP.running) return toast('Start a capture first, so there is a case to record into');
  const body = { kind, case: CAP.case, headless: $('#ln-headless').checked, seconds: Number($('#ln-seconds').value) || 20 };
  if (kind === 'app') body.app = Number($('#ln-app').value);
  else { body.urls = lines($('#ln-urls').value); body.browser = $('#ln-browser').value; }
  try {
    const r = await launcher('/launch', { method: 'POST', body: JSON.stringify(body) });
    toast(`Launched job #${r.id} on your PC${body.headless ? '' : ': close the window when you are done'}`, 'info');
  } catch (e) { return toast(`Launcher: ${e.message}`); }
  lnConnect(true);
  loadCapture();
}

function initCapture() {
  try { $('#cap-login').value = localStorage.getItem('RE Toolkit-login') || ''; } catch { /* off */ }
  try {
    const ln = JSON.parse(sessionStorage.getItem(LN_KEY) || 'null');
    if (ln) { $('#ln-url').value = ln.url; $('#ln-token').value = ln.token; }
  } catch { /* nothing saved */ }
  $('#cap-start').addEventListener('click', capStart);
  $('#cap-stop').addEventListener('click', capStop);
  $('#cap-login').addEventListener('input', () => {
    try { localStorage.setItem('RE Toolkit-login', $('#cap-login').value.trim()); } catch { /* off */ }
    capCommands();
  });
  for (const pre of document.querySelectorAll('pre.cmd')) {
    pre.title = 'Click to copy';
    pre.addEventListener('click', () => navigator.clipboard?.writeText(pre.textContent).then(() => toast('Copied', 'info')));
  }
  $('#ln-connect').addEventListener('click', () => lnConnect());
  $('#ln-go').addEventListener('click', () => lnLaunch('browser'));
  $('#ln-run-app').addEventListener('click', () => lnLaunch('app'));
  $('#capture-panel').addEventListener('toggle', () => { if ($('#capture-panel').open) loadCapture(); });
}

// ---- file browser ----------------------------------------------------------------------
let browseTarget = null;

async function browse(path) {
  const q = path ? `?path=${encodeURIComponent(path)}` : '';
  let data;
  try { data = await api(`/api/browse${q}`); } catch (e) { return toast(e.message); }
  $('#browser-path').textContent = data.path;
  const list = $('#browser-list');
  list.replaceChildren();
  const add = (label, entry, cls) => {
    const li = document.createElement('li');
    li.className = cls;
    const name = document.createElement('span');
    name.className = 'name';
    name.textContent = label;
    const size = document.createElement('span');
    size.className = 'size';
    size.textContent = entry.dir ? (cls === 'dir pick' ? 'use this folder' : '') : human(entry.size);
    li.append(name, size);
    li.addEventListener('click', () => choose(entry, cls));
    list.append(li);
  };
  if (data.parent) add('..', { path: data.parent, dir: true }, 'dir');
  if (browseTarget === 'apps') add('[ use this folder ]', { path: data.path, dir: true }, 'dir pick');
  for (const e of data.entries) add(e.name, e, e.dir ? 'dir' : 'file');
  if (!$('#browser').open) $('#browser').showModal();
}

function choose(entry, cls) {
  if (entry.dir && cls !== 'dir pick') return browse(entry.path);
  if (browseTarget === 'apps') {
    const cur = lines($('#apps').value);
    if (!cur.includes(entry.path)) cur.push(entry.path);
    $('#apps').value = cur.join('\n');
  } else {
    $(`#${browseTarget}`).value = entry.path;
  }
  saveInputs();
  markCase();
  $('#browser').close();
}

function human(n) {
  if (n == null) return '';
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i += 1; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}

// ---- runs ------------------------------------------------------------------------------
let current = null;   // run id shown
let logOffset = 0;
let pollTimer = null;

async function startRun(id) {
  saveInputs();
  let run;
  try {
    run = await api('/api/run', { method: 'POST', body: JSON.stringify({ playbook: id, inputs: readInputs() }) });
  } catch (e) {
    return toast(e.message);
  }
  toast(`Started: ${run.name}`, 'info');
  await refreshRuns();
  showRun(run.id);
}

async function refreshRuns() {
  const runs = await api('/api/runs');
  const box = $('#runlist');
  box.replaceChildren();
  for (const r of runs.slice(0, 12)) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = `runtab ${r.id === current ? 'active' : ''}`;
    b.innerHTML = `${esc(r.name)}<span class="status ${esc(r.status)}">${esc(r.status)}</span>`;
    b.addEventListener('click', () => showRun(r.id));
    box.append(b);
  }
}

function showRun(id) {
  current = id;
  logOffset = 0;
  shownFiles = '';
  activeTab = null;
  userPickedTab = false;
  const view = $('#runview');
  view.className = 'runview';
  view.innerHTML = `
    <div class="runtitle"><h4 id="rt"></h4><div><span id="rs" class="status"></span>
      <button id="cancel" class="ghost" type="button">Cancel</button></div></div>
    <pre class="log" id="log"></pre>
    <div class="tabs" id="tabs"></div>
    <div class="result" id="result"><p class="hint">Results appear here when the run writes them.</p></div>`;
  $('#cancel').addEventListener('click', async () => {
    try { await api(`/api/runs/${encodeURIComponent(id)}/cancel`, { method: 'POST', body: '{}' }); } catch (e) { toast(e.message); }
  });
  refreshRuns();
  poll();
}

async function poll() {
  clearTimeout(pollTimer);
  if (!current) return;
  const id = current;
  let data;
  try { data = await api(`/api/runs/${encodeURIComponent(id)}/log?offset=${logOffset}`); } catch (e) { return toast(e.message); }
  if (id !== current) return;
  const log = $('#log');
  const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 20;
  log.append(document.createTextNode(stripAnsi(data.text)));
  logOffset = data.offset;
  if (atBottom) log.scrollTop = log.scrollHeight;
  const r = data.run;
  $('#rt').textContent = `${r.name}  (step ${r.step}/${r.steps})`;
  const rs = $('#rs');
  rs.textContent = r.status;
  rs.className = `status ${r.status}`;
  $('#cancel').disabled = !['running', 'queued'].includes(r.status);
  await loadFiles(id);
  if (['running', 'queued'].includes(r.status)) {
    pollTimer = setTimeout(poll, 700);
  } else {
    refreshRuns();
  }
}

const stripAnsi = (s) => s.replace(/\x1b\[[0-9;]*m/g, '');

// Which run files get a tab, in this order, and how they're shown.
// Web trace runs keep trace.sh's files under trace/; they get the same tabs.
const VIEWS = [
  ['report.md', 'Report', 'md'],
  ['trace/report.md', 'Report', 'md'],
  ['graph-report.md', 'Code graph', 'md'],
  ['llm_review.md', 'Model review', 'md'],
  ['llm_prompts.jsonl', 'Prompts', 'text'],
  ['requests.jsonl', 'Requests', 'requests'],
  ['trace/requests.jsonl', 'Requests', 'requests'],
  ['matches.md', 'Code matches', 'md'],
  ['trace/matches.md', 'Code matches', 'md'],
  ['assets-index.json', 'Site code', 'json'],
  ['browser-traffic.txt', "Browser's own", 'text'],
  ['yara.txt', 'YARA', 'yara'],
  ['trace/yara.txt', 'YARA', 'yara'],
  ['hunt.yar', 'Hunt rule', 'text'],
  ['trace/hunt.yar', 'Hunt rule', 'text'],
  ['vt.json', 'VirusTotal', 'json'],
  ['vt_plan.json', 'VirusTotal plan', 'json'],
  ['unpacked/unpack-manifest.json', 'Unpacked', 'json'],
  ['trace/vt_plan.json', 'VirusTotal plan', 'json'],
  ['rea_pcap.json', 'REA', 'json'],
  ['rea_har.json', 'REA', 'json'],
];
let shownFiles = '';
let activeTab = null;
let userPickedTab = false;   // once you click a tab, new results don't steal focus

async function loadFiles(id) {
  let files;
  try { files = await api(`/api/runs/${encodeURIComponent(id)}/files`); } catch { return; }
  const names = new Set(files.map((f) => f.name));
  const views = VIEWS.filter(([n]) => names.has(n));
  const key = views.map((v) => v[0]).join('|');
  if (key === shownFiles) {
    if (activeTab) openTab(id, activeTab, true);
    return;
  }
  shownFiles = key;
  const tabs = $('#tabs');
  tabs.replaceChildren();
  for (const v of views) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'tab';
    b.textContent = v[1];
    b.dataset.file = v[0];
    b.addEventListener('click', () => { userPickedTab = true; openTab(id, v); });
    tabs.append(b);
  }
  // VIEWS is ordered most useful first (report before requests...): follow it until
  // the user picks a tab themselves.
  const keep = userPickedTab && views.find((v) => v[0] === (activeTab && activeTab[0]));
  const first = keep || views[0];
  if (first) openTab(id, first);
}

async function openTab(id, view, quiet = false) {
  const [file, , kind] = view;
  activeTab = view;
  for (const b of document.querySelectorAll('.tab')) b.classList.toggle('active', b.dataset.file === file);
  let text;
  try { text = await api(`/api/runs/${encodeURIComponent(id)}/file?name=${encodeURIComponent(file)}`); } catch (e) {
    if (!quiet) $('#result').innerHTML = `<p class="hint">${esc(e.message)}</p>`;
    return;
  }
  const box = $('#result');
  if (kind === 'md') box.innerHTML = `<div class="md">${markdown(text)}</div>`;
  else if (kind === 'requests') box.innerHTML = requestsTable(text);
  else if (kind === 'yara') box.innerHTML = yaraTable(text);
  else if (kind === 'json') box.innerHTML = `<pre>${esc(pretty(text))}</pre>`;
  else box.innerHTML = `<pre>${esc(text)}</pre>`;
}

function pretty(text) { try { return JSON.stringify(JSON.parse(text), null, 2); } catch { return text; } }

function requestsTable(text) {
  const rows = text.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  if (!rows.length) return '<p class="hint">No requests.</p>';
  const tr = rows.map((r) => `<tr class="${r.carries_data ? 'flag' : 'ok'}">
    <td>${esc(r.frame)}</td><td>${esc(r.proto)}</td><td>${esc(r.method)}</td>
    <td><code>${esc(r.host)}</code></td><td><code>${esc(r.path)}</code></td>
    <td>${esc((r.query_params || []).concat(r.body_keys || []).join(', ') || '-')}</td>
    <td>${esc((r.data_reasons || []).join(' + ') || 'no data')}</td>
    <td><code>${esc(r.sni || '')}</code></td></tr>`).join('');
  return `<table><thead><tr><th>#</th><th>proto</th><th>method</th><th>host</th><th>path</th>
    <th>fields sent</th><th>why</th><th>SNI</th></tr></thead><tbody>${tr}</tbody></table>`;
}

function yaraTable(text) {
  const rows = text.split('\n').filter(Boolean).map((l) => { const i = l.indexOf(' '); return [l.slice(0, i), l.slice(i + 1)]; });
  if (!rows.length) return '<p class="hint">No YARA hits.</p>';
  return `<table><thead><tr><th>rule</th><th>file</th></tr></thead><tbody>${
    rows.map(([r, f]) => `<tr><td><code>${esc(r)}</code></td><td><code>${esc(f)}</code></td></tr>`).join('')}</tbody></table>`;
}

// Minimal Markdown: headings, lists, bold, inline code, http(s) links. Input is escaped
// first, so only the markup added here can be HTML.
function markdown(src) {
  const inline = (s) => esc(s)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  const out = [];
  let list = 0;
  const close = (to) => { while (list > to) { out.push('</ul>'); list -= 1; } };
  for (const raw of src.split('\n')) {
    const m = raw.match(/^(\s*)- (.*)$/);
    if (m) {
      const depth = Math.floor(m[1].length / 2) + 1;
      while (list < depth) { out.push('<ul>'); list += 1; }
      close(depth);
      out.push(`<li>${inline(m[2])}</li>`);
      continue;
    }
    close(0);
    const h = raw.match(/^(#{1,3}) (.*)$/);
    if (h) out.push(`<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`);
    else if (raw.trim()) out.push(`<p>${inline(raw)}</p>`);
  }
  close(0);
  return out.join('\n');
}

// ---- start -----------------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', async () => {
  if (!TOKEN) {
    document.body.innerHTML = '<p class="note">Open the URL the server printed (it ends in ?token=...).</p>';
    return;
  }
  restoreInputs();
  for (const el of ['#capture', '#apps', '#keylog', '#hashes', '#pid']) $(el).addEventListener('change', saveInputs);
  $('#capture').addEventListener('input', markCase);
  $('#capture').addEventListener('change', markCase);
  $('#cases-refresh').addEventListener('click', loadCases);
  for (const b of document.querySelectorAll('[data-browse]')) {
    b.addEventListener('click', () => { browseTarget = b.dataset.browse; browse(); });
  }
  try {
    await loadStatus();
    await loadPlaybooks();
    markCase();
    initCapture();
    await loadCapture();
    await loadCases();
    await refreshRuns();
  } catch (e) {
    toast(e.message);
  }
});
