'use strict';

const $ = s => document.querySelector(s),
  $$ = s => [...document.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;'
})[c]);
const icons = {
  shield: '<path d="M12 3 20 6v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-3Z"/><path d="m8 12 3 3 5-6"/>',
  dashboard: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="m12 12 7-7"/><circle cx="12" cy="12" r="1"/>',
  target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
  bell: '<path d="M18 8a6 6 0 0 0-12 0c0 6-3 6-3 8h18c0-2-3-2-3-8M10 21h4"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v9H3Z"/><path d="M9 13h6m-6 3h4"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m16 16 4 4"/>',
  database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v7c0 4 16 4 16 0V5M4 13v6c0 4 16 4 16 0v-6"/>',
  file: '<path d="M5 3h9l5 5v13H5Z M14 3v6h5M8 13h8M8 17h8"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h1M3 12h1M3 18h1"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M5 5l2 2m10 10 2 2M5 19l2-2M17 7l2-2"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2 6M20 4v7h-7"/>',
  download: '<path d="M12 3v12m-5-5 5 5 5-5M4 17v4h16v-4"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7h.01"/>',
  activity: '<path d="M2 12h5l3-8 4 16 3-8h5"/>',
  warning: '<path d="M12 3 2 20h20L12 3Z M12 9v4M12 16h.01"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18Z"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  chevron: '<path d="m9 5 7 7-7 7"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  filter: '<path d="M3 5h18l-7 8v6l-4 2v-8Z"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  link: '<path d="m10 14 4-4m-6 6-2 2a4 4 0 0 1-6-6l5-5a4 4 0 0 1 6 0m2 2 2-2a4 4 0 0 1 6 6l-5 5a4 4 0 0 1-6 0"/>',
  logout: '<path d="M10 3H4v18h6m3-5 4-4-4-4m-5 4h13"/>'
};
const icon = n => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (icons[n] || icons.target) + '</svg>';
const root = $('#app'),
  overlay = $('#overlay'),
  api = '/api/v1/';
let S,
  page = 'overview',
  socket,
  range = 7,
  regionFilter = 'Origins',
  timer,
  offset = 0,
  q = '',
  filter = '',
  kind = '',
  source = '',
  revision = 0;
const regions = [['New York', -74, 40.7], ['São Paulo', -46.6, -23.5], ['Frankfurt', 8.7, 50], ['Singapore', 103.8, 1.35], ['Johannesburg', 28, -26], ['Sydney', 151, -34], ['Mumbai', 72.9, 19], ['Tokyo', 139.7, 35.7]].map(([city, lon, lat]) => ({
  city,
  lon,
  lat
}));
const score = x => x.score,
  when = t => new Date(t * 1000).toLocaleString(),
  can = k => S.user.rights.includes(k);
const badge = s => '<span class="badge ' + esc(s.toLowerCase().replaceAll(' ', '-')) + '">' + esc(s) + '</span>';
const button = (label, act, id = '', style = '') => '<button type="button" class="btn ' + style + '" data-act="' + act + '" data-id="' + esc(id) + '">' + esc(label) + '</button>';
const options = (a, v) => a.map(x => '<option ' + (x === v ? 'selected' : '') + '>' + esc(x) + '</option>').join('');
const field = (label, k, v = '', type = 'text') => '<label class="field">' + label + '<input name="' + k + '" type="' + type + '" value="' + esc(v) + '"></label>';
const select = (label, k, list, v) => '<label class="field">' + label + '<select name="' + k + '">' + options(list, v) + '</select></label>';
const area = (label, k, v = '') => '<label class="field">' + label + '<textarea name="' + k + '">' + esc(v) + '</textarea></label>';
const form = (a, body, label, id = '') => '<form data-form="' + a + '" data-id="' + esc(id) + '">' + body + '<button class="btn primary">' + label + '</button></form>';
const panel = (title, b) => '<section class="panel section-pad"><h2>' + esc(title) + '</h2>' + b + '</section>';
const table = (cols, rows) => '<div class="table-scroll"><table class="table"><thead><tr>' + cols.map(x => '<th>' + x + '</th>').join('') + '</tr></thead><tbody>' + rows.map(row => '<tr>' + row.map(v => '<td>' + v + '</td>').join('') + '</tr>').join('') + '</tbody></table></div>' + (rows.length ? '' : '<div class="empty">No records yet</div>');
function notify(s) {
  let t = $('#toast');
  t.className = 'toast';
  t.textContent = s;
  clearTimeout(timer);
  timer = setTimeout(() => {
    t.className = '';
    t.textContent = '';
  }, 4200);
}
function close() {
  overlay.innerHTML = '';
}
function modal(t, b) {
  overlay.innerHTML = '<div class="modal-backdrop"><section class="modal" role="dialog" aria-modal="true"><div class="modal-header"><h2>' + esc(t) + '</h2>' + button('Close', 'close') + '</div><div class="modal-body">' + b + '</div></section></div>';
}
async function request(path, data) {
  let res = await fetch(api + path, data ? {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(data)
  } : {});
  if (res.status === 401) {
    login();
    if (!data) throw Error('Sign in to continue');
  }
  let body = await res.json();
  if (!res.ok) throw Error(body.detail || 'Request failed');
  return body;
}
function login() {
  S = null;
  close();
  if (socket) {
    socket.onclose = null;
    socket.close();
    socket = null;
  }
  root.innerHTML = '<main class="signin panel"><div class="logo">' + icon('shield') + '</div><div class="eyebrow">SENTINOVA SECURITY SYSTEMS</div><h1>ThreatLens</h1><p class="sub">Sign in to your local security operations workspace.</p>' + form('login', field('Username', 'name', 'admin') + field('Password', 'password', '', 'password'), 'Sign in') + '<p class="meta">On first launch, find the administrator password in the server terminal.</p></main>';
}
function connect() {
  if (socket || !S) return;
  socket = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + api + 'stream');
  socket.onopen = () => {
    if ($('#live')) $('#live').textContent = 'Live connection';
  };
  socket.onmessage = e => {
    if (JSON.parse(e.data).revision) refresh(true).catch(e => notify(e.message));
  };
  socket.onclose = () => {
    socket = null;
    if ($('#live')) $('#live').textContent = 'Reconnecting…';
    if (S) setTimeout(() => refresh().catch(() => {}), 2500);
  };
}
async function refresh(push = false) {
  const rev = ++revision,
    old = S;
  const data = await request('state');
  if (rev !== revision) return;
  S = data;
  if (push && old && data.counts[2] > old.counts[2]) notify('New alert in your queue');else if (push && old && data.iocs && old.iocs) {
    const known = new Set(old.iocs.filter(x => x.score >= 70).map(x => x.id));
    if (data.iocs.some(x => x.score >= 70 && !known.has(x.id))) notify('High-risk intelligence received');
  }
  if (!push || !root.querySelector('form:focus-within,input:focus,select:focus')) render();
  connect();
}
const nav = [['overview', 'Overview', 'dashboard'], ['iocs', 'Intelligence', 'radar', 'read'], ['events', 'Security events', 'activity', 'read'], ['alerts', 'Alerts', 'bell', 'read'], ['cases', 'Incidents', 'folder', 'read'], ['feeds', 'Sources', 'database', 'read'], ['reports', 'Reports', 'file'], ['audit', 'Audit trail', 'list', 'audit'], ['admin', 'Administration', 'settings', 'users']];
function go(p) {
  page = p;
  offset = 0;
  q = filter = kind = source = '';
  close();
  render();
  window.scrollTo(0, 0);
}
function render() {
  const tabs = nav.filter(n => !n[3] || can(n[3]));
  if (!tabs.some(n => n[0] === page)) page = 'overview';
  const title = tabs.find(n => n[0] === page)[1];
  root.innerHTML = '<div class="app"><aside class="sidebar"><div class="brand"><div class="logo">' + icon('shield') + '</div><div class="brand-name">ThreatLens<small>SENTINOVA</small></div></div><div class="navlabel">Workspace</div>' + tabs.map(([key, label, ic]) => '<button class="navitem ' + (page === key ? 'active' : '') + '" data-act="go" data-id="' + key + '">' + icon(ic) + label + (key === 'alerts' ? '<span class="num">' + S.counts[2] + '</span>' : '') + '</button>').join('') + '<div class="sidebottom"><div class="system"><span class="dot"></span> <span id="live">' + (socket?.readyState === 1 ? 'Live connection' : 'Connecting…') + '</span><small>Local server • SQLite</small></div></div></aside><main class="main"><header class="topbar"><button class="iconbtn menu-btn" data-act="menu">' + icon('menu') + '</button><div class="crumb">' + esc(S.user.name) + ' <span>/ ' + esc(S.user.role) + '</span></div><div class="toolbar">' + button('Refresh', 'refresh') + button('Sign out', 'logout') + '</div></header><div class="body"><div class="heading"><div><div class="eyebrow">' + esc(S.user.role) + '</div><h1>' + title + '</h1></div><div class="actions">' + (can('write') ? button('Import IOCs', 'import') + button('Record event', 'event', '', 'primary') : '') + '</div></div><div id="content"></div></div></main></div>';
  $('#content').innerHTML = content();
  if ($('#map')) requestAnimationFrame(drawCharts);
}
function counts(key, arr) {
  let m = new Map();
  for (let a of arr) m.set(a, (m.get(a) || 0) + 1);
  return panel(key, [...m].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([n, v]) => '<div class="metric-row"><span>' + esc(n) + '</span><div class="m-track"><i style="width:' + 100 * v / arr.length + '%"></i></div>' + v + '</div>').join(''));
}
function summary() {
  const p = S.points;
  return '<div class="demo">Local sample feeds contain synthetic data. External feeds are optional. Only records with a mapped city appear on the map.</div><div class="kpis">' + ['Active indicators', 'Critical active', 'Unresolved alerts', 'Open incidents'].map((n, i) => '<div class="kpi"><div class="kpi-top">' + n + '</div><div class="kpi-value ' + ['teal', 'critical', 'high', ''][i] + '">' + S.counts[i] + '</div></div>').join('') + '</div><div class="dashboard-grid"><section class="panel"><div class="panel-head"><h2>Global threat activity</h2><select class="role" id="region">' + options(['Origins', 'Targets'], regionFilter) + '</select></div><div class="map-wrap"><canvas id="map"></canvas></div><div class="legend"><span class="critical">Critical</span><span class="high">High</span><span class="teal">Other</span><span id="map-count"></span></div></section><section class="panel"><div class="panel-head"><h2>Last observed</h2><select id="range" class="role">' + options(['7', '14', '30'], String(range)) + '</select></div><div class="chart-wrap"><canvas id="trend"></canvas></div><div class="legend">Indicators by day</div></section></div><div class="page-grid">' + counts('Risk distribution', p.map(x => x.severity)) + counts('Top sources', p.flatMap(x => x.sources)) + counts('Categories', p.map(x => x.category)) + '</div>';
}
function iocTable(xs) {
  return table(['Indicator', 'Type', 'Severity', 'Score', 'Hits', 'Status', 'Sources'], xs.map(x => [button(x.value, 'ioc', x.id, 'sm mono'), esc(x.type), badge(x.severity), x.score, x.hits, esc(x.status), esc(Object.keys(x.sources).join(', '))]));
}
function content() {
  if (page === 'reports') return '<div class="toolbar">' + button('Print / Save PDF', 'print') + (can('export') ? '<a class="btn" href="/api/v1/export/csv">CSV</a><a class="btn" href="/api/v1/export/stix">STIX 2.1</a>' : '') + '</div><p>Generated ' + esc(new Date().toLocaleString()) + ' • Data exports include only active TLP:CLEAR records.</p>' + summary() + (S.cases ? caseTable() : '');
  if (page === 'overview') {
    let focus = '';
    if (S.user.role === 'Incident Responder') focus = caseTable();
    if (S.user.role === 'Threat Hunter') focus = panel('Saved investigations', button('Search intelligence', 'go', 'iocs') + S.hunts.map(h => button(h.query, 'load', h.id)).join(''));
    if (S.user.role === 'Security Engineer') focus = panel('Source health', S.feeds.filter(f => f.enabled).map(f => '<p>' + esc(f.id) + ' • ' + esc(f.result) + '</p>').join('') + button('Manage sources', 'go', 'feeds'));
    if (S.user.role === 'SOC Analyst') focus = panel('Triage queue', S.alerts.filter(a => a.state === 'New').slice(0, 4).map(a => button(a.value, 'alert', a.id, 'mono')).join('') + button('View alerts', 'go', 'alerts'));
    return focus + summary() + (S.iocs ? panel('Highest risk • active', iocTable(S.iocs.filter(x => x.status === 'Active').slice(0, 6))) : '');
  }
  if (page === 'iocs' || page === 'events') {
    let hints = page === 'iocs' && can('hunt') ? button('Save query', 'hunt') + S.hunts.map(h => button(h.query, 'load', h.id)).join('') : '';
    return panel(page === 'iocs' ? 'Indicator inventory' : 'Event history', '<div class="filterbar"><input id="query" placeholder="Search words or indicators" value="' + esc(q) + '">' + (page === 'iocs' ? '<select id="filter">' + options(['All risks', 'Critical', 'High', 'Medium', 'Low'], filter) + '</select><select id="kind">' + options(['All types', ...new Set(S.iocs.map(x => x.type))], kind) + '</select><select id="source">' + options(['All sources', ...new Set(S.iocs.flatMap(x => Object.keys(x.sources)))], source) + '</select>' : '') + hints + '</div><div id="results">' + results() + '</div>');
  }
  if (page === 'alerts') return panel('Assigned and shared alerts', table(['Alert', 'Score', 'State', 'Owner', 'Routing', 'Time'], S.alerts.map(a => [button(a.reason, 'alert', a.id), a.score, badge(a.state), esc(a.owner || 'Unassigned'), esc(a.recipient), when(a.at)])));
  if (page === 'cases') return caseTable();
  if (page === 'feeds') return '<div class="card-grid">' + S.feeds.map(f => panel(f.id, '<span class="feed-chip">' + (f.remote ? 'HTTPS • external' : 'Local • synthetic') + '</span><p>' + esc(f.result) + '</p><p class="meta">' + (f.last ? when(f.last) : 'No poll recorded') + ' • ' + f.seconds + ' s</p>' + badge(f.enabled ? 'Active' : 'Paused') + (can('feeds') ? button('Configure', 'feed', f.id) : ''))).join('') + '</div>';
  if (page === 'audit') return panel(S.valid ? 'Audit chain verified • last 100 actions' : 'Integrity check failed', table(['Time', 'Account', 'Action'], S.audit.map(a => [when(a.at), esc(a.actor), esc(a.action)])));
  if (page === 'admin') return '<div class="page-grid">' + panel('Create account', form('account', field('Username', 'name') + field('Password • 12–128 characters', 'password', '', 'password') + select('Role', 'role', S.roles, 'SOC Analyst'), 'Create account')) + panel('New alert rule', form('rule', field('Minimum risk score', 'minimum', 70, 'number') + field('Minimum sightings', 'hits', 0, 'number') + field('Category (blank for any)', 'category') + field('Source (blank for any)', 'source') + select('Recipient', 'recipient', ['All', ...S.users.filter(u => u.role !== 'Executive').map(u => u.name)]), 'Add rule')) + panel('Accounts', table(['Account', 'Role'], S.users.map(x => [esc(x.name), esc(x.role)]))) + panel('Rules • future changes', table(['Score', 'Hits', 'Category', 'Source', 'To'], S.rules.map(r => [r.minimum, r.hits, esc(r.category || 'Any'), esc(r.source || 'Any'), esc(r.recipient)]))) + '</div>';
}
function caseTable() {
  return panel('Investigations', table(['Title', 'State', 'Owner', 'Opened'], S.cases.map(i => [button(i.title, 'case', i.id), badge(i.state), esc(i.owner), when(i.at)])));
}
function results() {
  let xs = (page === 'iocs' ? S.iocs : S.events).filter(x => JSON.stringify(x).toLowerCase().includes(q.toLowerCase()) && (!filter || filter === x.severity) && (!kind || kind === x.type) && (!source || Object.hasOwn(x.sources, source)));
  let slice = xs.slice(offset, offset + 25);
  return '<div class="toolbar">' + xs.length + ' matches ' + (offset ? button('Previous', 'prev') : '') + (offset + 25 < xs.length ? button('Next', 'next') : '') + '</div>' + (page === 'iocs' ? iocTable(slice) : table(['Indicator', 'Host', 'Context', 'Target', 'Received'], slice.map(e => [e.ioc ? button(e.value, 'ioc', e.ioc) : esc(e.value), esc(e.host), esc(e.context), esc(e.target), when(e.at)])));
}
function detail(id) {
  let x = S.iocs.find(x => x.id === id);
  modal('Indicator details', '<div class="detail-value">' + esc(x.value) + '</div>' + badge(x.severity) + ' ' + x.score + '/100 • ' + x.hits + ' sightings • TLP:' + esc(x.tlp) + '<div class="details">' + Object.entries(x.factors).map(([k, v]) => '<div class="detailitem"><span>' + k + '</span>' + v + '</div>').join('') + '</div>' + table(['Source', 'Confidence', 'Reputation', 'Details'], Object.entries(x.sources).map(([k, v]) => [esc(k), v.confidence, v.reputation, esc(v.detail)])) + '<p>' + esc(x.category) + ' • ' + esc(x.origin) + ' • ' + esc(x.tags) + ' • ' + esc(x.technique) + '</p><p>' + esc(x.notes) + '</p><div class="toolbar">' + (can('cases') ? button('Open incident', 'newcase', id, 'primary') : '') + (can('write') ? button('Provider lookup', 'lookup', id) : '') + '</div>' + (can('write') ? form('edit', select('Status', 'status', ['Active', 'Under review', 'Whitelisted', 'Expired'], x.status) + select('TLP', 'tlp', ['CLEAR', 'GREEN', 'AMBER', 'RED'], x.tlp) + field('Expiry (UTC)', 'expiry', x.expiry ? new Date(x.expiry * 1000).toISOString().slice(0, 10) : '', 'date') + field('Category', 'category', x.category) + field('Tags', 'tags', x.tags) + field('ATT&CK technique', 'technique', x.technique) + area('Analyst notes', 'notes', x.notes), 'Save indicator', id) : '') + panel('Matching events', S.events.filter(e => e.ioc === id).map(e => '<p>' + esc(e.host) + ' • ' + esc(e.context) + '</p>').join('')));
}
async function send(action, data) {
  const out = await request(action, data);
  close();
  if (action === 'logout') return login();
  if (action === 'case') page = 'cases';
  if (action === 'event') page = 'events';
  if (action === 'import') page = 'iocs';
  await refresh();
  notify(out.message || 'Saved');
}
async function act(a, id) {
  if (a === 'go') go(id);
  if (a === 'menu') $('.sidebar').classList.toggle('open');
  if (a === 'refresh') await refresh();
  if (a === 'close') close();
  if (a === 'logout') await send(a, {});
  if (a === 'print') window.print();
  if (a === 'ioc') detail(id);
  if (a === 'hunt') {
    if (!q.trim()) return notify('Enter a query first');
    await send(a, {
      query: q
    });
  }
  if (a === 'load') {
    page = 'iocs';
    q = S.hunts.find(x => x.id === id).query;
    offset = 0;
    render();
  }
  if (a === 'next' || a === 'prev') {
    offset += a === 'next' ? 25 : -25;
    $('#results').innerHTML = results();
  }
  if (a === 'import') modal('Import indicators', form(a, field('Source', 'source', 'Manual') + area('One per line, CSV with value header, JSON or simple STIX bundle', 'text'), 'Import'));
  if (a === 'event') modal('Record security event', form(a, field('Observed indicator', 'value') + field('Host', 'host') + select('Target city', 'target', ['Unknown', ...regions.map(r => r.city)]) + field('Event ID • unique per observation', 'external_id', crypto.randomUUID()) + area('Event context', 'context'), 'Correlate event'));
  if (a === 'lookup') modal('Approve external lookup', '<p>The CLEAR indicator will be shared with configured reputation services (VirusTotal or AbuseIPDB). Use authorized public data only.</p>' + button('Send for analysis', 'enrich', id));
  if (a === 'enrich') await send(a, {
    id,
    consent: true
  });
  if (a === 'newcase') modal('Open incident', form('case', field('Title', 'title', 'Investigation • ' + S.iocs.find(x => x.id === id).value.slice(0, 65)), 'Create incident', id));
  if (a === 'alert') {
    const x = S.alerts.find(i => i.id === id);
    modal(x.reason, button(x.value, 'ioc', x.ioc, 'mono') + '<p>Risk at detection • ' + x.score + '</p>' + (can('cases') ? button('Open incident', 'newcase', x.ioc) : '') + (can('triage') ? form(a, select('State', 'state', ['New', 'Acknowledged', 'In progress', 'Resolved', 'Closed'], x.state) + field('Assigned to', 'owner', x.owner), 'Update alert', id) : ''));
  }
  if (a === 'case') {
    let i = S.cases.find(x => x.id === id);
    modal(i.title, button(i.value, 'ioc', i.ioc, 'mono') + '<div class="timeline">' + i.timeline.map(t => '<article>' + esc(t.text) + '<span>' + esc(t.actor) + ' • ' + when(t.at) + '</span></article>').join('') + '</div>' + (can('cases') ? form('note', select('State', 'state', ['Open', 'In progress', 'Resolved'], i.state) + field('Owner', 'owner', i.owner) + area('Timeline note', 'text'), 'Save entry', id) : ''));
  }
  if (a === 'feed') {
    let f = S.feeds.find(x => x.id === id);
    modal(id, form(a, select('Polling', 'enabled', ['Enabled', 'Disabled'], f.enabled ? 'Enabled' : 'Disabled') + field('Interval in seconds (provider minimum applies)', 'seconds', f.seconds, 'number'), 'Save schedule', id));
  }
}
document.addEventListener('click', e => {
  const t = e.target.closest('[data-act]');
  if (!e.target.closest('.sidebar,.menu-btn')) $('.sidebar')?.classList.remove('open');
  if (t) act(t.dataset.act, t.dataset.id).catch(e => notify(e.message));
});
document.addEventListener('submit', async e => {
  e.preventDefault();
  let f = e.target,
    d = Object.fromEntries(new FormData(f));
  d.id = f.dataset.id;
  if (d.enabled) d.enabled = d.enabled === 'Enabled';
  if (d.expiry) d.expiry = Date.parse(d.expiry) / 1000;
  let b = f.querySelector('button');
  b.disabled = true;
  try {
    await send(f.dataset.form, d);
  } catch (e) {
    notify(e.message);
  } finally {
    b.disabled = false;
  }
});
document.addEventListener('input', e => {
  let k = e.target.id,
    v = e.target.value;
  if (['query', 'kind', 'filter', 'source'].includes(k)) {
    if (k === 'query') q = v;else {
      if (!e.target.selectedIndex) v = '';
      if (k === 'filter') filter = v;
      if (k === 'kind') kind = v;
      if (k === 'source') source = v;
    }
    offset = 0;
    $('#results').innerHTML = results();
  }
  if (k === 'region') {
    regionFilter = v;
    drawMap();
  }
  if (k === 'range') {
    range = +v;
    drawTrend();
  }
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') close();
});
window.addEventListener('resize', () => {
  if ($('#map')) drawCharts();
});
const continents = [[[-168, 70], [-142, 71], [-125, 59], [-105, 72], [-77, 71], [-57, 53], [-64, 46], [-80, 44], [-77, 28], [-90, 18], [-99, 20], [-111, 30], [-119, 31], [-126, 48], [-139, 57], [-151, 59], [-163, 64]], [[-81, 12], [-67, 9], [-57, 5], [-48, -1], [-35, -7], [-39, -21], [-51, -31], [-63, -40], [-68, -55], [-75, -47], [-72, -31], [-78, -15], [-81, -5]], [[-53, 82], [-24, 81], [-18, 70], [-40, 59], [-56, 66]], [[-10, 36], [-10, 44], [0, 51], [-8, 58], [7, 64], [14, 71], [30, 71], [41, 63], [55, 67], [73, 73], [105, 74], [133, 69], [167, 68], [179, 60], [161, 54], [145, 58], [140, 45], [129, 34], [122, 22], [110, 20], [105, 9], [98, 5], [89, 22], [78, 7], [72, 21], [63, 27], [57, 25], [50, 15], [44, 29], [33, 31], [28, 39], [15, 37], [10, 44], [3, 44], [-3, 37]], [[-17, 14], [-13, 32], [7, 36], [30, 31], [35, 21], [42, 12], [51, 10], [44, -12], [36, -23], [29, -34], [17, -35], [8, -26], [3, -13], [-8, 4]], [[112, -11], [128, -14], [139, -12], [151, -23], [153, -35], [141, -39], [128, -33], [114, -35], [113, -23]], [[95, 5], [102, 0], [106, -7], [115, -8], [120, -5], [126, -3], [134, -5], [144, -7], [150, -5], [145, 1], [136, 0], [129, 3], [117, 7], [110, 4]], [[130, 33], [134, 36], [140, 41], [145, 45], [143, 38], [137, 33]], [[47, -13], [50, -16], [48, -25], [44, -25]], [[166, -35], [174, -38], [179, -46], [170, -46]]];
function setupCanvas(canvas) {
  if (!canvas) return null;
  let w = canvas.clientWidth,
    h = canvas.clientHeight,
    d = window.devicePixelRatio || 1;
  if (!w || !h) return null;
  canvas.width = w * d;
  canvas.height = h * d;
  let c = canvas.getContext('2d');
  c.scale(d, d);
  return {
    c,
    w,
    h
  };
}
function drawMap() {
  let a = setupCanvas($('#map'));
  if (!a) return;
  let {
    c,
    w,
    h
  } = a;
  let mapH = h - 28,
    pad = 10;
  let p = (lon, lat) => [pad + (lon + 180) / 360 * (w - 2 * pad), 16 + (83 - lat) / 144 * mapH];
  c.clearRect(0, 0, w, h);
  c.strokeStyle = '#203347';
  c.lineWidth = .65;
  c.setLineDash([2, 6]);
  for (let lon = -150; lon <= 150; lon += 30) {
    let [x, y] = p(lon, 80),
      [, y2] = p(lon, -58);
    c.beginPath();
    c.moveTo(x, y);
    c.lineTo(x, y2);
    c.stroke();
  }
  for (let lat = -45; lat <= 75; lat += 30) {
    let [x, y] = p(-180, lat),
      [x2] = p(180, lat);
    c.beginPath();
    c.moveTo(x, y);
    c.lineTo(x2, y);
    c.stroke();
  }
  c.setLineDash([]);
  continents.forEach(poly => {
    c.beginPath();
    poly.forEach(([lon, lat], i) => {
      let [x, y] = p(lon, lat);
      i ? c.lineTo(x, y) : c.moveTo(x, y);
    });
    c.closePath();
    c.fillStyle = '#203748';
    c.fill();
    c.strokeStyle = '#34536a';
    c.lineWidth = 1;
    c.stroke();
  });
  let displayed = regionFilter === 'Origins' ? S.points : S.targets;
  let zones = regions;
  let points = [];
  zones.forEach(r => {
    let items = displayed.filter(x => x.city === r.city);
    if (!items.length) return;
    let [x, y] = p(r.lon, r.lat);
    let s = regionFilter === 'Origins' ? Math.max(...items.map(score)) : 0,
      color = s >= 85 ? '#ff657c' : s >= 70 ? '#ffa663' : '#55e1d2';
    let rad = 7 + Math.min(12, items.length / 4);
    points.push({
      x,
      y,
      r,
      items
    });
    let grad = c.createRadialGradient(x, y, 1, x, y, rad * 2.3);
    grad.addColorStop(0, color + '70');
    grad.addColorStop(1, color + '00');
    c.fillStyle = grad;
    c.beginPath();
    c.arc(x, y, rad * 2.3, 0, 2 * Math.PI);
    c.fill();
    c.strokeStyle = color + '80';
    c.lineWidth = 1;
    c.beginPath();
    c.arc(x, y, rad, 0, Math.PI * 2);
    c.stroke();
    c.fillStyle = color;
    c.beginPath();
    c.arc(x, y, 4.5, 0, Math.PI * 2);
    c.fill();
    c.font = '10px system-ui';
    c.fillStyle = '#c8dbeb';
    let label = r.city;
    let lx = Math.min(w - c.measureText(label).width - 4, x + 7);
    c.fillText(label, lx, y - 8);
  });
  $('#map-count').textContent = points.reduce((a, p) => a + p.items.length, 0) + ' mapped';
  $('#map').onclick = e => {
    let b = e.target.getBoundingClientRect(),
      p = points.find(p => Math.hypot(e.clientX - b.left - p.x, e.clientY - b.top - p.y) < 20);
    if (p) modal(p.r.city, p.items.length + ' records' + (S.iocs && regionFilter === 'Origins' ? iocTable(S.iocs.filter(x => x.origin === p.r.city).slice(0, 20)) : ''));
  };
}
function drawTrend() {
  let a = setupCanvas($('#trend'));
  if (!a) return;
  let {
      c,
      w,
      h
    } = a,
    pad = {
      l: 30,
      r: 8,
      t: 10,
      b: 25
    },
    cw = w - pad.l - pad.r,
    ch = h - pad.t - pad.b;
  let buckets = Array.from({
    length: range
  }, (_, i) => {
    let d = new Date();
    d.setDate(d.getDate() - (range - 1 - i));
    let k = d.toDateString();
    return {
      label: d.toLocaleDateString('en-IN', {
        day: 'numeric',
        month: 'short'
      }),
      n: S.points.filter(x => new Date(x.lastSeen).toDateString() === k).length
    };
  });
  let max = Math.max(4, Math.ceil(Math.max(...buckets.map(x => x.n)) / 4) * 4);
  c.font = '11px system-ui';
  c.textBaseline = 'middle';
  for (let t = 0; t <= 4; t++) {
    let y = pad.t + ch * (1 - t / 4);
    c.fillStyle = '#8093ac';
    c.fillText(String(max * t / 4), 0, y);
    c.strokeStyle = '#26354a';
    c.beginPath();
    c.moveTo(pad.l, y);
    c.lineTo(w - pad.r, y);
    c.stroke();
  }
  let pts = buckets.map((b, i) => [pad.l + cw * i / (range - 1), pad.t + ch * (1 - b.n / max)]);
  let grd = c.createLinearGradient(0, pad.t, 0, pad.t + ch);
  grd.addColorStop(0, '#55e1d24d');
  grd.addColorStop(1, '#55e1d200');
  c.beginPath();
  pts.forEach(([x, y], i) => i ? c.lineTo(x, y) : c.moveTo(x, y));
  c.lineTo(pts.at(-1)[0], pad.t + ch);
  c.lineTo(pts[0][0], pad.t + ch);
  c.closePath();
  c.fillStyle = grd;
  c.fill();
  c.beginPath();
  pts.forEach(([x, y], i) => i ? c.lineTo(x, y) : c.moveTo(x, y));
  c.strokeStyle = '#55e1d2';
  c.lineWidth = 2;
  c.stroke();
  pts.forEach(([x, y], i) => {
    if (range <= 14) {
      c.fillStyle = '#55e1d2';
      c.beginPath();
      c.arc(x, y, 3, 0, Math.PI * 2);
      c.fill();
    }
    if (i === 0 || i === range - 1 || i % Math.max(1, Math.ceil(range / 5)) === 0) {
      c.fillStyle = '#8294ac';
      c.font = '10px system-ui';
      let l = buckets[i].label;
      c.fillText(l, Math.max(0, Math.min(w - c.measureText(l).width, x - c.measureText(l).width / 2)), h - 8);
    }
  });
}
function drawCharts() {
  drawMap();
  drawTrend();
}
refresh().catch(e => {
  login();
  if (e.message !== 'Sign in to continue') notify(e.message);
});
