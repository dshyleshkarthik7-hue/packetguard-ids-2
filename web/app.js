'use strict';
const $ = (id) => document.getElementById(id);
const E = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const N = (x) => Number(x).toLocaleString();
const B = (x) => x >= 1e9 ? (x / 1e9).toFixed(2) + ' Gb' : x >= 1e6 ? (x / 1e6).toFixed(1) + ' Mb' : x >= 1e3 ? (x / 1e3).toFixed(0) + ' kb' : x + ' b';
const BY = (x) => x >= 1e9 ? (x / 1e9).toFixed(2) + ' GB' : x >= 1e6 ? (x / 1e6).toFixed(1) + ' MB' : x >= 1e3 ? (x / 1e3).toFixed(0) + ' KB' : x + ' B';
const DUR = (s) => [s / 3600 | 0, (s / 60 | 0) % 60, s % 60].map((v) => String(v).padStart(2, '0')).join(':');
const pill = (s) => `<b class="pill ${E(s.toLowerCase())}">${E(s)}</b>`;
const COL = ['#287de8', '#2dbb79', '#f4b33e', '#8b58d6', '#bd5c70', '#16b6c9', '#e8743b', '#8794a6'];
const NAV = [['dashboard', '▦', 'Dashboard'], ['alerts', '♧', 'Alerts'], ['traffic', '☷', 'Traffic'], ['rules', '⚖', 'Rules'], ['hosts', '♙', 'Hosts'], ['ports', '▤', 'Ports'],
  ['protocols', '◷', 'Protocol Stats'], ['reports', '▧', 'Reports'], ['logs', '☰', 'Logs'], ['settings', '⚙', 'Settings'], ['about', 'ⓘ', 'About']];
let token = sessionStorage.getItem('tok') || '', cur = '', sum = null, range = 60, fSev = '', fQ = '', timer = null, failed = 0;

async function api(p, post) {
  const h = { 'X-Requested-With': 'packetguard' }; if (token) h.Authorization = 'Bearer ' + token;
  const r = await fetch('/api/' + p, { method: post ? 'POST' : 'GET', headers: h });
  if (r.status === 401) { const t = prompt('Access token required'); if (t) { token = t; sessionStorage.setItem('tok', t); return api(p, post); } throw new Error('auth'); }
  if (!r.ok) throw new Error(await r.text());
  return (r.headers.get('content-type') || '').includes('json') ? r.json() : r.text();
}
const table = (cols, rows, empty = 'No data yet') => `<div class="table-scroll"><table><thead><tr>${cols.map((c) => `<th>${c}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('') || `<tr><td colspan="${cols.length}" class="muted">${empty}</td></tr>`}</tbody></table></div>`;
const panel = (title, body, extra = '') => `<article class="panel table-panel pad"><div class="panel-head"><h3>${title}</h3>${extra}</div>${body}</article>`;
const alertRows = (a) => a.map((x) => [E(x.time), E(x.rule), pill(x.sev), E(x.src), E(x.dst), `<span class="w">${E(x.detail)}</span>`]);
const ACOLS = ['TIME', 'RULE', 'SEVERITY', 'SOURCE IP', 'DEST IP', 'DETAILS'];

function chart(id, vals, labels, stroke, fill, fmt = N) {
  const c = $(id); if (!c) return; const ctx = c.getContext('2d'), r = c.getBoundingClientRect(), d = devicePixelRatio || 1;
  c.width = Math.max(1, r.width * d); c.height = Math.max(1, r.height * d); ctx.scale(d, d);
  const w = r.width, h = r.height, p = { l: 44, r: 8, t: 9, b: 22 }, cw = w - p.l - p.r, ch = h - p.t - p.b;
  const mx = Math.max(...vals, 1), pw = 10 ** Math.floor(Math.log10(mx)), max = [1, 2, 5, 10].map((m) => m * pw).find((m) => m >= mx);
  const light = document.body.classList.contains('light'); ctx.font = '10px system-ui'; ctx.fillStyle = light ? '#63738a' : '#8797ad'; ctx.strokeStyle = light ? '#d5deea' : '#1b2b40';
  for (let i = 0; i <= 4; i++) { const y = p.t + ch * i / 4; ctx.beginPath(); ctx.moveTo(p.l, y); ctx.lineTo(w - p.r, y); ctx.stroke(); ctx.fillText(fmt(Math.round(max * (4 - i) / 4)), 1, y + 3); }
  if (vals.length > 1) {
    const pts = vals.map((v, i) => ({ x: p.l + cw * i / (vals.length - 1), y: p.t + ch * (1 - v / max) }));
    ctx.beginPath(); pts.forEach((q, i) => i ? ctx.lineTo(q.x, q.y) : ctx.moveTo(q.x, q.y)); ctx.lineTo(pts.at(-1).x, p.t + ch); ctx.lineTo(pts[0].x, p.t + ch); ctx.closePath(); ctx.fillStyle = fill; ctx.fill();
    ctx.beginPath(); pts.forEach((q, i) => i ? ctx.lineTo(q.x, q.y) : ctx.moveTo(q.x, q.y)); ctx.strokeStyle = stroke; ctx.lineWidth = 2; ctx.stroke();
    ctx.fillStyle = light ? '#63738a' : '#8797ad'; ctx.textAlign = 'center';
    for (let i = 0; i < 6; i++) { const k = Math.round((labels.length - 1) * i / 5); ctx.fillText(labels[k] || '', Math.min(w - 22, Math.max(p.l + 14, p.l + cw * k / (labels.length - 1))), h - 5); }
  }
}
function donut(el, data) {
  const t = data.reduce((a, [, v]) => a + v, 0) || 1; let a = 0;
  const g = data.map(([, v], i) => { const s = a; a += v / t * 100; return `${COL[i % 8]} ${s}% ${a}%`; }).join(',');
  el.innerHTML = `<div class="donut" style="background:conic-gradient(${t === 1 && !data.some(([, v]) => v) ? '#1b2a3d 0 100%' : g})"></div><ul class="legend">${data.map(([k, v], i) => `<li><i style="background:${COL[i % 8]}"></i>${E(k)}<b>${(v / t * 100).toFixed(1)}%</b></li>`).join('')}</ul>`;
}
const rangeSel = () => `<select id="range">${[[60, '1 min'], [300, '5 min'], [598, '10 min']].map(([v, l]) => `<option value="${v}"${v === range ? ' selected' : ''}>${l}</option>`).join('')}</select>`;
const bindRange = () => { const s = $('range'); if (s) s.onchange = () => { range = +s.value; tickView(); }; };

const V = {
  dashboard: {
    html: () => `<section class="stats" id="stats"></section>
      <section class="charts"><article class="panel chart-panel"><div class="panel-head"><h3>PACKETS PER SECOND</h3>${rangeSel()}</div><canvas id="c1"></canvas></article>
      <article class="panel chart-panel"><div class="panel-head"><h3>ALERTS OVER TIME</h3></div><canvas id="c2"></canvas></article>
      <article class="panel protocol"><div class="panel-head"><h3>PROTOCOL DISTRIBUTION</h3></div><div class="donut-wrap" id="dn"></div></article></section>
      <section class="lower"><div id="t1"></div><div id="t2"></div><div id="t3"></div></section>`,
    async fill() {
      const [s, a, h, p] = await Promise.all([api('series?n=' + range), api('alerts?limit=8'), api('hosts'), api('ports')]);
      const stat = (cls, ic, l, v, sub, sc) => `<article class="stat"><div class="bubble ${cls}">${ic}</div><div><label>${l}</label><strong>${v}</strong><small class="${sc}">${sub}</small></div></article>`;
      const d = sum.pps_avg60 ? (sum.pps - sum.pps_avg60) / sum.pps_avg60 * 100 : 0, thc = sum.threat >= 75 ? 'red' : sum.threat >= 50 ? 'amber-text' : 'green';
      $('stats').innerHTML = stat('blue', '▥', 'TOTAL PACKETS', N(sum.pkts), BY(sum.bytes) + ' seen', 'blue-text') +
        stat('green', '⌁', 'PACKETS / SEC', N(sum.pps), `${d >= 0 ? '↑' : '↓'} ${Math.abs(d).toFixed(1)}% vs 1-min avg`, d >= 0 ? 'green' : 'amber-text') +
        stat('red', '♧', 'ACTIVE ALERTS', N(sum.active_alerts), `↑ ${sum.new_alerts_1m} in last minute`, 'red') +
        stat('amber', '⬡', 'THREAT SCORE', `${sum.threat} <em>/100</em>`, sum.threat_level, thc) +
        stat('purple', '☷', 'ACTIVE FLOWS', N(sum.flows_active), N(sum.flows_total) + ' total seen', 'green') +
        stat('teal', '◷', 'UPTIME', DUR(sum.uptime), 'Since ' + sum.started, 'blue-text');
      chart('c1', s.pps, s.t, '#3689ef', 'rgba(42,126,232,.20)'); chart('c2', s.alerts, s.t, '#e34f59', 'rgba(227,79,89,.22)');
      donut($('dn'), Object.entries(sum.protocols).filter(([, v]) => v).concat(sum.pkts ? [] : [['No traffic', 0]]));
      $('t1').innerHTML = panel('RECENT ALERTS', table(ACOLS, alertRows(a), 'No alerts — quiet network'), '<a href="#alerts">View All</a>');
      const mx = Math.max(...h.map((x) => x.alerts), 1);
      $('t2').innerHTML = panel('TOP ATTACKER IPS', table(['IP ADDRESS', 'ALERTS', ''], h.slice(0, 7).map((x) => [E(x.ip), x.alerts, `<i class="hbar" style="width:${x.alerts / mx * 100}%"></i>`])), '<a href="#hosts">View All</a>');
      const pm = Math.max(...p.map((x) => x.count), 1);
      $('t3').innerHTML = panel('TOP DESTINATION PORTS', table(['PORT', 'PROTO', 'COUNT', ''], p.slice(0, 8).map((x) => [`${x.port} <span class="muted">${E(x.svc)}</span>`, x.proto, N(x.count), `<i class="pbar" style="width:${x.count / pm * 100}%"></i>`])), '<a href="#ports">View All</a>');
    } },
  alerts: {
    html: () => `<div class="vh"><h2>Alerts</h2><div class="tools"><select id="fs">${['', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((s) => `<option value="${s}"${s === fSev ? ' selected' : ''}>${s ? s + '+' : 'All severities'}</option>`).join('')}</select><input id="fq" placeholder="Search rule / IP / detail" value="${E(fQ)}"><button class="btn" id="csv">Export CSV</button></div></div><div id="al"></div>`,
    init() { $('fs').onchange = (e) => { fSev = e.target.value; tickView(); }; $('fq').oninput = (e) => { fQ = e.target.value; tickView(); }; $('csv').onclick = () => download('export.csv', 'packetguard-alerts.csv', 'text/csv'); },
    async fill() { $('al').innerHTML = panel('ALERT FEED (latest 300)', table(ACOLS, alertRows(await api(`alerts?limit=300&sev=${fSev}&q=${encodeURIComponent(fQ)}`)))); } },
  traffic: {
    html: () => `<div class="vh"><h2>Traffic</h2>${rangeSel()}</div><section class="grid2"><article class="panel chart-panel"><div class="panel-head"><h3>PACKETS / SEC</h3></div><canvas id="c1"></canvas></article><article class="panel chart-panel"><div class="panel-head"><h3>BANDWIDTH (bits/s)</h3></div><canvas id="c2"></canvas></article></section><div class="mt" id="fl"></div>`,
    async fill() { const [s, f] = await Promise.all([api('series?n=' + range), api('flows')]);
      chart('c1', s.pps, s.t, '#3689ef', 'rgba(42,126,232,.20)'); chart('c2', s.bps, s.t, '#2dbb79', 'rgba(45,187,121,.2)', B);
      $('fl').innerHTML = panel('TOP ACTIVE FLOWS (by volume)', table(['ENDPOINT A', 'ENDPOINT B', 'PROTO', 'PACKETS', 'BYTES', 'AGE'], f.map((x) => [`${E(x.a)}:${x.pa}`, `${E(x.b)}:${x.pb}`, x.proto, N(x.pkts), BY(x.bytes), x.age + 's']))); } },
  rules: {
    static: true,
    html: () => `<div class="vh"><h2>Detection rules</h2><span class="muted">Runtime changes apply immediately; persist them in config/packetguard.conf</span></div><div id="rt"></div>`,
    async fill() { const r = await api('rules');
      $('rt').innerHTML = panel('RULES', table(['ON', 'RULE', 'SEVERITY', 'DESCRIPTION', 'THRESHOLD', 'HITS'], r.map((x) => [`<input type="checkbox" data-id="${x.id}" ${x.enabled ? 'checked' : ''}>`, E(x.name), pill(x.sev), E(x.desc),
        `<input type="number" min="1" data-th="${x.id}" value="${x.threshold}"> <span class="muted">${E(x.unit)}</span>`, N(x.hits)])));
      document.querySelectorAll('[data-id]').forEach((e) => e.onchange = () => api(`rule?id=${e.dataset.id}&enabled=${e.checked ? 1 : 0}`, 1));
      document.querySelectorAll('[data-th]').forEach((e) => e.onchange = () => api(`rule?id=${e.dataset.th}&threshold=${e.value}`, 1)); } },
  hosts: { html: () => `<div class="vh"><h2>Hosts by alert count</h2></div><div id="ho"></div>`,
    async fill() { const h = await api('hosts'), mx = Math.max(...h.map((x) => x.alerts), 1);
      $('ho').innerHTML = panel('TOP SOURCES', table(['IP ADDRESS', 'ALERTS', '', 'LAST RULE', 'LAST SEEN'], h.map((x) => [E(x.ip), x.alerts, `<i class="hbar" style="width:${x.alerts / mx * 100}%"></i>`, E(x.rule), E(x.last)]))); } },
  ports: { html: () => `<div class="vh"><h2>Destination ports</h2></div><div id="po"></div>`,
    async fill() { const p = await api('ports'), mx = Math.max(...p.map((x) => x.count), 1);
      $('po').innerHTML = panel('TOP PORTS', table(['PORT', 'SERVICE', 'PROTO', 'PACKETS', ''], p.map((x) => [x.port, E(x.svc || '—'), x.proto, N(x.count), `<i class="pbar" style="width:${x.count / mx * 100}%"></i>`]))); } },
  protocols: { html: () => `<div class="vh"><h2>Protocol statistics</h2></div><section class="grid2"><article class="panel protocol"><div class="donut-wrap" id="dn"></div></article><div id="pt"></div></section>`,
    async fill() { const e = Object.entries(sum.protocols), t = e.reduce((a, [, v]) => a + v, 0) || 1; donut($('dn'), e.filter(([, v]) => v));
      $('pt').innerHTML = panel('BREAKDOWN', table(['PROTOCOL', 'PACKETS', 'SHARE'], e.map(([k, v]) => [E(k), N(v), (v / t * 100).toFixed(1) + '%']))); } },
  reports: { static: true, html: () => `<div class="vh"><h2>Reports</h2><div class="tools"><button class="btn" id="r1">Download text report</button><button class="btn" id="r2">Download alerts CSV</button></div></div><article class="panel pad"><pre class="log" id="rp"></pre></article>`,
    init() { $('r1').onclick = () => download('report', 'packetguard-report.txt', 'text/plain'); $('r2').onclick = () => download('export.csv', 'packetguard-alerts.csv', 'text/csv'); },
    async fill() { $('rp').textContent = await api('report'); } },
  logs: { html: () => `<div class="vh"><h2>Engine log</h2><span class="muted">logs/ids.log (tail)</span></div><article class="panel pad"><pre class="log" id="lg"></pre></article>`,
    async fill() { const l = await api('logs?n=200'); const e = $('lg'), at = e.scrollTop + e.clientHeight >= e.scrollHeight - 20; e.textContent = l.join('\n') || 'Log is empty'; if (at) e.scrollTop = e.scrollHeight; } },
  settings: { static: true, html: () => `<div class="vh"><h2>Settings</h2></div><section class="grid2"><article class="panel pad"><div class="panel-head"><h3>DASHBOARD</h3></div><p>Refresh every <select id="ri">${[1, 2, 5, 10].map((s) => `<option${s === +(localStorage.ri || 2) ? ' selected' : ''}>${s}</option>`).join('')}</select> seconds</p><p><button class="btn" id="tk">Set access token</button> <button class="btn" id="th">Toggle theme</button></p></article>
      <article class="panel pad"><div class="panel-head"><h3>BLACKLIST</h3></div><p class="muted">Add an IPv4 address or CIDR; saved to config/blacklist.txt</p><p><input id="bi" placeholder="203.0.113.7 or 10.1.0.0/16"> <button class="btn" id="ba">Add</button> <span id="bm"></span></p></article></section>`,
    init() { $('ri').onchange = (e) => { localStorage.ri = e.target.value; schedule(); }; $('tk').onclick = () => { const t = prompt('Access token'); if (t !== null) { token = t; sessionStorage.setItem('tok', t); } }; $('th').onclick = theme;
      $('ba').onclick = async () => { try { const r = await api('blacklist?ip=' + encodeURIComponent($('bi').value.trim()), 1); $('bm').textContent = r.ok ? 'Added ✓' : r.error; } catch (e) { $('bm').textContent = 'Failed'; } }; }, async fill() {} },
  about: { static: true, html: () => `<div class="vh"><h2>About</h2></div><article class="panel pad"><p><b>PacketGuard IDS 2</b> — a rule-based network intrusion <i>detection</i> system written in C (libpcap). This dashboard is served by the C engine itself; every number comes from <code>/api/*</code>.</p><p class="muted">It detects and logs; it does not block traffic. Monitor only networks you are authorised to monitor.</p></article>`, async fill() {} },
};

function download(ep, name, type) { api(ep).then((d) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([d], { type })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }).catch(() => {}); }
function theme() { document.body.classList.toggle('light'); localStorage.theme = document.body.classList.contains('light') ? 'light' : 'dark'; tickView(); }
async function refreshSummary() {
  sum = await api('summary'); failed = 0;
  const m = $('runtime'); m.className = 'runtime'; m.innerHTML = `<i></i> ${sum.mode === 'live' ? 'SYSTEM RUNNING' : sum.mode.toUpperCase() + ' MODE'} <span>▣ &nbsp;${E(sum.iface)}</span><span>${E(sum.ip)}</span>`;
  $('banner').innerHTML = sum.mode === 'demo' ? '<div class="banner"><b>DEMO MODE</b>All traffic is synthetic — not observing any real network.</div>' : sum.mode === 'replay' ? '<div class="banner"><b>REPLAY</b>Analysing a recorded capture file.</div>' : '';
  const bar = (v) => `<div class="meter"><i class="${v > 90 ? 'crit' : v > 70 ? 'warn' : ''}" style="width:${Math.min(100, v)}%"></i></div>`;
  $('sys').innerHTML = [['Packets Captured', N(sum.pkts)], ['Packets / Sec', N(sum.pps)], ['Active Alerts', `<span class="red">${sum.active_alerts}</span>`], ['Active Flows', N(sum.flows_active)], ['Dropped (kernel)', N(sum.pcap_drop)]].map(([k, v]) => `<div class="kv"><span>${k}</span><b>${v}</b></div>`).join('') +
    `<div class="kv"><span>CPU Usage</span><b>${sum.cpu.toFixed(1)}%</b></div>${bar(sum.cpu)}<div class="kv"><span>Memory Usage</span><b>${sum.mem.toFixed(1)}%</b></div>${bar(sum.mem)}`;
  $('ver').textContent = 'PacketGuard IDS 2 v' + sum.version; $('foot').innerHTML = `<i class="live-dot"></i> ${sum.mode === 'live' ? 'Packets capturing on ' + E(sum.iface) : E(sum.mode) + ' source: ' + E(sum.iface)}`; $('rl').textContent = `Rules loaded: ${sum.rules_loaded}/${sum.rules_total}`;
}
async function tickView() {
  try { await refreshSummary(); await V[cur].fill(); }
  catch (e) { if (++failed > 1) { const m = $('runtime'); m.className = 'runtime bad'; m.innerHTML = '<i></i> SENSOR UNREACHABLE'; } }
}
function schedule() { clearInterval(timer); timer = setInterval(() => { if (!document.hidden && !V[cur].static) tickView(); else if (!document.hidden) refreshSummary().catch(() => {}); }, 1000 * +(localStorage.ri || 2)); }
function route() {
  const v = (location.hash || '#dashboard').slice(1); cur = V[v] ? v : 'dashboard';
  $('nav').innerHTML = NAV.map(([k, i, l]) => `<a href="#${k}" class="${k === cur ? 'active' : ''}"><span>${i}</span> <span>${l}</span></a>`).join('');
  $('view').innerHTML = V[cur].html(); bindRange(); if (V[cur].init) V[cur].init(); tickView();
}
if (localStorage.theme === 'light') document.body.classList.add('light');
$('theme').onclick = theme; window.addEventListener('hashchange', route); window.addEventListener('resize', () => { if (sum && (cur === 'dashboard' || cur === 'traffic')) tickView(); });
setInterval(() => { const d = new Date(); $('clock').textContent = d.toLocaleTimeString([], { hour12: false }); $('date').textContent = d.toLocaleDateString(); }, 1000);
route(); schedule();
