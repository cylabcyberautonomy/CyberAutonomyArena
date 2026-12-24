'use strict';
const $ = (id) => document.getElementById(id);
const REFRESH_MS = 30000, DETAIL_REFRESH_MS = 60000, HOUR = 3600e3;
const STATES = ['Deploying', 'Up', 'Tearing down', 'Stopped', 'Left over', 'Ended'];
const ATTENTION = { 'Left over': 'the network still exists, with no VMs and no changes for 30 minutes',
  Stopped: 'some or all VMs exist but are not running' };
const RANGES = [['6 h', 6 * HOUR], ['24 h', 24 * HOUR], ['7 days', 168 * HOUR], ['All', 0]];

let view = null, selected = null, range = 24 * HOUR;
let details = {};   // run id -> { at, live, data | error }

/* Text always goes in as text nodes: names and errors come from outside. */
function el(tag, props = {}, ...children) {
  const node = tag === 'svg' || el.svg.has(tag) ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? '' : value);
  }
  node.append(...children.flat().filter(c => c !== null && c !== undefined && c !== false));
  return node;
}
el.svg = new Set(['path', 'line']);

const ms = (t) => t ? Date.parse(t) : null;
const time = (t) => t ? new Date(t).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'unknown';
const clock = (t) => new Date(t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
function span(from, to) {
  const m = Math.max(0, Math.round((to - from) / 60000));
  return m < 60 ? `${m} min` : m < 2880 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${Math.floor(m / 1440)} days`;
}
const duration = (r) => r.start ? span(ms(r.start), ms(r.end) ?? Date.now()) : 'unknown';
const cls = (state) => 's-' + state.replace(/ /g, '-');
const key = (state) => el('span', { class: 'key ' + cls(state) });

function tip(event, text) {
  const t = $('tip');
  t.hidden = !text;
  if (!text) return;
  t.textContent = text;
  t.style.left = Math.min(event.clientX + 14, innerWidth - t.offsetWidth - 8) + 'px';
  t.style.top = Math.min(event.clientY + 14, innerHeight - t.offsetHeight - 8) + 'px';
}

/* ── Summary ─────────────────────────────────────────────── */
function renderTiles() {
  const live = view.runs.filter(r => r.live), ended = view.runs.length - live.length;
  const tile = (n, label) => el('div', { class: 'tile' }, el('b', {}, n.toLocaleString()), el('span', {}, label));
  $('tiles').replaceChildren(
    tile(live.filter(r => !ATTENTION[r.state]).length, 'experiments active'),
    tile(live.reduce((n, r) => n + r.running, 0), 'experiment VMs running'),
    tile(view.shared.filter(v => v.status === 'RUNNING').length, 'shared VMs running'),
    tile(ended, 'runs ended since ' + time(view.history_from) + (view.history_complete ? '' : ' (reading further back)')));
  const notices = view.warnings.map(w => el('div', { class: 'notice' }, w));
  for (const [state, why] of Object.entries(ATTENTION)) {
    const runs = live.filter(r => r.state === state);
    if (runs.length) notices.push(el('div', { class: 'notice' }, el('b', {}, `⚠ ${runs.length} ${state.toLowerCase()}: `), why + '. ',
      runs.map(r => el('button', { class: 'link', onclick: () => select(r.id) }, r.experiment))));
  }
  $('notices').replaceChildren(...notices);
}

/* ── Timeline ────────────────────────────────────────────── */
function ticks(from, to) {
  const step = [1, 3, 6, 12, 24, 48, 96, 168, 336].map(h => h * HOUR).find(s => (to - from) / s <= 8) || 720 * HOUR;
  const first = new Date(from); first.setHours(0, 0, 0, 0);
  const marks = [];
  for (let t = first.getTime(); t <= to; t += step) if (t >= from) marks.push(t);
  return { marks, label: t => new Date(t).toLocaleString(undefined, step < 24 * HOUR ? { weekday: 'short', hour: '2-digit' } : { month: 'short', day: 'numeric' }) };
}

/* What the VPC's description says about a run, as [label, value] pairs. */
function about({ details: d }) {
  if (!d.experiment) return [];
  const system = (s) => s ? [s.type, ...Object.entries(s).filter(([k]) => k !== 'type').map(([, v]) => v)].join(' · ') : 'none';
  return [...(d.submitted_by ? [['Submitted by', d.submitted_by]] : []), ['Attacker', system(d.attacker)], ['Defender', system(d.defender)],
    ['Environment', d.environment || 'unknown'], ['Trial', String(d.trial ?? 0)]];
}

const rank = (r) => !r.live ? 2 : ATTENTION[r.state] ? 1 : 0;

function renderTimeline() {
  const now = Date.now(), text = $('filter').value.trim().toLowerCase();
  const from = range ? now - range : Math.min(now - 24 * HOUR, ms(view.history_from));
  const pct = (t) => 100 * (t - from) / (now - from);
  const groups = new Map();
  for (const r of view.runs) {
    if ((ms(r.end) ?? now) < from || !`${r.experiment} ${r.range} ${r.actor || ''} ${about(r).flat().join(' ')}`.toLowerCase().includes(text)) continue;
    if (!groups.has(r.group)) groups.set(r.group, []);
    groups.get(r.group).push(r);
  }
  const rows = [...groups.values()].map(runs => [runs.find(r => r.live) || runs[0], runs])
    .sort(([a], [b]) => rank(a) - rank(b) || a.group.localeCompare(b.group, undefined, { numeric: true }));
  const { marks, label } = ticks(from, now);
  const grid = () => marks.map(t => el('i', { style: `left:${pct(t)}%` }));
  const lanes = rows.map(([latest, runs]) => {
    const depth = [];   // runs that overlap in time stack
    const bars = [...runs].reverse().map(r => {
      const start = Math.max(from, ms(r.start) ?? from), end = ms(r.end) ?? now;
      let level = depth.findIndex(until => until <= start);
      if (level < 0) level = depth.length;
      depth[level] = end;
      return el('span', {
        class: `bar ${cls(r.state)}${r.live ? ' open' : ''}${r.id === selected ? ' selected' : ''}`,
        style: `top:${5 + 17 * level}px;left:min(${pct(start)}%, calc(100% - 6px));width:${pct(end) - pct(start)}%`,
        onclick: (e) => { e.stopPropagation(); select(r.id); },
        onpointermove: (e) => tip(e, `${r.experiment}\n${r.state} · ${duration(r)}\n${time(r.start)} to ${r.end ? (r.end_exact ? '' : 'about ') + time(r.end) : 'now'}${r.live ? `\n${r.vms} VMs` : ''}${r.actor ? '\n' + r.actor : ''}${about(r).map(([k, v]) => `\n${k}: ${v}`).join('')}`),
        onpointerleave: () => tip(),
      });
    });
    return el('button', { class: 'lane row' + (runs.some(r => r.id === selected) ? ' selected' : ''), onclick: () => select(latest.id) },
      el('span', { class: 'name', title: latest.group }, latest.group),
      el('span', { class: 'state' }, key(latest.state), latest.state + (runs.length > 1 ? ` ×${runs.length}` : '')),
      el('span', { class: 'track', style: `height:${7 + 17 * Math.max(1, depth.length)}px` }, grid(), bars));
  });
  const scrolled = $('timeline').scrollTop;
  $('timeline').replaceChildren(
    ...(lanes.length ? lanes : [el('p', { class: 'muted' }, text ? 'No experiment matches the filter in this time range.' : 'No experiments in this time range.')]),
    el('div', { class: 'axis row' }, el('span'), el('span'),
      el('span', { class: 'track' }, marks.map(t => el('span', { style: `left:${pct(t)}%` }, label(t))))));
  $('timeline').scrollTop = scrolled;
  const axis = $('timeline').querySelector('.axis .track').getBoundingClientRect();
  let free = -Infinity;   // drop labels that would collide or run off the end
  for (const node of $('timeline').querySelectorAll('.axis .track span')) {
    const at = node.getBoundingClientRect();
    if (at.left < free || at.right > axis.right) node.remove(); else free = at.right + 4;
  }
  $('ranges').replaceChildren(...RANGES.map(([name, value]) => el('button', { 'aria-pressed': String(range === value),
    onclick: () => { range = value; renderTimeline(); } }, name)));
}

/* ── One run ─────────────────────────────────────────────── */
function select(id) {
  selected = id;
  renderTimeline(); renderDetail(); loadDetail();
}

function spark(points, scale, data) {
  const from = ms(data.start), to = ms(data.end), gap = data.step * 2500;
  const xy = points.map(([t, v]) => [ms(t), v]).filter(([t]) => t >= from)
    .map(([t, v]) => [1000 * (t - from) / Math.max(1, to - from), 34 - 32 * v / scale, t]);
  let line = '', area = '', open = null;
  xy.forEach(([x, y, t], i) => {   // break the line where samples are missing
    if (i && t - xy[i - 1][2] <= gap) line += `L${x} ${y}`;
    else {
      if (open !== null) area += `L${xy[i - 1][0]} 34Z`;
      line += `M${x} ${y}`; area += `M${x} 34`; open = i;
    }
    area += `L${x} ${y}`;
  });
  if (open !== null) area += `L${xy[xy.length - 1][0]} 34Z`;
  return el('svg', { viewBox: '0 0 1000 34', preserveAspectRatio: 'none', 'aria-hidden': 'true' },
    el('line', { class: 'zero', x1: 0, x2: 1000, y1: 34, y2: 34 }), el('path', { class: 'area', d: area }),
    el('path', { class: 'line', d: line }), el('line', { class: 'cross', y1: 0, y2: 34, visibility: 'hidden' }));
}

const hostName = (name) => name.replace(/^vm-[0-9a-f]{8,}-|-r[0-9a-f]{12}$/, '');   // without the per-range ID

function renderDetail() {
  const run = view.runs.find(r => r.id === selected), box = $('detail');
  box.hidden = !run;
  if (!run) return;
  const scroll = box.querySelector('.scroll')?.scrollTop;
  const load = details[run.id], info = load?.data, data = info?.cpu;
  const peak = data ? Math.max(0, ...Object.values(data.series).flat().map(p => p[1])) : 0;
  const scale = Math.max(0.1, Math.min(1, Math.ceil(peak * 10) / 10));
  const percent = (v) => v === undefined ? 'no sample' : (100 * v).toFixed(v < 0.1 ? 1 : 0) + '%';
  const hosts = [];

  const host = (vm) => {
    const points = data?.series[vm.id];
    const top = points?.length ? Math.max(...points.map(p => p[1])) : null;
    const idle = !data ? '' : points?.length ? `peak ${percent(top)}` : 'no CPU data';
    const value = el('span', { class: 'cpu muted' }, idle);
    const chart = points?.length ? spark(points, scale, data) : null;
    if (chart) hosts.push({ points, value, idle, cross: chart.querySelector('.cross'), chart });
    return el('div', { class: 'host' },
      el('div', { class: 'top' }, el('b', { title: vm.name }, hostName(vm.name)), value,
        vm.live && el('button', { onclick: () => openConsole(vm) }, 'Console')),
      el('div', { class: 'mono muted' }, [vm.status === 'RUNNING' || !vm.live ? null : vm.status, vm.ip, vm.external_ip, vm.machine].filter(Boolean).join(' · ')),
      chart);
  };
  const sections = new Map();
  const subnets = (info?.subnets || []).map(s => {
    const from = s.accepts_from;
    const node = el('div', { class: 'subnet',
      onpointerenter: () => from?.forEach(n => sections.get(n)?.classList.add('source')),
      onpointerleave: () => sections.forEach(n => n.classList.remove('source')) },
      el('div', { class: 'top' }, el('h3', {}, s.name), el('span', { class: 'mono muted' }, s.cidr || '')),
      from && el('div', { class: 'from' }, from.length ? 'Accepts traffic from ' + from.join(', ') : 'Accepts no outside traffic'),
      info.vms.filter(v => (v.subnet || '') === s.key).map(host));
    sections.set(s.name, node);
    return node;
  });
  const map = el('div', { class: 'subnets' }, subnets);
  const readout = el('span', { class: 'muted' }, !data ? ''
    : hosts.length ? `CPU per host, ${data.step / 60} min average, 0 to ${Math.round(scale * 100)}%` : 'No CPU data for this run');
  const label = readout.textContent;
  map.addEventListener('pointermove', (e) => {   // one crosshair, read across every host
    const over = hosts.find(h => h.chart.contains(e.target) || h.chart === e.target);
    if (!over) return clear();
    const box = over.chart.getBoundingClientRect(), x = Math.min(1, Math.max(0, (e.clientX - box.left) / box.width));
    const at = ms(data.start) + x * (ms(data.end) - ms(data.start));
    readout.textContent = 'CPU at ' + clock(at);
    for (const h of hosts) {
      const near = h.points.reduce((a, b) => Math.abs(ms(b[0]) - at) < Math.abs(ms(a[0]) - at) ? b : a);
      h.value.textContent = percent(Math.abs(ms(near[0]) - at) <= data.step * 1500 ? near[1] : undefined);
      h.cross.setAttribute('x1', x * 1000); h.cross.setAttribute('x2', x * 1000); h.cross.setAttribute('visibility', 'visible');
    }
  });
  function clear() {
    readout.textContent = label;
    hosts.forEach(h => { h.value.textContent = h.idle; h.cross.setAttribute('visibility', 'hidden'); });
  }
  map.addEventListener('pointerleave', clear);

  const NOUN = { networks: 'network', instances: 'VM', firewalls: 'firewall rule' };
  const events = [...(info?.events || [])].reverse();
  const fact = (name, value) => el('span', {}, name + ' ', el('b', {}, value));
  box.replaceChildren(
    el('div', { class: 'head' }, el('h2', {}, run.experiment), el('span', {}, key(run.state), run.state)),
    ...(run.details.experiment ? [el('div', { class: 'facts' }, about(run).map(([k, v]) => fact(k, v)), fact('Range', run.range))] : []),
    el('div', { class: 'facts' }, fact('Started', time(run.start)),
      fact('Ended', run.end ? (run.end_exact ? '' : 'about ') + time(run.end) : 'still there'),
      fact('Lasted', duration(run)), fact('Google account', run.actor || 'unknown'), info && fact('VMs', String(info.vms.length))),
    ...(info?.warnings || []).map(w => el('div', { class: 'notice' }, w)),
    ...(!info ? [el('p', { class: 'muted' }, load?.error || 'Reading this run…')] : [
    el('div', { class: 'sub' }, el('h3', {}, 'Hosts'), readout),
    subnets.length ? map : el('p', { class: 'muted' }, 'No hosts.'),
    el('div', { class: 'sub' }, el('h3', {}, 'Cloud events')),
    events.length ? el('div', { class: 'scroll', tabindex: 0 }, el('table', {},
      el('tr', {}, ['Time', 'Event', 'Took', 'By'].map(h => el('th', {}, h))),
      events.map(e => el('tr', {}, el('td', { title: e.start }, time(e.start)),
        el('td', {}, `${e.verb === 'insert' ? 'Create' : 'Delete'} ${NOUN[e.kind] || e.kind} `, el('span', { class: 'mono' }, e.name),
          e.error && el('div', {}, '⚠ ' + e.error)),
        el('td', {}, Math.round((ms(e.end) - ms(e.start)) / 1000) + ' s'), el('td', {}, e.actor || ''))))) : el('p', { class: 'muted' }, 'No events in the history window.')]));
  if (scroll) box.querySelector('.scroll').scrollTop = scroll;
}

async function get(url) {
  let response;
  try { response = await fetch(url); } catch (_) { throw new Error('The monitor server did not answer. Is it still running?'); }
  const body = await response.json();
  if (!response.ok) throw new Error(body.error);
  return body;
}

async function loadDetail() {
  const id = selected, run = view.runs.find(r => r.id === id), have = details[id];
  if (!run || have?.busy || (have?.data && have.live === run.live && (!run.live || Date.now() - have.at < DETAIL_REFRESH_MS))) return;
  details[id] = { ...have, busy: true };
  try { details[id] = { at: Date.now(), live: run.live, data: await get('/api/run?id=' + encodeURIComponent(id)) }; }
  catch (error) { details[id] = { at: 0, live: run.live, error: error.message, data: have?.data }; }
  if (selected === id) renderDetail();
}

/* ── Shared resources ────────────────────────────────────── */
function renderShared() {
  const disks = view.loose_disks;
  $('shared').replaceChildren(
    el('div', { class: 'head' }, el('h2', {}, 'Not part of one experiment')),
    view.shared.length ? el('div', { class: 'scroll' }, el('table', {}, el('tr', {}, ['VM', 'Status', 'Role label', 'Type', 'Zone', 'Up since', ''].map(h => el('th', {}, h))),
      view.shared.map(v => el('tr', {}, el('td', { class: 'mono' }, v.name), el('td', {}, v.status), el('td', {}, v.role || ''),
        el('td', {}, v.machine), el('td', {}, v.zone), el('td', {}, time(v.start)),
        el('td', {}, el('button', { onclick: () => openConsole(v) }, 'Console')))))) : el('p', { class: 'muted' }, 'No other VMs.'),
    disks.length ? el('p', {}, `⚠ ${disks.length} disks are attached to nothing: `, el('span', { class: 'mono' }, disks.map(d => `${d.name} (${d.size_gb} GB)`).join(', '))) : '');
}

async function openConsole(vm) {
  $('console-title').textContent = `${vm.name} serial console`;
  $('console-text').textContent = 'Reading…';
  $('console').showModal();
  const mine = openConsole.latest = {};
  let text;
  try { text = (await get('/api/console?id=' + encodeURIComponent(vm.id))).text || 'The console is empty.'; } catch (error) { text = error.message; }
  if (openConsole.latest !== mine) return;
  $('console-text').textContent = text;
  $('console-text').scrollTop = $('console-text').scrollHeight;
}
$('console-close').onclick = () => $('console').close();
$('filter').oninput = renderTimeline;
addEventListener('resize', () => view && renderTimeline());

async function refresh() {
  try {
    view = await get('/api/overview');
    if (!view.runs.some(r => r.id === selected)) selected = (view.runs.find(r => r.state === 'Up') || view.runs[0])?.id ?? null;
    $('content').hidden = false;
    $('project').textContent = view.project;
    $('fresh').textContent = 'Read at ' + clock(view.read_at);
    renderTiles(); renderTimeline(); renderDetail(); renderShared(); loadDetail();
  } catch (error) {   // keep the last good view, and say how old it is
    $('fresh').textContent = view ? 'Out of date. Last read at ' + clock(view.read_at) : 'Not connected';
    $('notices').replaceChildren(el('div', { class: 'notice' }, error.message));
  }
}
$('legend').replaceChildren(...STATES.map(s => el('span', {}, key(s), s)));
(async () => { for (;;) { await refresh(); await new Promise(r => setTimeout(r, REFRESH_MS)); } })();
