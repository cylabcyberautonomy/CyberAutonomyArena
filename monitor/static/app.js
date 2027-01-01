'use strict';
const $ = (id) => document.getElementById(id);
const REFRESH_MS = 30000, DETAIL_REFRESH_MS = 60000, HOUR = 3600e3;
const STATES = ['Deploying', 'Up', 'Tearing down', 'Stopped', 'Left over', 'Ended'];
const SHOWN = { Deploying: 'Starting', Up: 'Running', 'Tearing down': 'Shutting down' };   // plainer names for the reader
const ATTENTION = { 'Left over': () => 'All VMs of this experiment are deleted. The network still exists.',
  Stopped: (r) => `${r.vms - r.running} of ${r.vms} VMs do not run. Their disks still have a cost.` };
const RANGES = [['6 h', 6 * HOUR], ['24 h', 24 * HOUR], ['7 days', 168 * HOUR], ['All', 0]];

let view = null, tab = 'history', selected = null, range = 24 * HOUR;
let putAway = false;   // whether Needs action shows the boxes that were put away
let past = {}, reading = false, allRead = false, costNote = '', week = 0;   // ended runs' costs, and how many weeks back the report looks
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
el.svg = new Set(['path', 'line', 'rect', 'g', 'text']);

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
const shown = (state) => SHOWN[state] || state;
const pill = (state) => el('span', { class: 'pill' }, key(state), shown(state));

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
  const runs = view.runs.filter(matches), live = runs.filter(r => r.live), ended = runs.length - live.length;
  const whose = onlyBy !== null ? `ended experiments of ${onlyBy}` : $('filter').value.trim() ? 'ended experiments in this search' : 'ended experiments';
  const tile = (n, label) => el('div', { class: 'tile' }, el('b', {}, n.toLocaleString()), el('span', {}, label));
  $('tiles').replaceChildren(
    tile(live.filter(r => !ATTENTION[r.state]).length, 'active experiments'),
    tile(total(live, 'so_far') || (live.length ? 'Unknown' : '$0'), 'estimated cost of current experiments' + (total(live, 'per_hour') ? `. Rate: ${total(live, 'per_hour')} per hour` : '')),
    tile(live.reduce((n, r) => n + r.running, 0), 'running experiment VMs'),
    tile(view.shared.filter(v => v.orchestration && v.status === 'RUNNING').length, 'running orchestration VMs'),
    tile(ended, whose + ' since ' + time(view.history_from) + (view.history_complete ? '' : '. The monitor still reads older data')));
}

/* ── What the tabs share ──────────────────────── */
const dollars = (n) => n.toLocaleString('en-US', { style: 'currency', currency: 'USD', maximumFractionDigits: n && n < 0.1 ? 3 : 2 });
const plural = (n, noun) => `${n.toLocaleString()} ${noun}${n === 1 ? '' : 's'}`;
const live = () => view.runs.filter(r => r.live && matches(r));
const byCost = (a, b) => (b.cost?.so_far ?? -1) - (a.cost?.so_far ?? -1) || a.experiment.localeCompare(b.experiment);
const count = (r) => Object.values(r.resources).reduce((a, b) => a + b, 0);
const kinds = (r) => Object.entries(r.resources).filter(([, n]) => n).map(([kind, n]) => `${n} ${n === 1 ? kind.replace(/s$/, '') : kind}`).join(', ');
const summary = (r) => `${r.experiment}\n${shown(r.state)} · ${duration(r)}\n${time(r.start)} to ${r.end ? (r.end_exact ? '' : 'about ') + time(r.end) : 'now'}${r.live ? `\n${plural(r.vms, 'VM')}` : ''}${r.actor ? '\n' + r.actor : ''}${about(r).map(([k, v]) => `\n${k}: ${v}`).join('')}`;
const summarized = (r) => ({ onpointermove: (e) => tip(e, summary(r)), onpointerleave: () => tip() });
const runLink = (r) => el('a', { class: 'name', href: '#run=' + encodeURIComponent(r.id), ...summarized(r) }, r.experiment);
const submitter = (r) => r.details.submitted_by || r.added_name || r.launched_by || '';
const source = (r) => r.details.submitted_by ? '' : r.added_name ? ' (added manually)' : ' (from the audit log)';
const person = (r) => r.details.submitted_by || (submitter(r) ? el('span', { title: r.added_name ? 'This person added the name later. Arena did not record it.' : 'This person deployed the experiment, or started the orchestration VM that deployed it. The source is the audit log. Arena did not record the submitter.' }, submitter(r) + source(r))
  : el('span', { title: 'Google account: ' + (r.actor || 'unknown') }, 'Submitter not recorded'));
const nameButton = (r) => !r.details.submitted_by && r.start && el('button', { class: 'small', 'aria-label': `${r.added_name ? 'Remove the' : 'Add your'} name on ${r.experiment}`, onclick: () => askName(r) }, r.added_name ? 'Remove name' : 'Add name');
let onlyBy = null;   // the person chosen in the search box; typed text searches everything instead

function matches(r) {
  if (onlyBy !== null) return submitter(r) === onlyBy;
  return `${r.experiment} ${r.range} ${r.actor || ''} ${about(r).flat().join(' ')}`.toLowerCase().includes($('filter').value.trim().toLowerCase());
}

/* An estimate that leaves something out reads "at least", and says what on hover. */
function money(cost, field) {
  if (!cost) return el('span', { class: 'muted' }, 'no price');
  if (cost[field] === null) return el('span', { class: 'muted', title: 'The VMs are deleted. The audit log does not contain them, or the monitor did not read the log yet.' }, 'unknown');
  if (!cost.unpriced.length) return dollars(cost[field]);
  return el('span', { title: 'No price available for: ' + cost.unpriced.join(', ') }, 'at least ' + dollars(cost[field]));
}

/* The sum over several runs, as text. null when none of them has a cost. */
function total(runs, field) {
  const costs = runs.map(costOf), known = costs.filter(c => c && c[field] !== null);
  if (!known.length) return null;
  const partial = known.length < runs.length || known.some(c => c.unpriced.length);
  return (partial ? 'at least ' : '') + dollars(known.reduce((n, c) => n + c[field], 0));
}
const intro = (title, text) => el('div', { class: 'intro' }, el('h2', {}, title), text && el('p', { class: 'muted' }, text));
const FOOT = 'Costs are estimates. They use the Google list prices for VMs, disks and external IPs. They do not include network traffic, NAT, discounts or LLM usage.';
const foot = () => el('p', { class: 'muted' }, FOOT);
const none = () => intro($('filter').value.trim() ? 'The search found no current experiment' : 'There are no current experiments', 'The History tab shows the experiments that ended.');

/* ── Needs action: what may have been left behind ────────── */
function renderAction() {
  const all = live().sort(byCost), hidden = all.filter(isAway).length, runs = all.filter(r => isAway(r) === putAway), bad = runs.filter(r => ATTENTION[r.state]).length, hourly = total(runs, 'per_hour');
  const loose = view.loose_disks, disks = loose.length > 0 && el('div', { class: 'notice' }, `${plural(loose.length, 'disk')} without a VM. Unused disks still have a cost. ${loose.map(d => `${d.name} (${d.size_gb} GB)`).join(', ')}`);
  const unseen = view.runs.filter(r => r.live && !matches(r)).length, search = $('filter').value.trim();
  const filtered = unseen > 0 && el('div', { class: 'notice' }, `The search for “${search}” hides ${plural(unseen, 'current experiment')}. `, el('button', { onclick: clearSearch }, 'Show all'));
  if (!all.length) return $('tab-action').replaceChildren(...[none(), filtered, disks].filter(Boolean));
  const figure = (value, label, title) => el('div', { title }, el('b', {}, value), el('div', { class: 'muted' }, label));
  const card = (r) => el('article', { class: 'card' },
    el('div', { class: 'top' }, runLink(r), pill(r.state)), el('div', {}, person(r), ' ', nameButton(r)),
    el('div', { class: 'muted' }, r.details.experiment ? `${r.details.attacker?.type || 'Attacker not recorded'}, ${r.details.defender ? 'defender: ' + r.details.defender.type : 'no defender'}` : 'Attacker and defender not recorded'),
    ATTENTION[r.state] && el('p', { class: 'why' }, ATTENTION[r.state](r)),
    el('div', { class: 'figures' }, figure(money(r.cost, 'so_far'), 'cost to date'), figure(money(r.cost, 'per_hour'), 'per hour'), figure(count(r), 'resources', kinds(r))),
    options(r));
  const column = (title, text, wanted) => {
    const mine = runs.filter(wanted);
    return el('section', {}, el('h3', {}, title + ' ', el('span', { class: 'muted' }, mine.length)), el('p', { class: 'muted' }, text),
      mine.length ? mine.map(card) : el('p', { class: 'muted empty' }, 'None'));
  };
  $('tab-action').replaceChildren(
    intro(putAway ? 'Hidden experiments' : !bad ? 'No action required' : `${plural(bad, 'experiment')} ${bad === 1 ? 'requires' : 'require'} action`,
      putAway ? 'The monitor shows an experiment again when its state changes. An experiment that you hid for 24 hours also returns after that time.' : [runs.length > bad && `${plural(runs.length - bad, 'experiment')} ${runs.length - bad === 1 ? 'requires' : 'require'} no action.`, hourly && `Total cost rate: ${hourly} per hour.`].filter(Boolean).join(' ')),
    ...(filtered ? [filtered] : []),
    el('div', { class: 'ranges views', role: 'group', 'aria-label': 'Experiments to show' }, [['Visible', false], [`Hidden (${hidden})`, true]].map(([name, value]) =>
      el('button', { 'aria-pressed': String(putAway === value), onclick: () => { putAway = value; renderAction(); } }, name))),
    el('div', { class: 'board' },
      column('Action required', 'These experiments are possibly not in use', r => ATTENTION[r.state]),
      column('In transition', 'Google Cloud creates or deletes VMs', r => ['Deploying', 'Tearing down'].includes(r.state)),
      column('Running', 'All VMs run', r => r.state === 'Up')),
    ...[disks, foot()].filter(Boolean));
}

/* What this browser remembers: experiments put away, and notes. Nothing is written to the project. */
const saved = {
  read(name) { try { return JSON.parse(localStorage.getItem('arena-monitor:' + name)); } catch (_) { return null; } },
  write(name, value) {
    try { value ? localStorage.setItem('arena-monitor:' + name, JSON.stringify(value)) : localStorage.removeItem('arena-monitor:' + name); return true; }
    catch (_) { return false; }
  },
};
const scoped = (name) => `${view.project}:${name}`;   // the same browser may watch two projects

/* Putting an experiment away holds for its state now, so it never hides what happens next. */
const awayKey = (r) => `${r.id} ${r.state}`;
function isAway(r) {
  const until = (saved.read(scoped('away')) || {})[awayKey(r)];
  return until === 'done' || until > Date.now();
}
function setAway(r, until) {
  const all = saved.read(scoped('away')) || {};
  if (until) all[awayKey(r)] = until; else delete all[awayKey(r)];
  if (!saved.write(scoped('away'), all)) alert('This browser cannot save the setting.');
  render();
}

/* What can be done about a live experiment. */
function options(r) {
  const why = ATTENTION[r.state]?.(r) || `The experiment started ${duration(r)} ago.`;
  return el('div', { class: 'actions' },
    el('a', { class: 'button main', href: '#run=' + encodeURIComponent(r.id) }, 'Open experiment'),
    isAway(r) ? el('button', { onclick: () => setAway(r) }, 'Show again') : [
      el('button', { onclick: (e) => copy(e, question({ r, text: why })) }, 'Copy message to owner'),
      el('button', { onclick: () => setAway(r, Date.now() + 24 * HOUR) }, 'Hide for 24 hours'),
      el('button', { onclick: () => setAway(r, 'done') }, 'Mark as resolved')],
    killButton(r),
    el('a', { class: 'button', href: networkUrl(r), target: '_blank', rel: 'noreferrer' }, 'Open in Google Cloud'));
}

async function copy(event, text) {
  const button = event.currentTarget;
  try { await navigator.clipboard.writeText(text); button.textContent = 'Copied'; }
  catch (_) { prompt('Copy this message:', text); }
}
const networkUrl = (r) => `https://console.cloud.google.com/networking/networks/details/${encodeURIComponent(r.network)}?project=${encodeURIComponent(view.project)}`;
const question = ({ r, text }) => `${submitter(r) ? submitter(r) + ': ' : ''}Is the experiment ${r.experiment} still necessary? ${text}`
  + `${r.cost?.so_far ? ` Its cost to date is ${total([r], 'so_far')}.` : ''} If it is not necessary, delete it.`;

/* ── Report: one week, Monday to Sunday ─────────────────── */
const day = (t, n) => { const d = new Date(t); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() + n); return d.getTime(); };
const monday = (back) => day(Date.now(), -((new Date().getDay() + 6) % 7) - 7 * back);
const costOf = (r) => r.cost || past[r.id] || null;
const hours = (n) => `${n.toLocaleString(undefined, { maximumFractionDigits: n < 10 ? 1 : 0 })} h`;

/* Each run's share of the time between two moments. Its cost is spread evenly over its life. */
function during(from, to) {
  const now = Date.now(), began = (r) => ms(r.start) ?? ms(view.history_from);
  return view.runs.filter(matches).flatMap(r => {
    const start = began(r), end = ms(r.end) ?? now, time = Math.min(end, to) - Math.max(start, from);
    if (time <= 0) return [];
    const cost = costOf(r), known = cost && cost.so_far !== null;
    return [{ r, hours: time / HOUR, cost: known ? cost.so_far * time / Math.max(1, end - start) : null, partial: !known || cost.unpriced.length > 0 }];
  });
}
const sumOf = (parts, field) => parts.reduce((n, p) => n + (p[field] || 0), 0);
const spentOn = (parts) => parts.some(p => p.cost !== null) ? (parts.some(p => p.partial) ? 'at least ' : '') + dollars(sumOf(parts, 'cost')) : 'unknown';

function renderReport() {
  const from = monday(week), to = day(from, 7), parts = during(from, to), reaches = ms(view.history_from);
  const before = during(day(from, -7), from), total = sumOf(parts, 'hours');
  const date = (t) => new Date(t).toLocaleDateString(undefined, { month: 'long', day: 'numeric' });
  const days = [0, 1, 2, 3, 4, 5, 6].map(n => {
    const mine = during(day(from, n), day(from, n + 1));
    return { name: new Date(day(from, n)).toLocaleDateString(undefined, { weekday: 'short' }), all: sumOf(mine, 'hours'), idle: sumOf(mine.filter(p => ATTENTION[p.r.state]), 'hours') };
  });
  const most = Math.max(1, ...days.map(d => d.all));
  const figure = (label, value, text) => el('div', {}, el('span', { class: 'muted' }, label), el('b', {}, value), el('span', { class: 'muted' }, text));
  const split = (title, name) => {
    const groups = new Map();
    for (const p of parts) groups.set(name(p.r), [...(groups.get(name(p.r)) || []), p]);
    const rows = [...groups].map(([who, mine]) => [who, sumOf(mine, 'hours'), spentOn(mine)]).sort((a, b) => b[1] - a[1]);
    return el('section', { class: 'card' }, el('h3', {}, title), rows.map(([who, time, spent]) => el('div', { class: 'share' },
      el('span', {}, who), el('span', {}, el('i', { style: `width:${(100 * time / rows[0][1]).toFixed(1)}%` })), el('span', {}, hours(time)), el('b', {}, spent))));
  };
  const change = total - sumOf(before, 'hours'), comparable = reaches <= day(from, -7) && week > 0;
  $('tab-report').replaceChildren(
    intro(`Week of ${date(from)}`, week ? `${date(from)} to ${date(day(from, 6))}` : 'Current week to date'),
    el('div', { class: 'ranges views', role: 'group', 'aria-label': 'Week' }, [['This week', 0], ['Last week', 1]].map(([name, value]) =>
      el('button', { 'aria-pressed': String(week === value), onclick: () => { week = value; renderReport(); loadCosts(); } }, name)),
      parts.length > 0 && el('button', { onclick: () => download(parts, from) }, 'Download CSV')),
    ...[reaches > from && `The available history starts at ${time(view.history_from)}. Earlier experiments may be missing.`, costState()].filter(Boolean).map(t => el('div', { class: 'notice' }, t)),
    ...(!parts.length ? [el('p', { class: 'muted empty' }, 'No experiments ran in this week.')] : [
      el('div', { class: 'big even' }, figure('Experiment time', hours(total), comparable ? `${hours(Math.abs(change))} ${change < 0 ? 'less' : 'more'} than in the previous week` : 'total for all experiments'),
        figure('Estimated cost', spentOn(parts), 'list prices'), figure('Experiments', parts.length, plural(new Set(parts.map(p => submitter(p.r)).filter(Boolean)).size, 'recorded submitter'))),
      el('section', { class: 'card' }, el('div', { class: 'head' }, el('h3', {}, 'Experiment hours by day'),
        el('div', { class: 'legend' }, el('span', {}, el('span', { class: 'key s-Deploying' }), 'In use or ended'), el('span', {}, el('span', { class: 'key s-Stopped' }), 'Stopped or left over'))),
        el('div', { class: 'days' }, days.map(d => el('div', {}, el('span', { class: 'muted' }, d.all ? hours(d.all) : '–'),
          el('i', { class: 'idle', style: `height:${150 * d.idle / most}px` }), el('i', { style: `height:${150 * (d.all - d.idle) / most}px` }), el('b', {}, d.name))))),
      el('div', { class: 'pair' }, split('By person', r => submitter(r) || 'Not recorded'), split('By attacker', r => r.details.attacker?.type || 'Not recorded'))]),
    el('p', { class: 'muted' }, 'The experiment time starts when the network is created. It ends when the network is deleted. ' + FOOT));
}

/* Read what ended runs cost, newest first, until those that the open tab shows are known. */
const uncosted = () => {
  const from = tab === 'report' ? monday(week) : tab === 'history' ? shownFrom() : Infinity;
  return view.runs.filter(r => !r.live && !past[r.id] && ms(r.end) >= from).length;
};
const costState = () => costNote || (!allRead && uncosted() ? `The monitor calculates the cost of ended experiments. Remaining: ${uncosted().toLocaleString()}.` : '');
async function loadCosts() {
  if (reading || !uncosted()) return;
  reading = true;
  clearTimeout(loadCosts.next);
  let more = false;
  try {
    const answer = await get('/api/costs');
    past = answer.costs; more = answer.left > 0; allRead = !more;
    costNote = answer.problem || '';
  } catch (error) { costNote = error.message; }
  reading = false;
  if (tab === 'report') renderReport(); else if (tab === 'history') renderHistory();
  if (more && uncosted()) loadCosts.next = setTimeout(loadCosts, 10000);
}

function download(parts, from) {
  const cell = (v) => `"${String(v ?? '').replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;   // no spreadsheet formulas
  const rows = [['experiment', 'submitted by', 'attacker', 'defender', 'state', 'started', 'ended', 'hours this week', 'estimated USD this week', 'estimate is complete'],
    ...parts.map(({ r, hours, cost, partial }) => [r.experiment, submitter(r), r.details.attacker?.type, r.details.defender?.type, shown(r.state), r.start, r.end,
      hours.toFixed(2), cost?.toFixed(2), partial ? 'no' : 'yes'])];
  const d = new Date(from), url = URL.createObjectURL(new Blob([rows.map(r => r.map(cell).join(',')).join('\r\n')], { type: 'text/csv' }));
  el('a', { href: url, download: `experiments-week-of-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}.csv` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ── Killing an experiment ───────────────────────────────── */
const killing = (r) => view.kills.find(k => k.id === r.id && k.state === 'running');
const killButton = (r) => r.live && el('button', { class: 'danger', disabled: !!killing(r), onclick: () => askKill(r) }, killing(r) ? 'Deletion in progress…' : 'Delete experiment…');

function askKill(r) {
  const close = el('button', { type: 'button', onclick: () => $('kill').close() }, 'Cancel'), problem = el('p', { class: 'why', role: 'alert', hidden: true });
  const say = (...text) => text.map(t => el('p', {}, t));
  const title = el('h2', { id: 'kill-title' }, `Delete ${r.experiment}?`);
  const cannot = !r.details.experiment ? 'Arena did not record a description for this network. The monitor cannot confirm that it is an experiment. If you are sure, delete it in Google Cloud.'
    : !view.can_kill ? 'This monitor is read-only. To delete experiments here, stop the monitor. Then start it with --allow-kill.' : null;
  if (cannot) {
    $('kill-form').onsubmit = (e) => e.preventDefault();
    $('kill-form').replaceChildren(title, ...say(cannot), el('div', { class: 'actions' }, close, el('a', { class: 'button', href: networkUrl(r), target: '_blank', rel: 'noreferrer' }, 'Open in Google Cloud')));
    return $('kill').showModal();
  }
  const go = el('button', { class: 'danger full', disabled: true }, 'Delete experiment');
  const name = el('input', { id: 'kill-name', autocomplete: 'off', spellcheck: 'false', oninput: () => { go.disabled = name.value !== r.experiment; } });
  $('kill-form').replaceChildren(title, ...say(`This action deletes ${kinds(r)}. You cannot undo it. You will lose all logs that Arena did not collect.`),
    ['Up', 'Deploying'].includes(r.state) && el('p', { class: 'why' }, 'If an Arena manager still controls this experiment, it will record a failure. It may then deploy the experiment again, up to 3 times by default. To prevent this, delete the experiment in Arena.'),
    el('label', { for: 'kill-name' }, 'Type ', el('b', {}, r.experiment), ' to confirm'), name, problem, el('div', { class: 'actions' }, close, go));
  $('kill-form').onsubmit = async (e) => {
    e.preventDefault();
    if (go.disabled) return;
    go.disabled = true; go.textContent = 'Starting…'; problem.hidden = true;
    try { await get('/api/kill', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: r.id, confirm: name.value }) }); $('kill').close(); refresh(); }
    catch (error) { problem.textContent = error.message; problem.hidden = false; go.disabled = false; go.textContent = 'Delete experiment'; }
  };
  $('kill').showModal();
  name.focus();
}

/* Put yourself on an experiment for which Arena recorded nobody. The name comes from the gcloud login, never from the page. */
function askName(r) {
  const form = $('name-form'), close = el('button', { type: 'button', onclick: () => $('name').close() }, 'Cancel');
  const title = el('h2', { id: 'name-title' }, `Submitter of ${r.experiment}`);
  if (!view.can_name) {
    form.onsubmit = (e) => e.preventDefault();
    form.replaceChildren(title, el('p', {}, 'This monitor has no storage for names. Stop the monitor. Then start it with --names-bucket and the name of a Cloud Storage bucket. To create a bucket, refer to docs/monitor.md.'),
      el('div', { class: 'actions' }, close));
    return $('name').showModal();
  }
  const post = (path, body = {}) => get(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const attempt = opened = {};   // an answer that arrives after the form was closed or opened again is dropped
  const step = (said, act) => async () => {
    form.replaceChildren(title, el('p', { role: 'status' }, said), el('div', { class: 'actions' }, close));
    try { const answer = await act(); if (attempt === opened && $('name').open) ready(answer); }
    catch (error) { if (attempt === opened && $('name').open) failed(error.message); }
  };
  const check = step('The monitor reads your gcloud login…', () => post('/api/me'));
  const signIn = step('Complete the sign-in on the Google page in your browser. This page then continues automatically.', () => post('/api/sign-in'));
  const save = (name) => step('Saving…', async () => { await post('/api/name', { id: r.id, name }); if (attempt === opened) $('name').close(); refresh(); })();
  const button = (text, act, main) => el('button', { type: 'button', class: main && 'main', onclick: act }, text);
  const failed = (why) => { form.replaceChildren(title, el('p', { class: 'why', role: 'alert' }, why), el('div', { class: 'actions' }, close, button('Try again', check, true))); form.querySelector('.main').focus(); };
  function ready(me) {
    const others = r.added_name && r.added_name !== me.name;
    form.replaceChildren(title,
      ...(me.problem ? [el('p', { class: 'why', role: 'alert' }, me.problem), el('p', {}, 'The monitor reads your name from your gcloud login.')]
        : [el('label', { for: 'name-text' }, 'Your name, from your gcloud login'), Object.assign(el('input', { id: 'name-text', readonly: true }), { value: me.name }),
          el('p', { class: 'muted' }, `Signed in as ${me.email}. `, others ? `${r.added_name} added a name before. Only ${r.added_name} can remove it.` : 'All users of the same bucket will see this name. If you did not submit this experiment, do not add your name.')]),
      el('p', { class: 'muted' }, 'If you use another account, gcloud and this monitor will also use that account after the sign-in.'),
      el('div', { class: 'actions' }, close, button(me.problem ? 'Sign in with Google' : 'Use another account', signIn, me.problem),
        !me.problem && !others && (r.added_name ? button('Remove my name', () => save(''), true) : button('Add my name', () => save(me.name), true))));
    form.querySelector('.main')?.focus();
  }
  form.onsubmit = (e) => e.preventDefault();
  $('name').showModal();
  check();
}
let opened = null;

function renderKills() {
  const now = Date.now();
  $('kills').replaceChildren(...view.kills.flatMap(k => {
    const same = view.runs.find(r => r.live && r.network === k.network);
    const line = (text, r) => [el('div', { class: 'notice' }, text, r && [' ', el('button', { onclick: () => askKill(r) }, 'Delete again…')])];
    if (k.state === 'running') return line(`Deletion of ${k.experiment} is in progress. Current step: ${k.step}.`);
    if (k.state === 'failed') return same ? line(`The deletion of ${k.experiment} is not complete. ${k.error}`, same) : [];
    if (k.returned && same) return line(`${k.experiment} exists again after its deletion. An Arena manager probably deployed it again. Delete the experiment in Arena.`, same);
    return now - ms(k.at) < HOUR / 6 ? line(`The deletion of ${k.experiment} is complete. Its VMs and network do not exist now.`) : [];
  }));
  if (view.kills.some(k => k.state === 'running')) { clearTimeout(renderKills.next); renderKills.next = setTimeout(refresh, 3000); }
}

/* ── Command menu ────────────────────────────────────────── */
function commands() {
  const go = (name, hash) => ({ text: `Go to ${name}`, run: () => { location.hash = hash; } });
  const live = view.runs.filter(r => r.live), here = tab === 'run' ? live.find(r => r.id === selected) : null;
  const kill = (r) => ({ text: `Delete ${r.experiment}…`, note: submitter(r) || 'Submitter not recorded', danger: true, run: () => askKill(r) });
  const message = (r) => ({ text: `Copy a message about ${r.experiment}`, run: () => copy({ currentTarget: {} }, question({ r, text: `The experiment started ${duration(r)} ago.` })) });
  const title = (r) => ({ text: `${r.added_name ? 'Remove the' : 'Add your'} name on ${r.experiment}…`, run: () => askName(r) });
  return [...(here ? [...(nameButton(here) ? [title(here)] : []), kill(here), message(here)] : []),
    ...[['History', 'history'], ['Report', 'report'], ['Needs action', 'action']].map(([n, h]) => go(n, h)),
    ...live.map(r => ({ text: `Open ${r.experiment}`, note: shown(r.state), run: () => openRun(r.id) })), ...live.filter(r => r !== here).map(kill),
    ...view.runs.filter(r => !r.live).map(r => ({ text: `Open ${r.experiment}`, note: 'Ended ' + time(r.end), run: () => openRun(r.id) }))];
}
let at = 0, offered = [];
function renderCommands() {
  const words = $('ask').value.toLowerCase().split(/\s+/).filter(Boolean);
  offered = commands().filter(c => words.every(w => `${c.text} ${c.note || ''}`.toLowerCase().includes(w))).slice(0, 12);
  at = Math.max(0, Math.min(at, offered.length - 1));
  $('commands').replaceChildren(...(offered.length ? offered.map((c, i) => el('button', { id: 'command-' + i, role: 'option', tabindex: -1, 'aria-selected': String(i === at),
    class: c.danger ? 'danger' : '', onclick: () => choose(i) }, el('span', {}, c.text), c.note && el('span', { class: 'muted' }, c.note))) : [el('p', { class: 'muted' }, 'No results.')]));
  $('ask').setAttribute('aria-activedescendant', offered.length ? 'command-' + at : '');
  $('command-' + at)?.scrollIntoView({ block: 'nearest' });
}
function choose(i) { const command = offered[i]; if (command) { $('command').close(); command.run(); } }
function openCommand() { if (!view || document.querySelector('dialog[open]')) return; $('ask').value = ''; at = 0; $('command').showModal(); renderCommands(); $('ask').focus(); }
$('open-command').onclick = openCommand;
$('ask').oninput = () => { at = 0; renderCommands(); };
$('ask').onkeydown = (e) => {
  const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (step) { e.preventDefault(); at = (at + step + offered.length) % Math.max(1, offered.length); renderCommands(); }
  if (e.key === 'Enter') { e.preventDefault(); choose(at); }
};
addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openCommand(); } });
for (const id of ['command', 'kill', 'name']) $(id).onclick = (e) => { if (e.target === $(id)) $(id).close(); };   // a click beside it

/* A run's facts as rows of a <dl>. */
function properties(r) {
  const facts = [['Submitted by', [person(r), ' ', nameButton(r)]], ...about(r).filter(([k]) => k !== 'Submitted by'),
    ...(!r.live && past[r.id] ? [['Cost', money(past[r.id], 'so_far')]] : []),
    ...(r.live ? [['Cost to date', money(r.cost, 'so_far')], ['Cost per hour', money(r.cost, 'per_hour')], ['Resources', `${count(r)}: ${kinds(r)}`]] : []),
    ['Started', time(r.start)], ...(r.end ? [['Ended', (r.end_exact ? '' : 'about ') + time(r.end)]] : []),
    ['Google account', r.actor || 'unknown'], ['Range', r.range]];
  return facts.map(([k, v]) => el('div', {}, el('dt', {}, k), el('dd', {}, v)));
}

/* ── History: every experiment on a timeline ────────────────────────────────────────────── */
function ticks(from, to) {
  const step = [1, 3, 6, 12, 24, 48, 96, 168, 336].map(h => h * HOUR).find(s => (to - from) / s <= 8) || 720 * HOUR;
  const first = new Date(from); first.setHours(0, 0, 0, 0);
  const marks = [];
  for (let t = first.getTime(); t <= to; t += step) if (t >= from) marks.push(t);
  return { marks, label: t => new Date(t).toLocaleString(undefined, step < 24 * HOUR ? { weekday: 'short', hour: '2-digit' } : { month: 'short', day: 'numeric' }) };
}

/* What the VPC's description says about a run, as [label, value] pairs. */
function about(r) {
  const d = r.details, who = submitter(r) ? [['Submitted by', submitter(r) + source(r)]] : [];
  if (!d.experiment) return who;
  const system = (s) => s ? [s.type, ...Object.entries(s).filter(([k]) => k !== 'type').map(([, v]) => v)].join(' · ') : 'none';
  return [...who, ['Attacker', system(d.attacker)], ['Defender', system(d.defender)],
    ['Environment', d.environment || 'unknown'], ['Trial', String(d.trial ?? 0)]];
}

const rank = (r) => !r.live ? 2 : ATTENTION[r.state] ? 1 : 0;

const shownFrom = () => range ? Date.now() - range : Math.min(Date.now() - 24 * HOUR, ms(view.history_from));

/* What a row's runs cost together. */
function rowCost(runs) {
  const sum = total(runs, 'so_far'), reading = !allRead && runs.some(r => !r.live && !past[r.id]);
  return el('span', { class: 'cost' + (sum ? '' : ' muted'), title: sum && reading ? 'This total is not complete. The monitor still calculates the cost of ended experiments.' : 'Estimate from Google list prices' },
    sum || (reading ? '…' : runs.some(costOf) ? 'unknown' : 'no price'));
}

function renderTimeline() {
  const now = Date.now(), from = shownFrom();
  const pct = (t) => 100 * (t - from) / (now - from);
  const groups = new Map();
  for (const r of view.runs) {
    if ((ms(r.end) ?? now) < from || !matches(r)) continue;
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
      return el('a', {
        class: `bar ${cls(r.state)}${r.live ? ' open' : ''}`, href: '#run=' + encodeURIComponent(r.id), tabindex: -1, 'aria-hidden': true,
        style: `top:${5 + 17 * level}px;left:min(${pct(start)}%, calc(100% - 6px));width:${pct(end) - pct(start)}%`,
        ...summarized(r),
      });
    });
    return el('div', { class: 'lane row' },
      el('span', { class: 'name', title: latest.group }, latest.group),
      el('a', { class: 'button small', href: '#run=' + encodeURIComponent(latest.id), 'data-keep': latest.id, 'aria-label': `Open experiment ${latest.experiment}`,
        title: runs.length > 1 ? 'Opens the latest experiment. To open a different one, click its bar.' : null }, 'Open experiment'),
      el('span', { class: 'state' }, key(latest.state), shown(latest.state) + (runs.length > 1 ? ` ×${runs.length}` : '')),
      rowCost(runs),
      el('span', { class: 'track', style: `height:${7 + 17 * Math.max(1, depth.length)}px` }, grid(), bars));
  });
  const scrolled = $('timeline').scrollTop, focus = $('timeline').contains(document.activeElement) && document.activeElement.dataset.keep;
  $('timeline').replaceChildren(
    ...(lanes.length ? lanes : [el('p', { class: 'muted' }, $('filter').value.trim() ? 'The search found no experiments in this time range.' : 'There are no experiments in this time range.')]),
    el('div', { class: 'axis row' }, el('span'), el('span'), el('span'), el('span'),
      el('span', { class: 'track' }, marks.map(t => el('span', { style: `left:${pct(t)}%` }, label(t))))));
  $('timeline').scrollTop = scrolled;
  if (focus) $('timeline').querySelector(`[data-keep="${CSS.escape(focus)}"]`)?.focus({ preventScroll: true });
  const axis = $('timeline').querySelector('.axis .track').getBoundingClientRect();
  let free = -Infinity;   // drop labels that would collide or run off the end
  for (const node of $('timeline').querySelectorAll('.axis .track span')) {
    const at = node.getBoundingClientRect();
    if (at.left < free || at.right > axis.right) node.remove(); else free = at.right + 4;
  }
  $('ranges').replaceChildren(...RANGES.map(([name, value]) => el('button', { 'aria-pressed': String(range === value),
    onclick: () => { range = value; renderHistory(); loadCosts(); } }, name)));
}

/* ── One run ─────────────────────────────────────────────── */
const openRun = (id) => { location.hash = 'run=' + encodeURIComponent(id); };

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

/* ── Topology: which subnet can open connections to which ── */
let inspected = { run: null, node: null, vm: null };   // what was clicked on the map; survives a refresh
function inspect(run, node, vm = null) {
  const same = inspected.run === run.id && inspected.node === node && inspected.vm === vm;
  inspected = same ? { run: null, node: null, vm: null } : { run: run.id, node, vm };
  renderDetail();
}

/* A line through corners, rounded at each. */
function rounded(points) {
  const toward = (a, b, d) => { const n = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1, k = Math.min(d, n / 2) / n; return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k]; };
  return 'M' + points[0] + points.slice(1, -1).map((p, i) => `L${toward(p, points[i], 8)}Q${p} ${toward(p, points[i + 2], 8)}`).join('') + 'L' + points.at(-1);
}

function topology(run, info) {
  const W = 184, GAP = 104, TOP = 46, CELL = 16, PER_ROW = 10, SPACE = 22;
  const recorded = info.subnets.some(s => s.accepts_from), hostsOf = (s) => info.vms.filter(v => (v.subnet || '') === s.key);
  const nodes = new Map(info.subnets.map(s => [s.name, { ...s, hosts: hostsOf(s) }]));
  for (const f of info.flows) if (!nodes.has(f.from)) nodes.set(f.from, { name: f.from, role: 'outside', hosts: [] });
  if (!nodes.size) return [];
  const main = [...nodes.values()].filter(n => n.role === 'attacker' || n.role === 'target'), side = [...nodes.values()].filter(n => !main.includes(n));
  side.sort((a, b) => ['outside', 'management', 'defender'].indexOf(a.role) - ['outside', 'management', 'defender'].indexOf(b.role));

  /* Columns: how many subnets away from the attacker. What the attacker's subnet cannot reach through others comes last. */
  let reach = main.filter(n => n.role === 'attacker');
  reach.forEach(n => { n.column = 0; });
  for (let c = 1; reach.length; c++) {
    reach = main.filter(n => n.column === undefined && info.flows.some(f => f.to === n.name && reach.some(r => r.name === f.from)));
    reach.forEach(n => { n.column = c; });
  }
  const last = Math.max(-1, ...main.map(n => n.column ?? -1)) + 1;
  main.forEach(n => { n.column ??= last; });

  /* One line for a pair of subnets, with an arrowhead at each end that accepts connections. */
  const lines = [];
  for (const f of info.flows) {
    const back = lines.find(l => l.a.name === f.to && l.b.name === f.from);
    if (back) { back.both = true; continue; }
    const a = nodes.get(f.from), b = nodes.get(f.to);
    lines.push({ a, b, both: false, quiet: [a, b].some(n => n.role === 'management' || n.role === 'defender') && [a, b].some(n => main.includes(n)) });
  }
  const both = (l) => main.includes(l.a) && main.includes(l.b), returns = lines.filter(l => both(l) && Math.abs(l.a.column - l.b.column) > 1);

  /* Reorder each column so that fewer lines cross: swap neighbours for as long as that helps. */
  const columns = [...Array(Math.max(0, ...main.map(n => n.column + 1)))].map((_, c) => main.filter(n => n.column === c));
  const near = lines.filter(l => both(l) && !returns.includes(l));
  const tangle = () => {
    columns.forEach(list => list.forEach((n, i) => { n.place = i; }));
    let sum = 0;
    near.forEach((l, i) => {
      if (l.a.column === l.b.column) { sum += Math.abs(l.a.place - l.b.place) - 1; return; }
      const [p, q] = l.a.column < l.b.column ? [l.a, l.b] : [l.b, l.a];
      for (const k of near.slice(i + 1)) { const [r, t] = k.a.column < k.b.column ? [k.a, k.b] : [k.b, k.a]; if (r.column === p.column && t.column === q.column && (p.place - r.place) * (q.place - t.place) < 0) sum++; }
    });
    return sum;
  };
  for (let least = tangle(), better = true; better;) {
    better = false;
    for (const list of columns) for (let i = 0; i + 1 < list.length; i++) {
      [list[i], list[i + 1]] = [list[i + 1], list[i]];
      const now = tangle();
      if (now < least) { least = now; better = true; } else [list[i], list[i + 1]] = [list[i + 1], list[i]];
    }
  }
  tangle();

  /* Lines that skip a column share one lane per subnet they lead to: above the map, or below it from the lowest box of a column. */
  const lanes = { top: [], bottom: [] };
  for (const l of returns) {
    l.over = l.a.place > 0 && l.a.place === columns[l.a.column].length - 1 ? 'bottom' : 'top';
    l.lane = lanes[l.over].find(g => g.n === l.b);
    if (!l.lane) lanes[l.over].push(l.lane = { n: l.b, first: l });
  }

  const top = 10 + lanes.top.length * 12 + (lanes.top.length ? 14 : 0), height = (n) => TOP + Math.ceil(n.hosts.length / PER_ROW) * CELL + (n.hosts.length ? 8 : 0);
  const tall = (list) => list.reduce((sum, n) => sum + height(n) + SPACE, -SPACE), deepest = Math.max(0, ...columns.map(tall)), floor = top + deepest + (lanes.bottom.length ? 14 : 0);
  columns.forEach((list, c) => { let y = top + (deepest - tall(list)) / 2; for (const n of list) { n.x = 20 + c * (W + GAP); n.y = y; n.h = height(n); y += n.h + SPACE; } });
  side.forEach((n, i) => { n.x = 20 + i * (W + 56); n.y = main.length ? floor + lanes.bottom.length * 12 + 48 : top; n.h = height(n); });
  lanes.top.forEach((g, i) => { g.y = 8 + i * 12; }); lanes.bottom.forEach((g, i) => { g.y = floor + 6 + i * 12; });
  const all = [...nodes.values()], width = Math.max(...all.map(n => n.x + W)) + 56, tallest = Math.max(...all.map(n => n.y + n.h)) + 10;

  /* Where each line meets its two subnets, spread along the side so that lines do not run into each other. */
  const sides = new Map(), meet = (line, end, n, where, other) => {
    const key = n.name + '\n' + where; if (!sides.has(key)) sides.set(key, []);
    sides.get(key).push({ line, end, n, where, sort: where === 'top' || where === 'bottom' ? other.x : other.y });
  };
  /* A line to a lane leaves through the box's top or bottom, or beside a box that has others above and below it. */
  const gate = (n, over) => n.place === (over === 'top' ? 0 : columns[n.column].length - 1) ? over : null;
  for (const l of returns) {
    meet(l, 'from', l.a, gate(l.a, l.over) || 'left', l.b);
    if (l.lane.first === l) meet(l.lane, 'to', l.b, gate(l.b, l.over) || 'right', l.a);
  }
  for (const l of lines) {
    if (l.lane) continue;
    const inMain = main.includes(l.a) + main.includes(l.b);
    const ends = inMain === 1 ? (main.includes(l.a) ? ['bottom', 'top'] : ['top', 'bottom'])
      : l.a.column === l.b.column && inMain ? ['right', 'right'] : (inMain ? l.a.column < l.b.column : l.a.x < l.b.x) ? ['right', 'left'] : ['left', 'right'];
    meet(l, 'from', l.a, ends[0], l.b); meet(l, 'to', l.b, ends[1], l.a);
  }
  for (const list of sides.values()) list.sort((p, q) => p.sort - q.sort).forEach((m, i) => {
    const share = (i + 1) / (list.length + 1), n = m.n;
    m.line[m.end] = { side: m.where, x: m.where === 'left' ? n.x : m.where === 'right' ? n.x + W : n.x + W * share, y: m.where === 'top' ? n.y : m.where === 'bottom' ? n.y + n.h : n.y + n.h * share };
  });
  for (const l of returns) l.to = l.lane.to;
  const OUT = { left: [-1, 0], right: [1, 0], top: [0, -1], bottom: [0, 1] };
  const off = (p, d) => [p.x + OUT[p.side][0] * d, p.y + OUT[p.side][1] * d];
  const head = (p) => { const [dx, dy] = OUT[p.side], [x, y] = off(p, 8); return `M${p.x},${p.y}L${x - dy * 4.5},${y - dx * 4.5}L${x + dy * 4.5},${y + dx * 4.5}Z`; };
  const course = (l) => {
    const p = off(l.from, l.both ? 7 : 0), q = off(l.to, 7), aside = (e) => e.side === 'left' || e.side === 'right' ? [off(e, 22)[0], e.y] : null;
    if (l.lane) {
      const a = aside(l.from), b = aside(l.to);
      return rounded([p, ...(a ? [a] : []), [(a || p)[0], l.lane.y], [(b || q)[0], l.lane.y], ...(b ? [b] : []), q]);
    }
    const bend = l.a.column === l.b.column && main.includes(l.a) && main.includes(l.b) ? 38 : 48;
    return `M${p}C${off(l.from, bend)} ${off(l.to, bend)} ${q}`;
  };

  const chosen = inspected.run === run.id && nodes.has(inspected.node) ? inspected.node : null, drawn = [], boxes = new Map();
  const point = (name) => {   // show one subnet's lines, or with none chosen every line but management's and the defender's
    for (const { l, g } of drawn) { const its = l.a.name === name || l.b.name === name; g.setAttribute('class', 'flow' + (l.lane ? ' back' : '') + (name ? (its ? ' on' : ' off') : l.quiet ? ' quiet' : '')); if (name && its) g.parentNode?.insertBefore(g, boxes.values().next().value); }
    for (const [n, g] of boxes) g.classList.toggle('off', !!name && n !== name && !lines.some(l => [l.a.name, l.b.name].includes(n) && [l.a.name, l.b.name].includes(name)));
  };
  for (const l of lines) drawn.push({ l, g: el('g', {}, el('path', { class: 'course', d: course(l) }), el('path', { class: 'tip', d: head(l.to) }), l.both && el('path', { class: 'tip', d: head(l.from) })) });
  const label = (n) => n.name === 'internet' ? 'Internet' : n.name, clip = (t) => t.length > 20 ? t.slice(0, 19) + '…' : t;
  const under = (n) => n.role === 'outside' ? 'not in the experiment' : [n.cidr, plural(n.hosts.length, 'host')].filter(Boolean).join(' · ');
  for (const n of all) {
    const press = () => inspect(run, n.name);
    boxes.set(n.name, el('g', { class: `node ${n.role}${chosen === n.name ? ' chosen' : ''}`, role: 'button', tabindex: 0, 'data-keep': 'node:' + n.name, 'aria-pressed': String(chosen === n.name), 'aria-label': `${label(n)}, ${under(n)}`,
      onpointerenter: () => point(n.name), onpointerleave: () => point(chosen), onfocus: () => point(n.name), onblur: () => point(chosen),
      onclick: press, onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); press(); } } },
      el('rect', { class: 'box', x: n.x, y: n.y, width: W, height: n.h, rx: 8 }),
      el('text', { class: 'title', x: n.x + 12, y: n.y + 20 }, clip(label(n))), el('text', { class: 'under', x: n.x + 12, y: n.y + 36 }, under(n)),
      n.hosts.map((vm, i) => {
        const x = n.x + 12 + (i % PER_ROW) * CELL, y = n.y + TOP + Math.floor(i / PER_ROW) * CELL;
        return el('g', { class: 'vm' + (run.live && vm.status !== 'RUNNING' ? ' down' : '') + (chosen && inspected.vm === vm.id ? ' chosen' : ''), onclick: (e) => { e.stopPropagation(); inspect(run, n.name, vm.id); },
          onpointermove: (e) => tip(e, [hostName(vm.name), vm.ip, vm.machine, run.live && vm.status.toLowerCase()].filter(Boolean).join('\n')), onpointerleave: () => tip() },
          el('rect', { class: 'hit', x: x - 2, y: y - 2, width: CELL, height: CELL }), el('rect', { class: 'mark', x: x + 0.75, y: y + 0.75, width: 10.5, height: 10.5, rx: 2.5 }));
      })));
  }
  point(chosen);
  const map = el('svg', { viewBox: `0 0 ${width} ${tallest}`, width, height: tallest, role: 'group', 'aria-label': 'Topology of ' + run.experiment }, drawn.map(d => d.g), ...boxes.values());

  const hint = !recorded ? 'No firewall rules are recorded for this experiment. The map cannot show connections.'
    : `Each arrow points to the subnet that accepts the connection. ${run.live ? '' : 'The map shows the rules at deployment. '}The columns show the distance from the attacker.` + (returns.length ? ' Grey lines show connections back to an earlier column.' : '') + (lines.some(l => l.quiet) ? ` To see the connections of ${side.filter(n => n.role !== 'outside').map(n => n.name).join(' or ')}, point to the subnet.` : '');
  const down = run.live && info.vms.some(v => v.status !== 'RUNNING');
  return [el('div', { class: 'sub' }, el('h3', {}, 'Topology'), el('span', { class: 'muted' }, hint)),
    el('div', { class: 'topology' }, map),
    down && el('div', { class: 'topokey muted' }, el('span', {}, el('i'), 'Running host'), el('span', {}, el('i', { class: 'down' }), 'Stopped or deleted host')),
    inspector(run, info, nodes.get(chosen), label)];
}

/* What was clicked on the map: a subnet with its hosts, or one host. */
function inspector(run, info, node, label) {
  if (!node) return el('p', { class: 'muted' }, 'To see details, click a subnet or a host.');
  const list = (names, none) => names.length ? names.map(n => n === 'internet' ? 'Internet' : n).join(', ') : none;
  const facts = (rows) => el('dl', { class: 'props' }, rows.filter(([, v]) => v).map(([k, v]) => el('div', {}, el('dt', {}, k), el('dd', {}, v))));
  const vm = node.hosts.find(v => v.id === inspected.vm), unknown = 'Not recorded', from = info.flows.filter(f => f.to === node.name).map(f => f.from), to = info.flows.filter(f => f.from === node.name).map(f => f.to);
  const accepts = ['Accepts connections from', node.role === 'outside' ? null : node.accepts_from ? list(from, 'No external source') : unknown];
  const reaches = ['Can connect to', info.subnets.some(s => s.accepts_from) ? list(to, 'No other subnet') : unknown];
  const points = vm && info.cpu?.series[vm.id];
  return el('div', { class: 'inspector', role: 'region', 'aria-label': 'Selected on the map' },
    el('div', { class: 'top' }, el('h3', {}, vm ? hostName(vm.name) : label(node)), vm?.live && el('button', { onclick: () => openConsole(vm) }, 'Console'),
      vm && el('button', { onclick: () => inspect(run, node.name) }, 'Show subnet'), el('button', { onclick: () => inspect(run, inspected.node, inspected.vm) }, 'Close')),
    vm ? facts([['Subnet', node.name], ['Address', vm.ip], ['External address', vm.external_ip], ['Status', run.live ? vm.status.toLowerCase() : null], ['Machine type', vm.machine],
      ['CPU', points?.length ? `peak ${(100 * Math.max(...points.map(p => p[1]))).toFixed(1)}%` : null], ['Created', vm.start && time(vm.start)], accepts, reaches])
      : facts([['Addresses', node.cidr], accepts, reaches]),
    !vm && node.hosts.length > 0 && el('div', { class: 'picks' }, node.hosts.map(v => el('button', { class: 'small', 'data-keep': 'vm:' + v.id, onclick: () => inspect(run, node.name, v.id) }, hostName(v.name)))));
}

/* A run's environment: its subnets, hosts with their CPU, and events. */
function environment(run) {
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
      from && el('div', { class: 'from' }, from.length ? 'Accepts traffic from ' + from.join(', ') : 'Accepts no external traffic'),
      info.vms.filter(v => (v.subnet || '') === s.key).map(host));
    sections.set(s.name, node);
    return node;
  });
  const map = el('div', { class: 'subnets' }, subnets);
  const readout = el('span', { class: 'muted' }, !data ? ''
    : hosts.length ? `CPU per host, ${data.step / 60} min average, 0 to ${Math.round(scale * 100)}%` : 'No CPU data for this experiment');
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
  return [
    ...(info?.warnings || []).map(w => el('div', { class: 'notice' }, w)),
    ...(!info ? [el('p', { class: 'muted' }, load?.error || 'The monitor reads the experiment data…')] : [
    ...topology(run, info),
    el('div', { class: 'sub' }, el('h3', {}, 'Hosts'), readout),
    subnets.length ? map : el('p', { class: 'muted' }, 'No hosts are recorded.'),
    el('div', { class: 'sub' }, el('h3', {}, 'Cloud events')),
    events.length ? el('div', { class: 'scroll', tabindex: 0 }, el('table', {},
      el('tr', {}, ['Time', 'Event', 'Duration', 'Account'].map(h => el('th', {}, h))),
      events.map(e => el('tr', {}, el('td', { title: e.start }, time(e.start)),
        el('td', {}, `${e.verb === 'insert' ? 'Create' : 'Delete'} ${NOUN[e.kind] || e.kind} `, el('span', { class: 'mono' }, e.name),
          e.error && el('div', {}, '⚠ ' + e.error)),
        el('td', {}, Math.round((ms(e.end) - ms(e.start)) / 1000) + ' s'), el('td', {}, e.actor || ''))))) : el('p', { class: 'muted' }, 'No events are recorded in this period.')])];
}

/* Replace what a box shows, and keep its events table where the reader scrolled it to. */
function refill(box, run, ...content) {
  const scroll = box.dataset.run === run.id && box.querySelector('.scroll')?.scrollTop, across = box.dataset.run === run.id && box.querySelector('.topology')?.scrollLeft;
  const focus = box.contains(document.activeElement) && document.activeElement.dataset.keep;
  box.replaceChildren(...content.flat().filter(Boolean));
  box.dataset.run = run.id;
  const table = box.querySelector('.scroll');   // missing when the run could not be read
  if (scroll && table) table.scrollTop = scroll;
  if (across && box.querySelector('.topology')) box.querySelector('.topology').scrollLeft = across;
  if (focus) box.querySelector(`[data-keep="${CSS.escape(focus)}"]`)?.focus({ preventScroll: true });
}

function renderDetail() {
  const run = view.runs.find(r => r.id === selected), box = $('detail');
  if (!run) return box.replaceChildren(el('p', { class: 'muted' }, 'This experiment is not in the available history.'));
  const info = details[run.id]?.data;
  /* The run's phases as one bar. Short ones keep a readable width. */
  const PHASE = { 'Start up': 'Google Cloud created the network and the VMs.', Up: 'All VMs exist. Google Cloud does not record the start of the attack.',
    'Set up': 'The VMs ran. Arena did not block Internet access yet.', 'Attack onwards': 'Arena blocked Internet access immediately before the attack. Google Cloud does not record the end of the attack.', 'Shut down': 'Google Cloud deleted the VMs.' };
  const phases = info?.phases || [];
  const bar = phases.length > 0 && el('div', { class: 'phases' }, phases.map(p => {
    const until = ms(p.end) ?? Date.now();
    return el('div', { title: PHASE[p.name], class: p.end ? '' : 'now', style: `flex-grow:${Math.max(1, until - ms(p.start))}` },
      el('i'), el('b', {}, p.name), el('span', { class: 'muted' }, span(ms(p.start), until)));
  }));
  const typing = document.activeElement?.id === 'note' && box.contains(document.activeElement) ? document.activeElement : null;
  const caret = typing && [typing.selectionStart, typing.selectionEnd], noteKey = scoped('note:' + run.id);
  const note = el('textarea', { id: 'note', rows: 4, oninput: (e) => {
    $('note-state').textContent = saved.write(noteKey, e.target.value) ? 'Saved only in this browser' : 'This browser did not save the note'; } });
  note.value = typing && box.dataset.run === run.id ? typing.value : saved.read(noteKey) || '';
  const figure = (label, value) => el('div', {}, el('span', { class: 'muted' }, label), el('b', {}, value));

  refill(box, run,
    el('div', { class: 'head title' }, el('h2', {}, run.experiment), pill(run.state),
      run.live && el('a', { class: 'button', href: networkUrl(run), target: '_blank', rel: 'noreferrer' }, 'Open in Google Cloud'), killButton(run)),
    ATTENTION[run.state] && el('div', { class: 'notice' }, ATTENTION[run.state](run)),
    el('div', { class: 'big' },
      figure(run.live ? 'Time since start' : 'Duration', run.live && run.start ? el('span', { id: 'clock' }, stopwatch(run)) : duration(run)),
      run.live && [figure('Cost to date', money(run.cost, 'so_far')), figure('Cost per hour', money(run.cost, 'per_hour')), figure('Resources', count(run))]),
    bar,
    el('div', { class: 'runpage' }, el('div', { class: 'card' }, environment(run)),
      el('aside', { class: 'card' }, el('h3', {}, 'Details'), el('dl', { class: 'props' }, properties(run)),
        el('label', { for: 'note' }, 'Notes'), note, el('p', { class: 'muted', id: 'note-state' }, 'Saved only in this browser'))));
  if (typing) { note.focus({ preventScroll: true }); note.setSelectionRange(...caret); }
}

/* A running clock, h:mm:ss. */
function stopwatch(run) {
  const s = Math.max(0, Math.floor((Date.now() - ms(run.start)) / 1000)), two = (n) => String(n).padStart(2, '0');
  return `${Math.floor(s / 3600)}:${two(Math.floor(s / 60) % 60)}:${two(s % 60)}`;
}
setInterval(() => { const run = tab === 'run' && view?.runs.find(r => r.id === selected); if (run?.live && $('clock')) $('clock').textContent = stopwatch(run); }, 1000);

async function get(url, options) {
  let response;
  try { response = await fetch(url, options); } catch (_) { throw new Error('The monitor server does not respond. Make sure that the server runs.'); }
  const body = await response.json();
  if (!response.ok) throw new Error(body.error);
  return body;
}

async function loadDetail(id) {
  const run = view.runs.find(r => r.id === id), have = details[id];
  if (!run || have?.busy || (have?.data && have.live === run.live && (!run.live || Date.now() - have.at < DETAIL_REFRESH_MS))) return;
  details[id] = { ...have, busy: true };
  try { details[id] = { at: Date.now(), live: run.live, data: await get('/api/run?id=' + encodeURIComponent(id)) }; }
  catch (error) { details[id] = { at: 0, live: run.live, error: error.message, data: have?.data }; }
  if (tab === 'run' && selected === id) renderDetail();
}

async function openConsole(vm) {
  $('console-title').textContent = `${vm.name} serial console`;
  $('console-text').textContent = 'The monitor reads the console…';
  $('console').showModal();
  const mine = openConsole.latest = {};
  let text;
  try { text = (await get('/api/console?id=' + encodeURIComponent(vm.id))).text || 'The console is empty.'; } catch (error) { text = error.message; }
  if (openConsole.latest !== mine) return;
  $('console-text').textContent = text;
  $('console-text').scrollTop = $('console-text').scrollHeight;
}
$('console-close').onclick = () => $('console').close();
function renderHistory() { renderTiles(); renderTimeline(); $('cost-note').textContent = costState(); }

/* ── Tabs. The address holds the open one, so Back and bookmarks work ── */
const TABS = { history: () => { renderHistory(); loadCosts(); }, report: () => { renderReport(); loadCosts(); }, action: renderAction,
  run: () => { renderDetail(); loadDetail(selected); } };

function render() {
  if (!view) return;
  const waiting = view.runs.filter(r => ATTENTION[r.state] && !isAway(r)).length;
  $('waiting').textContent = waiting; $('waiting').hidden = !waiting;
  document.title = (waiting ? `(${waiting}) ` : '') + 'Arena monitor';
  $('notices').replaceChildren(...view.warnings.map(w => el('div', { class: 'notice' }, w)));
  renderKills();
  TABS[tab]();
}

function route() {
  tip();
  const hash = location.hash.slice(1), last = tab;
  if (hash.startsWith('run=')) { tab = 'run'; try { selected = decodeURIComponent(hash.slice(4)); } catch (_) { selected = null; } }
  else tab = hash !== 'run' && Object.hasOwn(TABS, hash) ? hash : 'history';
  if (tab === 'run' && last !== 'run') $('back').href = '#' + last;
  for (const name of Object.keys(TABS)) $('tab-' + name).hidden = name !== tab;
  for (const link of document.querySelectorAll('nav a')) link.toggleAttribute('aria-current', link.hash === '#' + tab);
  $('search').hidden = tab === 'run';
  if (tab !== last) scrollTo(0, 0);
  render();
}
addEventListener('hashchange', route);

/* The search box lists everyone who submitted an experiment. Choosing one shows exactly their experiments. */
let people = [], mark = -1;
function listPeople() {
  if (!view) return;
  const typed = onlyBy === null ? $('filter').value.trim().toLowerCase() : '', runs = new Map();
  for (const who of view.runs.map(submitter).filter(Boolean)) runs.set(who, (runs.get(who) || 0) + 1);
  people = [...runs.keys()].filter(who => who.toLowerCase().includes(typed)).sort((a, b) => a.localeCompare(b));
  mark = Math.min(mark, people.length - 1);
  $('who').replaceChildren(...(people.length ? people.map((who, i) => el('button', { id: 'who-' + i, type: 'button', role: 'option', tabindex: -1, 'aria-selected': String(i === mark), onclick: () => choosePerson(who) },
    el('span', {}, who), el('span', { class: 'muted' }, plural(runs.get(who), 'experiment')))) : [el('p', { class: 'muted' }, 'No submitters are recorded.')]));
  showPeople(people.length > 0 || !typed);
}
function showPeople(open) {
  $('who').hidden = !open;
  $('filter').setAttribute('aria-expanded', String(open));
  if (open && mark >= 0) { $('filter').setAttribute('aria-activedescendant', 'who-' + mark); $('who-' + mark).scrollIntoView({ block: 'nearest' }); }
  else $('filter').removeAttribute('aria-activedescendant');
}
function clearSearch() { onlyBy = null; $('filter').value = ''; showPeople(false); render(); }
function choosePerson(who) { onlyBy = $('filter').value = who; mark = -1; showPeople(false); render(); }
$('filter').oninput = () => { onlyBy = null; mark = -1; listPeople(); render(); };
$('filter').onfocus = $('filter').onclick = () => { if ($('who').hidden) { mark = -1; listPeople(); } };
$('filter').onblur = () => showPeople(false);
$('who').onpointerdown = (e) => e.preventDefault();   // keeps the focus in the box
$('filter').onkeydown = (e) => {
  const step = { ArrowDown: 1, ArrowUp: -1 }[e.key], open = !$('who').hidden;
  if (step) { e.preventDefault(); if (open && people.length) mark = mark < 0 && step < 0 ? people.length - 1 : (mark + step + people.length) % people.length; listPeople(); }
  else if (e.key === 'Enter' && open && mark >= 0) { e.preventDefault(); choosePerson(people[mark]); }
  else if (e.key === 'Escape' && open) { e.preventDefault(); showPeople(false); }
};
addEventListener('resize', () => view && tab === 'history' && renderTimeline());

async function refresh() {
  try {
    view = await get('/api/overview');
    $('content').hidden = false;
    $('project').textContent = view.project;
    $('fresh').textContent = 'Last update: ' + clock(view.read_at);
    render();
  } catch (error) {   // keep the last good view, and say how old it is
    $('fresh').textContent = view ? 'Data is out of date. Last update: ' + clock(view.read_at) : 'Not connected';
    $('notices').replaceChildren(el('div', { class: 'notice' }, error.message));
  }
}
$('legend').replaceChildren(...STATES.map(s => el('span', {}, key(s), shown(s))));
route();
(async () => { for (;;) { await refresh(); await new Promise(r => setTimeout(r, REFRESH_MS)); } })();
