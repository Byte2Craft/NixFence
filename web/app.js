'use strict';
const $ = (id) => document.getElementById(id);
const UNRESOLVED = ['pending', 'staging', 'confirming', 'reverting', 'needs_review'];
const ROLES = ['viewer', 'operator', 'administrator'];
const REPO = 'https://github.com/Byte2Craft/NixFence/blob/main/docs';
const MINUTES = {0: 'Never', 15: 'Every 15 minutes', 60: 'Every hour', 360: 'Every 6 hours', 1440: 'Every day'};
let me = {}, csrf = null;
let data = null;    // what the server knows, reloaded regularly
let host = {};      // the host that is open: {id, info, zone, rules, drift, ...}

/* ---------- Page building ---------- */

// h('div.card', {title: 'x', onclick: f}, 'text', node, [more]). Text is never read as markup.
function h(name, props, ...children) {
  const [tag, ...classes] = name.split('.');
  const el = document.createElement(tag);
  if (classes.length) el.className = classes.join(' ');
  el.append(...children.flat(4).filter(child => child !== null && child !== undefined && child !== false));
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key in el && key !== 'list') el[key] = value;
    else el.setAttribute(key, value === true ? '' : value);
  }
  return el;
}
const can = (role) => ROLES.indexOf(me.role) >= ROLES.indexOf(role);
const button = (label, onclick, kind = '') => h('button', {type: 'button', className: kind, onclick}, label);
const when = (seconds) => new Date(seconds * 1000).toLocaleString();
const pill = (label, kind = '') => h('span', {className: `state ${kind}`}, label);
// A bar that fills (or empties) between two moments; tick() moves it.
function timeBar(from, until, empties) {
  const bar = h('div', {className: `bar${empties ? ' tape' : ''}`, 'aria-hidden': 'true', 'data-from': from, 'data-end': until, 'data-empties': empties}, h('i'));
  moveBar(bar); return bar;
}
function moveBar(bar) {
  const from = Number(bar.dataset.from), part = Math.min(1, Math.max(0, (Date.now() / 1000 - from) / Math.max(1, Number(bar.dataset.end) - from)));
  bar.firstChild.style.width = `${100 * ('empties' in bar.dataset ? 1 - part : part)}%`;
}
function progressBar(part) { const bar = h('div.bar', {}, h('i')); bar.firstChild.style.width = `${100 * part}%`; return bar; }
// One field for each step: [label, 'done' | 'now' | 'wait' | 'bad' | ''].
const steps = (items) => h('ol.steps', {}, items.map(([label, state]) => h('li', {className: state}, label)));
// The line on top of the window while something runs that has no known end.
let busy = 0;
async function working(promise) {
  busy += 1; const timer = setTimeout(() => { $('busy').hidden = false; }, 250);
  try { return await promise; } finally { clearTimeout(timer); busy -= 1; if (!busy) $('busy').hidden = true; }
}
const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
function ago(seconds) {
  const minutes = Math.round((Date.now() / 1000 - seconds) / 60);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${plural(minutes, 'minute')} ago`;
  return minutes < 1440 ? `${plural(Math.round(minutes / 60), 'hour')} ago` : when(seconds);
}
function field(label, input, hint) { return h('label', {}, label, hint && h('span.hint', {}, hint), input); }
function options(entries, value) { return h('select', {value}, entries.map(([key, label]) => h('option', {value: String(key)}, label))); }

let toastTimer;
function toast(message, bad = false) {
  clearTimeout(toastTimer);
  $('toast').textContent = message; $('toast').hidden = !message; $('toast').classList.toggle('bad', bad);
  if (!bad) toastTimer = setTimeout(() => { $('toast').hidden = true; }, 7000);
}
$('toast').addEventListener('click', () => toast(''));

// A form in a dialog. onSubmit may throw: the message is shown and the dialog stays open.
function openForm({title, body, submit, onSubmit, kind = 'primary', cancel = 'Cancel'}) {
  const error = h('p.error', {role: 'alert'}), send = h('button', {type: 'submit', className: kind}, submit);
  const progress = h('div.bar.open', {hidden: true}, h('i'));
  const close = () => { dialog.close(); dialog.remove(); };
  const form = h('form', {onsubmit: async (event) => {
    event.preventDefault();
    if (send.disabled) return;
    send.disabled = true; error.textContent = ''; progress.hidden = false;
    const began = Date.now(), clock = setInterval(() => { send.textContent = `${Math.round((Date.now() - began) / 1000)} s...`; }, 1000);
    try { if (await onSubmit() !== false) close(); }
    catch (problem) { error.textContent = friendly(problem.message); }
    clearInterval(clock); progress.hidden = true; send.disabled = false; send.textContent = submit;
  }}, h('h2', {}, title), body, error, progress, h('div.actions', {}, cancel && button(cancel, close), send));
  const dialog = h('dialog', {'aria-label': title, oncancel: (event) => { event.preventDefault(); if (!send.disabled) close(); }}, form);
  document.body.append(dialog);
  dialog.showModal();
  form.querySelector('input:not([type=checkbox]), select')?.focus();
  return dialog;
}
// Ask before something that cannot simply be undone.
function ask(title, body, submit, onSubmit) { openForm({title, body: h('p', {}, body), submit, onSubmit, kind: 'danger'}); }

/* ---------- Server ---------- */

async function api(path, method = 'GET', body = null) {
  const headers = {};
  const raw = body instanceof Blob;
  if (body !== null) headers['Content-Type'] = raw ? 'application/octet-stream' : 'application/json';
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
  let response;
  try {
    response = await fetch(path, {method, headers, credentials: 'same-origin', cache: 'no-store',
      ...(body !== null ? {body: raw ? body : JSON.stringify(body)} : {})});
  } catch (_) { throw new Error('NixFence does not answer. Check that it is still running.'); }
  const payload = await response.json().catch(() => ({}));
  if (response.ok) return payload;
  if (response.status === 401 && path !== '/api/auth/login') showLogin();
  const detail = Array.isArray(payload.detail) ? payload.detail.map(d => `${d.loc.at(-1)}: ${d.msg}`).join('\n') : payload.detail;
  throw Object.assign(new Error(detail || `HTTP ${response.status}`), {status: response.status});
}
const v1 = (path, method, body) => api(`/api/v1/${path}`, method, body);

const HINTS = [
  // First: the same answer also contains "Host key verification failed".
  [/IDENTIFICATION HAS CHANGED|host key for .* has changed/i, 'The SSH key of this host is another one than before. Find out why before you trust it again.'],
  [/host key is known|Host key verification failed/i, 'NixFence does not know the SSH key of this host yet. Check the key and add it to secrets/known_hosts.'],
  [/Could not resolve/i, 'This name was not found. Check the address.'],
  [/Connection refused|No route to host|timed out/i, 'The host does not answer. Check the address, the SSH port and that the host is running.'],
  [/Permission denied/i, 'The host refused the SSH key of NixFence. Run host/install.sh on the host, and check the SSH user.'],
];
function friendly(message) {
  const hint = HINTS.find(([pattern]) => pattern.test(message));
  return hint ? `${hint[1]}\n(${message.trim()})` : message;
}

async function reload() {
  const names = ['hosts', 'operations', 'audit', 'groups', 'rollouts', 'requests', 'settings', 'monitoring', ...(can('administrator') ? ['users', 'tokens'] : [])];
  const out = await Promise.all(names.map(name => v1(name)));
  data = {users: [], tokens: []};
  names.forEach((name, index) => { data[name] = name === 'settings' || name === 'monitoring' ? out[index] : out[index].items; });
  render();
}
// Run a request, show the outcome and refresh the page.
async function act(work, done) {
  try { const out = await working(work()); if (done) toast(typeof done === 'function' ? done(out) : done); }
  catch (error) { toast(friendly(error.message), true); }
  if (csrf) await reload().catch(() => {});
}

/* ---------- Words ---------- */

const SERVICES = {ssh: 'Remote login (SSH)', http: 'Website (HTTP)', https: 'Secure website (HTTPS)', cockpit: 'Web console (Cockpit)',
  'dhcpv6-client': 'IPv6 address assignment', dns: 'Name server (DNS)', mysql: 'MySQL database', postgresql: 'PostgreSQL database',
  ftp: 'File transfer (FTP)', smtp: 'Mail (SMTP)', samba: 'Windows file sharing', nfs: 'Network file sharing (NFS)', mdns: 'Local discovery (mDNS)'};
const hostName = (id) => data.hosts.find(item => item.id === id)?.name || `removed host ${id}`;
function ruleName(target) {
  if (target.service) return SERVICES[target.service] || `Service ${target.service}`;
  const ports = target.port_end ? `Ports ${target.port}-${target.port_end}` : `Port ${target.port}`;
  return `${ports}/${target.protocol}${target.source ? ` from ${target.source}` : ''}`;
}
function describe({kind, target, desired}) {
  const parsed = typeof target === 'string' ? JSON.parse(target) : target, on = desired === 'on' || desired === true;
  if (kind === 'selinux_boolean') return `Turn ${parsed.name} ${on ? 'on' : 'off'}`;
  return `${on ? 'Allow' : 'Stop allowing'} ${ruleName(parsed).replace(/^(Port|Service)/, word => word.toLowerCase())}${parsed.zone === 'public' ? '' : ` in zone ${parsed.zone}`}`;
}
const STATES = {pending: ['waiting for you', 'wait'], staging: ['starting', 'wait'], confirming: ['saving', 'wait'], reverting: ['undoing', 'wait'],
  needs_review: ['needs a look', 'bad'], confirmed: ['kept', 'good'], reverted_verified: ['undone', ''], failed: ['not made', 'bad']};
const REQUESTS = {waiting: ['waiting for approval', 'wait'], approved: ['approved', 'good'], rejected: ['rejected', ''], withdrawn: ['withdrawn', ''],
  expired: ['expired', ''], failed: ['approved, but could not start', 'bad']};
const PHASES = {canary: ['check the first host', 'wait'], ready: ['ready to continue', 'wait'], busy: ['changing a host', 'wait'], done: ['done', 'good'],
  stopped: ['stopped', 'bad'], cancelled: ['cancelled', '']};
const ON_HOST = {waiting: 'waiting', running: 'changing now', staged: 'waiting for you', confirmed: 'done', unchanged: 'already had it', failed: 'failed'};
const EVENTS = {login_success: 'Signed in', logout: 'Signed out', host_enrolled: 'Host added', host_removed: 'Host removed', change_staged: 'Change started',
  change_failed: 'Change failed', change_requested: 'Approval asked', state_accepted: 'State of the host accepted', host_changed_outside: 'Host changed outside NixFence',
  host_check_failed: 'Host could not be checked', host_as_expected: 'Host as expected again', group_saved: 'Group saved', group_removed: 'Group removed',
  backup_created: 'Backup downloaded', monitoring_changed: 'Checks and messages changed', password_changed: 'Password changed', token_added: 'API token created',
  token_removed: 'API token removed', second_factor_added: 'Two-factor sign-in turned on', second_factor_removed: 'Two-factor sign-in turned off',
  change_confirmed: 'Change kept', change_reverted: 'Change undone', change_reverted_verified: 'Change undone', rollout_started: 'Group change started', rollout_done: 'Group change done',
  rollout_stopped: 'Group change stopped', rollout_cancelled: 'Group change cancelled', request_approved: 'Change approved', request_rejected: 'Change rejected',
  request_withdrawn: 'Approval request withdrawn', request_expired: 'Approval request expired', request_failed: 'Approved change could not start',
  second_factor_locked: 'Account locked after wrong codes', approval_required: 'Approval turned on', approval_not_required: 'Approval turned off'};
function eventName(action) { return EVENTS[action] || (action[0].toUpperCase() + action.slice(1)).replace(/_/g, ' '); }
function eventDetail(detail) {
  let parsed;
  try { parsed = JSON.parse(detail); } catch (_) { return detail || ''; }
  if (parsed === null || typeof parsed !== 'object') return String(parsed ?? '');
  return Object.entries(parsed).filter(([, value]) => value !== null && value !== '')
    .map(([key, value]) => `${key.replace(/_/g, ' ')}: ${typeof value === 'object' ? JSON.stringify(value) : value}`).join(', ');
}
// "runtime/public/ports" -> "ports of zone public, now"
function itemName(item) {
  const [scope, group, ...rest] = item.split('/');
  if (scope === 'firewall') return 'default zone';
  if (scope === 'selinux') return group === 'mode' ? 'SELinux mode' : `SELinux ${rest.join('/')}, ${group === 'runtime' ? 'now' : 'after a reboot'}`;
  return `${rest.join('/')} of zone ${group}, ${scope === 'runtime' ? 'now' : 'after a reboot'}`;
}
const SINGLE_VALUE = /^(firewall|selinux)\/|\/(target|masquerade|forward|icmp-block-inversion)$/;
function differences(changes) {
  const lines = changes.flatMap(({item, added, removed}) => SINGLE_VALUE.test(item) && added.length && removed.length
    ? [`${itemName(item)}: ${removed} became ${added}`]
    : [...added.map(entry => `Added: ${entry} (${itemName(item)})`), ...removed.map(entry => `Removed: ${entry} (${itemName(item)})`)]);
  return h('ul', {}, lines.map(line => h('li', {}, line)));
}

/* ---------- Waiting for you: shown on top of every page ---------- */

function clock(until) { return h('span.clock', {'data-until': until}, timeLeft(until)); }
function timeLeft(until) {
  const left = Math.max(0, Math.round(until - Date.now() / 1000));
  const minutes = `${Math.floor(left / 60) % 60}`, seconds = String(left % 60).padStart(2, '0');
  return left < 3600 ? `${minutes}:${seconds}` : `${Math.floor(left / 3600)}:${minutes.padStart(2, '0')}:${seconds}`;
}
function tick() { for (const el of document.querySelectorAll('[data-until]')) el.textContent = timeLeft(Number(el.dataset.until)); for (const bar of document.querySelectorAll('[data-from]')) moveBar(bar); }

function attention() {
  const operator = can('operator'), cards = [];
  const card = (kind, title, text, bar, ...actions) => cards.push(h('div', {className: `notice ${kind}`}, bar?.className.includes('tape') && bar,
    h('div.head', {}, h('div', {}, h('strong', {}, title), h('span', {}, text)), h('div.actions', {}, actions)), !bar?.className.includes('tape') && bar));
  for (const op of data.operations.filter(item => UNRESOLVED.includes(item.status))) {
    const title = `${hostName(op.host_id)}: ${describe(op)}`;
    const undo = operator && button('Undo', () => resolve(op, 'revert'));
    if (op.status === 'pending') {
      card('wait', title, ['The change is active. Does everything still work? It is undone by itself in ', clock(op.expires_at), '.'], timeBar(op.created_at, op.expires_at, true),
        undo, operator && button('Keep it', () => resolve(op, 'confirm'), 'primary'));
    } else if (op.status === 'needs_review') {
      card('bad', title, `NixFence does not know how this ended. ${op.detail}`, null, undo, operator && button('Ask the host', () => resolve(op, 'verify'), 'primary'));
    } else card('wait', title, `${STATES[op.status][0]}...`, h('div.bar.open', {}, h('i')), undo, operator && button('Ask the host', () => resolve(op, 'verify')));
  }
  for (const request of data.requests.filter(item => item.status === 'waiting')) {
    card('wait', `${request.own ? 'You asked' : `${request.requested_by} asks`}: ${describe(request.operation)}`, `${requestHosts(request)}. ${request.own ? 'Somebody else has to approve it. ' : ''}Nothing was changed yet.`, null,
      operator && button(request.own ? 'Withdraw' : 'Reject', () => decide(request, 'reject')),
      operator && !request.own && button('Approve', () => decide(request, 'approve'), 'primary'));
  }
  for (const rollout of data.rollouts.filter(item => ['canary', 'ready', 'busy'].includes(item.phase))) {
    const texts = {canary: 'Check the first host. When you keep its change, you can continue with the others.',
      ready: `The first host works. Left: ${waitingHosts(rollout).join(', ')}.`, busy: 'Changing the hosts one by one. Keep this page open.'};
    card('wait', `Group ${rollout.group_name}: ${describe(rollout)}`, texts[running ? 'busy' : rollout.phase],
      steps(rollout.hosts.map(item => [item.name, running && item.name === waitingHosts(rollout)[0] ? 'now' : {confirmed: 'done', unchanged: 'done', running: 'now', staged: 'wait', failed: 'bad'}[item.status] || ''])),
      operator && rollout.phase !== 'busy' && !running && button('Stop here', () => cancelRollout(rollout)),
      operator && rollout.phase === 'ready' && !running && button('Continue', () => continueRollout(rollout), 'primary'));
  }
  return cards;
}
async function resolve(op, action) {
  const done = {confirmed: 'Kept. The change also survives a reboot.', reverted_verified: 'Undone. The host is as it was before.'};
  toast({confirm: 'Saving...', revert: 'Undoing...', verify: 'Asking the host...'}[action]);
  await act(() => v1(`operations/${op.id}/${action}`, 'POST'), (out) => done[out.status] || `The change is ${STATES[out.status]?.[0] || out.status}.`);
  refreshHost(op.host_id);
}
const requestHosts = (request) => request.group_id === null ? `On ${request.host_ids.map(hostName).join(', ')}`
  : `On group ${request.group_name || '(removed)'}: ${request.host_ids.map(hostName).join(', ')}, starting with ${hostName(request.host_id)}`;
async function decide(request, action) {
  await act(() => v1(`requests/${request.id}/${action}`, 'POST'), action === 'approve' ? 'Approved. Check the host, then keep or undo the change.' : 'Closed. Nothing was changed.');
  if (action === 'approve') refreshHost(request.host_id);
}
let running = false;
const waitingHosts = (rollout) => rollout.hosts.filter(item => item.status === 'waiting').map(item => item.name);
function continueRollout(rollout) {
  openForm({title: `Change ${plural(waitingHosts(rollout).length, 'more host')}?`, submit: 'Change them',
    body: h('p', {}, `${describe(rollout)} on ${waitingHosts(rollout).join(', ')}. Each change is kept only if NixFence can still reach the host. The first problem stops everything.`),
    onSubmit: () => { runRollout(rollout); }});
}
async function runRollout(state) {
  running = true; render();
  try {
    while (state.phase === 'ready' && csrf) {
      toast(`Changing ${waitingHosts(state)[0]}...`);
      state = await v1(`rollouts/${state.id}/next`, 'POST');
      await reload();
    }
    toast(`Group change: ${PHASES[state.phase][0]}.`, state.phase === 'stopped');
  } catch (error) { toast(friendly(error.message), true); } finally { running = false; }
  if (csrf) await reload().catch(() => {});
}
function cancelRollout(rollout) {
  ask('Stop this group change?', 'Hosts that were already changed stay changed. A change that waits for you still has to be kept or undone.', 'Stop here',
    () => { act(() => v1(`rollouts/${rollout.id}/cancel`, 'POST'), 'Stopped.'); });
}

/* ---------- Making a change ---------- */

function timerField() {
  const value = h('input', {type: 'hidden', value: '300'}), buttons = [[180, '3 minutes'], [300, '5 minutes'], [600, '10 minutes']].map(([seconds, label]) => h('button', {type: 'button', 'aria-pressed': String(seconds === 300), onclick: (event) => {
    value.value = String(seconds);
    for (const each of buttons) each.setAttribute('aria-pressed', String(each === event.currentTarget));
  }}, label));
  const node = h('div', {role: 'group', 'aria-label': 'Undo by itself after'}, h('strong.small', {}, 'Undo by itself after'), h('div.modes', {}, buttons), h('p.hint', {}, 'If you lose access or forget it, the host restores itself.'), value);
  return {node, seconds: () => Number(value.value)};
}
function targetField(id) {
  const groups = data.groups.filter(group => group.host_ids.includes(id) && group.host_ids.length > 1);
  const select = options([['', `Only ${hostName(id)}`], ...groups.map(group => [group.id, `Group ${group.name}, ${hostName(id)} first`])], '');
  return {select, node: groups.length ? field('Where', select) : null};
}
async function change(id, path, body, group) {
  const out = group ? await v1('rollouts', 'POST', {group_id: Number(group), first_host_id: id, change: body}) : await v1(`hosts/${id}/changes/${path}`, 'POST', body);
  await reload(); refreshHost(id);
  if (out.status === 'awaiting_approval') toast('Sent. A second person has to approve it; nothing was changed yet.');
  else if (out.phase === 'stopped') throw new Error(`The first host failed. ${out.hosts.find(item => item.status === 'failed')?.detail || ''}`);
  else if (out.phase === 'done') toast('Every host in the group already has this.');
  else { toast('Done. Check that everything still works, then keep or undo the change.'); window.scrollTo(0, 0); }
}
// Refused or failed: the host may still have an open change, so show what is known.
const tryChange = (...args) => change(...args).catch(async (error) => { await reload().catch(() => {}); refreshHost(args[0]); throw error; });

function allowForm(id) {
  const timer = timerField(), where = targetField(id);
  const list = h('datalist', {id: 'services'}, host.info.services.map(name => h('option', {value: name}, SERVICES[name] || name)));
  const service = h('input', {id: 'allow-service', placeholder: 'Type to search, for example https', autocomplete: 'off'}); service.setAttribute('list', 'services');
  const port = h('input', {id: 'allow-port', placeholder: '8443 or 8000-8010', autocomplete: 'off', inputMode: 'text', pattern: '\\s*\\d{1,5}\\s*(-\\s*\\d{1,5}\\s*)?'});
  const protocol = options([['tcp', 'TCP (most programs)'], ['udp', 'UDP']], 'tcp'), source = h('input', {placeholder: 'Anyone', autocomplete: 'off'});
  const quick = h('div.quick', {}, ['https', 'http', 'ssh', 'postgresql', 'mysql'].filter(name => host.info.services.includes(name))
    .map(name => button(SERVICES[name], () => { service.value = name; tell(); })));
  const byService = h('div.block', {}, quick, field('Service', service), list);
  const byPort = h('div.block', {}, h('div.pair', {}, field('Port or range', port), field('Protocol', protocol)),
    field('Who may connect', source, 'Leave empty for anyone, or enter an address or network such as 10.0.0.0/8.'));
  const modes = [button('A service', () => mode(true)), button('A port', () => mode(false))];
  let services = true;
  function mode(value) {
    services = value; byService.hidden = !value; byPort.hidden = value;
    service.required = value; port.required = !value;
    modes[0].setAttribute('aria-pressed', value); modes[1].setAttribute('aria-pressed', !value);
    tell();
  }
  const says = h('p.says', {'aria-live': 'polite'});
  function tell() {
    const name = service.value.trim(), ports = port.value.replace(/\s/g, '');
    const what = services ? name && (SERVICES[name] || name) : /^\d+(-\d+)?$/.test(ports) && `${ports.includes('-') ? 'ports' : 'port'} ${ports}/${protocol.value}`;
    says.textContent = what ? `${services || !source.value.trim() ? 'Anyone who can reach' : `Only ${source.value.trim()} on the way to`} ${hostName(id)} can then use ${what}.` : 'Choose what to let in.';
  }
  for (const input of [service, port, protocol, source]) input.addEventListener('input', tell);
  mode(true);
  openForm({title: `Allow something in on ${hostName(id)}`, submit: data.settings.require_approval ? 'Ask for approval' : 'Allow it',
    body: [h('div.modes', {}, modes), byService, byPort, says, where.node, timer.node],
    onSubmit: () => {
      const common = {zone: host.zone, allow: true, rollback_seconds: timer.seconds()};
      if (services) return tryChange(id, 'service', {...common, service: service.value.trim()}, where.select.value);
      return tryChange(id, 'firewall', {...common, ...parsePorts(port.value.replace(/\s/g, '')), protocol: protocol.value,
        ...(source.value.trim() ? {source: source.value.trim()} : {})}, where.select.value);
    }});
}
function changeForm(id, path, body, title, text) {
  const timer = timerField(), where = targetField(id);
  openForm({title, submit: data.settings.require_approval ? 'Ask for approval' : /^(Stop allowing|Turn on|Turn off)/.exec(title)?.[0] || 'Allow it', body: [text && h('p', {}, text), where.node, timer.node],
    onSubmit: () => tryChange(id, path, {...body, rollback_seconds: timer.seconds()}, where.select.value)});
}
function blockForm(id, target) {
  changeForm(id, target.service ? 'service' : 'firewall', {zone: host.zone, ...target, allow: false}, `Stop allowing ${ruleName(target)}?`,
    target.service === 'ssh' ? 'Careful: SSH is how you and NixFence reach this host.' : 'New connections are refused right away.');
}
// Turn a firewalld entry into a change; null when the panel cannot manage it.
const SOURCE_RULE = /^rule family="ipv[46]" source address="([^"]+)" port port="([\d-]+)" protocol="(tcp|udp)" accept$/;
function parsePorts(value) {
  const [first, last] = value.split('-').map(Number);
  return last ? {port: first, port_end: last} : {port: first};
}
function portTarget(entry) {
  const found = /^([\d-]+)\/(tcp|udp)$/.exec(entry);
  return found && {...parsePorts(found[1]), protocol: found[2]};
}
function sourceTarget(entry) {
  const found = SOURCE_RULE.exec(entry);
  return found && {...parsePorts(found[2]), protocol: found[3], source: found[1]};
}

/* ---------- Hosts ---------- */

function hostPill(item) {
  if (checking?.now.has(item.id)) return pill('checking...');
  if (data.operations.some(op => op.host_id === item.id && UNRESOLVED.includes(op.status))) return pill('change waiting', 'wait');
  const status = item.check?.status;
  return status === 'ok' ? pill('as expected', 'good') : status === 'changed' ? pill('changed outside NixFence', 'wait')
    : status === 'unreachable' ? pill('could not be reached', 'bad') : pill('not checked yet');
}
// Compare every host with its saved state now, a few at a time.
let checking = null;
async function checkAll() {
  const queue = data.hosts.map(item => item.id);
  checking = {total: queue.length, done: 0, now: new Set()};
  const worker = async () => {
    for (let id = queue.shift(); id !== undefined && csrf; id = queue.shift()) {
      checking.now.add(id); render(true);
      try { await v1(`hosts/${id}/drift`); } catch (_) { /* The server keeps the result for the list. */ }
      checking.now.delete(id); checking.done += 1;
      if (csrf) await reload().catch(() => {});
    }
  };
  await Promise.all([worker(), worker(), worker()]);
  checking = null;
  if (!csrf) return;
  render(true);
  const bad = data.hosts.filter(item => ['changed', 'unreachable'].includes(item.check?.status)).length;
  toast(bad ? `${plural(bad, 'host')} ${bad === 1 ? 'needs' : 'need'} a look.` : 'Every host is as expected.');
}
function hostsPage() {
  const add = can('administrator') && button('Add host', addHost, 'primary');
  if (!data.hosts.length) {
    return [h('div.head', {}, h('div', {}, h('h1', {tabIndex: -1}, 'Hosts'))), h('div.empty', {}, h('h2', {}, 'Add your first Linux host'),
      h('p', {}, 'NixFence manages the firewall of Rocky Linux, AlmaLinux and RHEL 9 and 10. Prepare the host once:'),
      h('ol', {}, h('li', {}, 'Copy the folder ', h('code', {}, 'host'), ' and the file ', h('code', {}, 'secrets/id_ed25519.pub'), ' to it and run this as root:', h('pre', {}, h('code', {}, 'bash host/install.sh id_ed25519.pub'))),
        h('li', {}, 'Put the SSH key of the host into ', h('code', {}, 'secrets/known_hosts'), ', so NixFence knows it talks to the right machine.'),
        h('li', {}, 'Add the host here.')),
      h('div.actions', {}, add, h('a', {href: `${REPO}/HOST_PREPARATION.md`, target: '_blank', rel: 'noopener noreferrer'}, 'Step-by-step guide')))];
  }
  const troubled = data.hosts.filter(item => ['changed', 'unreachable'].includes(item.check?.status)).length;
  const summary = troubled ? `${troubled} of ${plural(data.hosts.length, 'host')} ${troubled === 1 ? 'needs' : 'need'} a look.` : `${plural(data.hosts.length, 'host')}.`;
  return [h('div.head', {}, h('div', {}, h('h1', {tabIndex: -1}, 'Hosts'), h('p.soft', {role: 'status'}, checking ? `Checking, ${checking.done} of ${checking.total} done` : summary)),
    h('div.actions', {}, h('button', {type: 'button', id: 'check-all', disabled: Boolean(checking), onclick: checkAll}, 'Check all now'), add)),
    checking && progressBar(checking.done / checking.total),
    h('ul.list', {}, data.hosts.map(item => h('li', {},
      h('a.what', {href: `#/hosts/${item.id}`}, h('strong', {}, item.name),
        h('span.soft', {}, [item.address, ...data.groups.filter(group => group.host_ids.includes(item.id)).map(group => `group ${group.name}`),
          item.check ? `checked ${ago(item.check.checked_at)}` : ''].filter(Boolean).join(' · '))), hostPill(item), checking?.now.has(item.id) && h('div.bar.open', {}, h('i'))))),
    data.monitoring.minutes > 0 && data.monitoring.last_run > 0 && h('div.block', {}, h('p.hint', {}, 'Next regular check in ', clock(data.monitoring.last_run + data.monitoring.minutes * 60)),
      timeBar(data.monitoring.last_run, data.monitoring.last_run + data.monitoring.minutes * 60)),
    !data.monitoring.minutes && h('p.hint', {}, 'Hosts are checked only when you open them. ',
      can('administrator') && h('a', {href: '#/settings/checks'}, 'Check them regularly'))];
}
function addHost() {
  const name = h('input', {placeholder: 'web-01', required: true, pattern: '[A-Za-z0-9][A-Za-z0-9_.\\-]*', maxLength: 64});
  const address = h('input', {placeholder: '192.0.2.10 or web-01.example.com', required: true});
  const user = h('input', {value: 'nixfence', required: true}), port = h('input', {type: 'number', min: 1, max: 65535, value: '22', required: true});
  openForm({title: 'Add a host', submit: 'Add host', body: [field('Name', name, 'How it is shown in NixFence.'), field('Address', address),
    h('details', {}, h('summary', {}, 'SSH user and port'), h('div.pair', {}, field('User', user), field('Port', port))),
    h('p.hint', {}, 'The host must be prepared first. ', h('a', {href: `${REPO}/HOST_PREPARATION.md`, target: '_blank', rel: 'noopener noreferrer'}, 'How to prepare a host'))],
  onSubmit: async () => {
    const out = await v1('hosts', 'POST', {name: name.value, address: address.value.trim(), ssh_user: user.value, ssh_port: Number(port.value)});
    await reload(); toast(`Added ${name.value} (${out.inspection.os.name}).`); location.hash = `#/hosts/${out.id}`;
  }});
}
function removeHost(item) {
  const open = data.operations.some(op => op.host_id === item.id && UNRESOLVED.includes(op.status));
  ask(`Remove ${item.name}?`, `NixFence forgets this host. The host itself is not changed; its SSH user and helper stay installed.${open ? ' It has a change that waits for you. If you never kept it, only the timer on the host will undo it.' : ''}`,
    'Remove host', async () => {
      await v1(`hosts/${item.id}${open ? '?force=true' : ''}`, 'DELETE');
      location.hash = '#/hosts'; await reload(); toast(`Removed ${item.name}.`);
    });
}

// Every answer belongs to the host object it was asked for; a late one for another host is dropped.
const READING = ['Connect', 'Read the rules', 'Compare with the saved state'];
async function openHost(id) {
  host = {id, step: 0}; render();
  const mine = host, next = (step) => { mine.step = step; if (mine === host) render(); };
  try {
    const info = await v1(`hosts/${id}/inspect`);
    Object.assign(mine, {info, zone: info.default_zone}); next(1);
    mine.rules = await v1(`hosts/${id}/firewall?zone=${encodeURIComponent(mine.zone)}`); next(2);
    await loadState(mine);
  } catch (error) { mine.error = error.message; }
  next(3);
  await reload().catch(() => {});
}
async function loadState(mine) {
  const open = data.operations.some(op => op.host_id === mine.id && UNRESOLVED.includes(op.status));
  try { mine.drift = open ? null : await v1(`hosts/${mine.id}/drift`); } catch (error) { mine.drift = {error: error.message}; }
  try {
    mine.snapshots = (await v1(`hosts/${mine.id}/snapshots`)).items;
    mine.old = mine.snapshots[1]?.id; mine.new = mine.snapshots[0]?.id;
    await compare(mine);
  } catch (error) { mine.snapshots = []; mine.compareError = error.message; }
  if (mine === host) render();
}
async function compare(mine) {
  mine.compared = mine.old ? (await v1(`hosts/${mine.id}/snapshots/compare?old=${mine.old}&new=${mine.new}`)).changes : [];
}
async function refreshHost(id) {
  if (host.id !== id || !host.info) return;
  const mine = host;
  await working((async () => {
  try { mine.rules = await v1(`hosts/${id}/firewall?zone=${encodeURIComponent(mine.zone)}`); if (mine.booleans) mine.booleans = (await v1(`hosts/${id}/selinux/booleans`)).items; }
  catch (error) { toast(friendly(error.message), true); }
  await loadState(mine);
  if (mine.policy) await previewPolicy(mine);
  })());
}
function hostPage(id, tab) {
  const item = data.hosts.find(entry => entry.id === id);
  if (!item) return [h('h1', {tabIndex: -1}, 'This host is not in NixFence'), h('p', {}, h('a', {href: '#/hosts'}, 'Back to all hosts'))];
  if (host.id !== id) { queueMicrotask(() => openHost(id)); return [h('h1', {tabIndex: -1}, item.name)]; }
  const head = h('div.head', {}, h('div', {}, h('a.small', {href: '#/hosts'}, 'All hosts'), h('h1', {tabIndex: -1}, item.name),
    h('p.soft', {}, [host.info?.os.name, item.address, host.info && `SELinux ${host.info.selinux.toLowerCase()}`].filter(Boolean).join(' · '))),
  h('div.actions', {}, button('Refresh', () => openHost(id)), can('administrator') && button('Remove', () => removeHost(item))));
  const reading = host.step < 3 && h('div', {role: 'status'}, steps(READING.map((label, index) => [label, index < host.step ? 'done' : index === host.step ? 'now' : ''])));
  if (!host.rules && !host.error) return [head, reading];
  if (host.error) return [head, h('div.notice.bad', {}, h('strong', {}, 'The host could not be read'), h('p', {}, friendly(host.error)), h('div.actions', {}, button('Try again', () => openHost(id))))];
  const tabs = {firewall: ['Firewall', firewallTab], selinux: ['SELinux', selinuxTab], history: ['History', historyTab], policy: ['Policy file', policyTab]};
  const current = tabs[tab] ? tab : 'firewall';
  return [head, reading, driftNotice(id), h('div.tabs', {}, Object.entries(tabs).map(([key, [label]]) => h('a', {href: `#/hosts/${id}/${key}`, 'aria-current': key === current && 'page'}, label))), ...tabs[current][1](id)];
}
function driftNotice(id) {
  const drift = host.drift;
  if (!drift) return null;
  if (drift.error) return h('div.notice', {}, h('p', {}, `NixFence could not compare this host with its saved state. ${friendly(drift.error)}`));
  const accept = can('operator') && button('This is fine, accept it', () => act(() => v1(`hosts/${id}/drift/accept`, 'POST', {digest: drift.digest}), 'Accepted. The host itself was not changed.').then(() => refreshHost(id)));
  if (!drift.expected) return h('div.notice.wait', {}, h('strong', {}, 'NixFence does not know yet how this host should look'), h('p', {}, 'Look at the rules below. If they are right, accept them; later changes by others are then reported.'), h('div.actions', {}, accept));
  if (!drift.changes.length) return null;
  return h('div.notice.wait', {}, h('strong', {}, 'Somebody changed this host outside NixFence'), differences(drift.changes), h('div.actions', {}, accept));
}
// The fence shows what the host lets in at this moment; a gate and its row in the list light up together.
const SHORT = {http: 'HTTP', https: 'HTTPS', ssh: 'SSH', cockpit: 'Cockpit', dns: 'DNS', ftp: 'FTP', smtp: 'SMTP', nfs: 'NFS', mysql: 'MySQL', postgresql: 'PostgreSQL', samba: 'Samba'};
function fence(id, gates, special) {
  const light = (key, on) => { for (const el of $('page').querySelectorAll(`[data-rule="${CSS.escape(key)}"]`)) el.classList.toggle('lit', on); };
  const pending = data.operations.some(op => op.host_id === id && op.status === 'pending');
  return h('div.yard', {}, h('div.out', {}, h('span', {}, 'Network'), h('span.soft', {}, special ? `${plural(special, 'special rule')} not drawn` : '')),
    h('ul.fence', {'aria-label': 'Open gates'}, gates.map(({key, target, now, later, fresh}) => h('li', {}, h('button', {type: 'button', className: `gate${now ? '' : ' shut'}${now && !later && pending ? ' temp' : ''}${fresh ? ' fresh' : ''}`, 'data-rule': key,
      title: ruleName(target), onmouseenter: () => light(key, true), onmouseleave: () => light(key, false), onfocus: () => light(key, true), onblur: () => light(key, false),
      onclick: () => $('page').querySelector(`li[data-rule="${CSS.escape(key)}"]`).scrollIntoView({block: 'center', behavior: 'smooth'})},
    h('span', {}, target.service ? SHORT[target.service] || target.service : `${target.port}${target.port_end ? `-${target.port_end}` : ''}/${target.protocol}`),
    h('span.hint', {}, now ? target.source || 'anyone' : 'after a reboot'), h('span.hole', {'aria-hidden': 'true'}, h('i')))))),
    h('div.in', {}, h('span', {}, hostName(id)), h('span.soft', {}, gates.some(gate => gate.now) ? `${plural(gates.filter(gate => gate.now).length, 'gate')} open` : 'No gate open')));
}
function firewallTab(id) {
  const {info, rules} = host, rows = [], gates = [], before = host.seen;
  let special = 0;
  const active = data.operations.some(op => op.host_id === id && UNRESOLVED.includes(op.status));
  const sshPort = data.hosts.find(item => item.id === id).ssh_port;
  const needed = (target) => target.service ? target.service === 'ssh' && sshPort === 22
    : !target.source && target.protocol === 'tcp' && target.port <= sshPort && sshPort <= (target.port_end || target.port);
  for (const [list, toTarget] of [[rules.services, service => ({service})], [rules.ports, portTarget], [rules.rich_rules, sourceTarget]]) {
    const entries = [...new Set([...list.runtime, ...list.permanent])].sort((a, b) => a.localeCompare(b, 'en', {numeric: true}));
    for (const entry of entries) {
      const target = toTarget(entry), now = list.runtime.includes(entry), later = list.permanent.includes(entry);
      const fresh = Boolean(before && before.zone === host.zone && !before.rules.includes(entry) && now);
      if (target) gates.push({key: entry, target, now, later, fresh}); else special += 1;
      rows.push(h('li', {'data-rule': entry, className: fresh ? 'fresh' : ''}, h('div.what', {}, h('strong', {}, target ? ruleName(target) : 'Special rule'),
        !target ? h('code', {}, entry) : target.service && SERVICES[target.service] && h('span.soft', {}, target.service)),
      now && !later && pill('only until a reboot', 'wait'), !now && later && pill('only after a reboot', 'wait'),
      target && (needed(target) ? h('span.soft.small', {}, 'needed by NixFence') : can('operator')
        && h('button', {type: 'button', disabled: active, onclick: () => blockForm(id, target)}, 'Stop allowing'))));
    }
  }
  host.seen = {zone: host.zone, rules: gates.filter(gate => gate.now).map(gate => gate.key)};
  const zones = info.zones.map(name => [name, name === info.default_zone ? `${name} (default)` : name]);
  return [h('div.head', {}, h('div', {}, h('h2', {}, 'Allowed in'), h('p.soft', {}, 'Everything else is refused, unless a special rule or another zone says otherwise.')),
    can('operator') && h('button.primary', {type: 'button', disabled: active, title: active ? 'Keep or undo the open change first' : '', onclick: () => allowForm(id)}, 'Allow something')),
  host.zone !== 'trusted' && fence(id, gates, special),
  host.zone === 'trusted' && h('div.notice.wait', {}, h('p', {}, 'The zone trusted accepts every connection, whatever is listed here.')),
  rows.length ? h('ul.list', {}, rows) : h('div.empty', {}, h('p', {}, `No rules in the zone ${host.zone}.`)),
  h('div.pick', {}, field('Zone', h('select', {id: 'zone', value: host.zone, onchange: (event) => showZone(event.target.value)}, zones.map(([value, label]) => h('option', {value}, label))),
    'A zone is a set of rules for a network. Most hosts use only the default one.'))];
}
async function showZone(zone) {
  const mine = host;
  try { const rules = await v1(`hosts/${mine.id}/firewall?zone=${encodeURIComponent(zone)}`); Object.assign(mine, {zone, rules}); if (mine.policy) await previewPolicy(mine); }
  catch (error) { toast(friendly(error.message), true); }
  if (mine === host) render(true);
}
async function loadBooleans(mine) {
  try { mine.booleans = (await v1(`hosts/${mine.id}/selinux/booleans`)).items; } catch (error) { mine.booleanError = error.message; }
  if (mine === host) render();
}
function selinuxTab(id) {
  if (host.info.selinux.toLowerCase() === 'disabled') return [h('div.empty', {}, h('h2', {}, 'SELinux is off on this host'), h('p', {}, 'There is nothing to set here until it is turned on.'))];
  if (host.booleanError) return [h('div.notice.bad', {}, h('p', {}, friendly(host.booleanError)))];
  if (!host.booleans) { if (!host.asked) { host.asked = true; loadBooleans(host); } return [h('p.soft', {role: 'status'}, 'Reading the SELinux settings...')]; }
  const active = data.operations.some(op => op.host_id === id && UNRESOLVED.includes(op.status));
  const list = h('ul.list', {});
  const fill = () => {
    const words = (host.search || '').toLowerCase().split(/\s+/).filter(Boolean);
    const found = host.booleans.filter(item => words.every(word => item.name.includes(word)));
    list.replaceChildren(...found.slice(0, 60).map(item => h('li', {}, h('div.what', {}, h('code', {}, item.name)), h('span.soft', {}, item.enabled ? 'on' : 'off'),
      can('operator') && h('button.switch', {type: 'button', role: 'switch', 'aria-checked': String(item.enabled), 'aria-label': item.name, disabled: active,
        onclick: () => changeForm(id, 'selinux', {name: item.name, enabled: !item.enabled}, `Turn ${item.enabled ? 'off' : 'on'} ${item.name}?`, 'Keeping it later can take up to a minute.')}))),
    ...(found.length > 60 ? [h('li', {}, h('span.soft', {}, `${found.length - 60} more. Search to narrow the list.`))] : []),
    ...(found.length ? [] : [h('li', {}, h('span.soft', {}, 'Nothing found.'))]));
  };
  fill();
  return [h('div.head', {}, h('div', {}, h('h2', {}, 'SELinux settings'), h('p.soft', {}, 'Switches that allow programs to do more, such as a web server that may open network connections.'))),
    h('input', {id: 'search', type: 'search', placeholder: 'Search, for example httpd', value: host.search || '', 'aria-label': 'Search settings', oninput: (event) => { host.search = event.target.value; fill(); }}), list];
}
function snapshotLabel(item) {
  const op = item.reason.startsWith('change ') && data.operations.find(entry => entry.id === item.reason.slice(7));
  return `${when(item.created_at)}: ${op ? describe(op) : {enrolled: 'host added', accepted: 'state accepted'}[item.reason] || 'change kept'}`;
}
function historyTab(id) {
  const mine = host, ops = data.operations.filter(op => op.host_id === id);
  const choose = (key) => h('select', {id: `state-${key}`, value: String(mine[key]), onchange: async (event) => {
    mine[key] = Number(event.target.value);
    try { await compare(mine); } catch (error) { toast(friendly(error.message), true); }
    render(true);
  }}, mine.snapshots.map(item => h('option', {value: String(item.id)}, snapshotLabel(item))));
  return [h('div.block', {}, h('h2', {}, 'Changes'), ops.length ? h('ul.list', {}, ops.map(operationRow)) : h('p.soft', {}, 'No changes yet.')),
    mine.compareError && h('p.error', {}, friendly(mine.compareError)),
    mine.snapshots?.length > 1 && h('div.block', {}, h('h2', {}, 'Compare two moments'), h('div.pair', {}, field('From', choose('old')), field('To', choose('new'))),
      mine.compared?.length ? h('div.notice', {}, differences(mine.compared)) : h('p.soft', {}, 'No differences.'))];
}
function policyTab(id) {
  const mine = host, out = mine.preview;
  const file = h('input', {type: 'file', id: 'policy-file', accept: '.json', 'aria-label': 'Policy file', onchange: async (event) => {
    const chosen = event.target.files[0];
    if (!chosen) return;
    try { mine.policy = JSON.parse(await chosen.text()); mine.policyName = chosen.name; } catch (_) { mine.policy = null; toast(`${chosen.name} is not valid JSON.`, true); return; }
    await previewPolicy(mine);
  }});
  const step = (item, index) => h('li', {}, h('div.what', {}, h('strong', {}, `${item.allow ? 'Allow' : 'Stop allowing'} ${ruleName(item)}`)),
    index ? h('span.soft', {}, 'later') : can('operator') && button('Do this step', () => changeForm(id, item.service ? 'service' : 'firewall', item, `${item.allow ? 'Allow' : 'Stop allowing'} ${ruleName(item)}?`), 'primary'));
  return [h('div.block', {}, h('h2', {}, 'Compare with a policy file'), h('p.soft', {}, `Choose a JSON file that says what should be allowed. NixFence lists what differs in the zone ${host.zone}. You make the changes one by one.`), file),
    out && h('div.block', {}, h('h2', {}, out.title), out.notes.length > 0 && h('div.notice', {}, h('ul', {}, out.notes.map(note => h('li', {}, note)))),
      out.steps.length > 0 && h('ol.list', {}, out.steps.map(step)))];
}
async function previewPolicy(mine) {
  const open = data.operations.some(op => op.host_id === mine.id && UNRESOLVED.includes(op.status));
  const show = (title, notes = [], steps = []) => { mine.preview = {title, notes, steps}; };
  try {
    if (open) show('Keep or undo the open change to see the next step');
    else {
      const out = await v1(`hosts/${mine.id}/policy/preview`, 'POST', {zone: mine.zone, policy: mine.policy});
      if (out.blockers.length) show(`${out.policy} cannot be used here`, out.blockers);
      else show(out.steps.length ? `${out.policy}: ${plural(out.steps.length, 'step')} left` : `${out.policy}: everything matches`, [...out.warnings.map(note => `Careful: ${note}`), ...out.kept], out.steps);
    }
  } catch (error) { show('The file could not be used', [error.message]); }
  if (mine === host) render(true);
}

/* ---------- Groups ---------- */

function groupsPage() {
  const add = can('administrator') && data.hosts.length > 0 && button('New group', () => groupForm(null), 'primary');
  return [h('div.head', {}, h('div', {}, h('h1', {tabIndex: -1}, 'Groups'), h('p.soft', {}, 'Make one change on several hosts. NixFence starts with one host and goes on only after you checked it.')), add),
    data.groups.length ? h('ul.list', {}, data.groups.map(group => h('li', {}, h('div.what', {}, h('strong', {}, group.name), h('span.soft', {}, group.host_ids.map(hostName).join(', ') || 'No hosts')),
      can('administrator') && h('div.actions', {}, button('Edit', () => groupForm(group)), button('Remove', () => ask(`Remove the group ${group.name}?`, 'Its hosts stay in NixFence.', 'Remove group',
        async () => { await v1(`groups/${group.id}`, 'DELETE'); await reload(); toast('Group removed.'); }))))))
      : h('div.empty', {}, h('p', {}, data.hosts.length ? 'No groups yet.' : 'Add hosts first, then you can group them.')),
    data.groups.length > 0 && h('p.hint', {}, 'To change a group, open one of its hosts, choose the change and select the group under "Where".')];
}
function groupForm(group) {
  const name = h('input', {value: group?.name || '', placeholder: 'web-servers', required: true, pattern: '[A-Za-z0-9][A-Za-z0-9_.\\-]*', maxLength: 64});
  const boxes = data.hosts.map(item => h('input', {type: 'checkbox', value: String(item.id), checked: Boolean(group?.host_ids.includes(item.id))}));
  openForm({title: group ? `Edit ${group.name}` : 'New group', submit: 'Save group',
    body: [field('Name', name), h('div.boxes', {role: 'group', 'aria-label': 'Hosts'}, boxes.map((box, index) => h('label.check', {}, box, data.hosts[index].name)))],
    onSubmit: async () => {
      await v1(group ? `groups/${group.id}` : 'groups', group ? 'PUT' : 'POST', {name: name.value, host_ids: boxes.filter(box => box.checked).map(box => Number(box.value))});
      await reload(); toast(`Saved the group ${name.value}.`);
    }});
}

/* ---------- Activity ---------- */

function operationRow(op) {
  const [label, kind] = STATES[op.status] || [op.status, ''];
  return h('li', {}, h('div.what', {}, h('strong', {}, describe(op)), h('span.soft', {}, `${hostName(op.host_id)} · ${when(op.created_at)}`), op.detail && h('span.soft', {}, op.detail)), pill(label, kind));
}
let events = 30;
function activityPage() {
  const ended = data.requests.filter(item => item.status !== 'waiting');
  return [h('div.head', {}, h('div', {}, h('h1', {tabIndex: -1}, 'Activity')), button('Download as CSV', () => download('/api/v1/audit/export', 'nixfence-audit.csv'))),
    h('div.block', {}, h('h2', {}, 'Changes'), data.operations.length ? h('ul.list', {}, data.operations.slice(0, 20).map(operationRow)) : h('p.soft', {}, 'No changes yet.')),
    data.rollouts.length > 0 && h('div.block', {}, h('h2', {}, 'Group changes'), h('ul.list', {}, data.rollouts.map(item => h('li', {}, h('div.what', {}, h('strong', {}, `${item.group_name}: ${describe(item)}`),
      item.hosts.map(entry => h('span.soft', {}, `${entry.name}: ${ON_HOST[entry.status] || entry.status}${entry.detail ? ` (${entry.detail})` : ''}`))), pill(...PHASES[item.phase]))))),
    ended.length > 0 && h('div.block', {}, h('h2', {}, 'Approvals'), h('ul.list', {}, ended.slice(0, 20).map(item => h('li', {}, h('div.what', {}, h('strong', {}, describe(item.operation)),
      h('span.soft', {}, `${requestHosts(item)}. Asked by ${item.requested_by}${item.decided_by && item.status !== 'withdrawn' ? `, decided by ${item.decided_by}` : ''}`), item.detail && h('span.soft', {}, item.detail)), pill(...REQUESTS[item.status]))))),
    h('div.block', {}, h('h2', {}, 'Everything that happened'), h('ul.list', {}, data.audit.slice(0, events).map(event => h('li', {}, h('div.what', {}, h('strong', {}, eventName(event.action)),
      h('span.soft', {}, [event.actor, event.host_id && hostName(event.host_id), when(event.created_at)].filter(Boolean).join(' · ')),
      event.detail && event.detail !== '{}' && h('details.small', {}, h('summary', {}, 'Details'), eventDetail(event.detail)))))),
    data.audit.length > events && h('div', {}, button('Show more', () => { events += 50; render(true); })))];
}
async function download(path, fallback) {
  try {
    const response = await fetch(path, {credentials: 'same-origin', cache: 'no-store'});
    if (!response.ok) { if (response.status === 401) showLogin(); throw new Error(`The download failed (HTTP ${response.status}).`); }
    const url = URL.createObjectURL(await response.blob());
    h('a', {href: url, download: /filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '')?.[1] || fallback}).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    await reload();
  } catch (error) { toast(error.message, true); }
}

/* ---------- Settings ---------- */

function settingsPage(tab) {
  const tabs = {checks: ['Checks and messages', checksTab], users: ['Users', usersTab], tokens: ['API tokens', tokensTab], backup: ['Backup', backupTab]};
  const current = tabs[tab] ? tab : 'checks';
  return [h('h1', {tabIndex: -1}, 'Settings'), h('div.tabs', {}, Object.entries(tabs).map(([key, [label]]) => h('a', {href: `#/settings/${key}`, 'aria-current': key === current && 'page'}, label))), ...tabs[current][1]()];
}
function checksTab() {
  const state = data.monitoring;
  const webhook = () => {
    const address = h('input', {type: 'url', placeholder: 'https://hooks.slack.com/...', required: true, maxLength: 2048, autocomplete: 'off'});
    openForm({title: 'Send messages to', submit: 'Save', body: [field('Webhook address', address, 'Slack and Mattermost work as they are. For Discord, add /slack to the end.'),
      h('p.hint', {}, 'Messages contain host names and the settings that differ. The address is not shown again.')],
    onSubmit: async () => { await v1('monitoring', 'PUT', {minutes: state.minutes, webhook: address.value.trim()}); await reload(); toast('Saved. Send a test message to see that it works.'); }});
  };
  return [h('div.block', {}, h('h2', {}, 'Regular checks'), h('p.soft', {}, 'NixFence looks for changes that somebody made outside it. It only reads from the hosts.'),
    h('div.pick', {}, field('Check every host', h('select', {id: 'minutes', value: String(state.minutes), onchange: (event) => act(() => v1('monitoring', 'PUT', {minutes: Number(event.target.value)}), 'Saved.')},
      Object.entries(MINUTES).map(([value, label]) => h('option', {value}, label))))),
    state.last_run > 0 && h('p.hint', {}, `Last check: ${ago(state.last_run)}`)),
  h('div.block', {}, h('h2', {}, 'Messages'), h('p.soft', {}, 'Get a message in your chat when a host changed, cannot be reached, or when nobody kept a change in time.'),
    state.webhook_error && h('div.notice.bad', {}, h('p', {}, `The last message did not arrive. ${state.webhook_error}.`)),
    h('div.actions', {}, state.webhook_host ? [h('span', {}, 'Sent to ', h('strong', {}, state.webhook_host)), button('Send a test', () => act(() => v1('monitoring/test', 'POST'), 'Test message sent.')), button('Change', webhook),
      button('Remove', () => ask('Stop sending messages?', 'The address is removed from NixFence.', 'Stop sending', async () => { await v1('monitoring', 'PUT', {minutes: state.minutes, webhook: ''}); await reload(); toast('No more messages are sent.'); }))]
      : button('Set up messages', webhook, 'primary')))];
}
const ROLE_TEXT = {viewer: 'Can look at everything except settings', operator: 'Can also change hosts', administrator: 'Can do everything'};
function usersTab() {
  return [h('div.block', {}, h('div.head', {}, h('h2', {}, 'Users'), button('Add user', () => userForm(null), 'primary')),
    h('ul.list', {}, data.users.map(user => h('li', {}, h('div.what', {}, h('strong', {}, user.name), h('span.soft', {}, `${user.role}. ${ROLE_TEXT[user.role]}.`)), user.second_factor && pill('two-factor on', 'good'),
      user.id === null ? h('span.soft', {}, 'built in') : user.name === me.username ? h('span.soft', {}, 'you') : h('div.actions', {}, button('Edit', () => userForm(user)),
        user.second_factor && button('Turn off two-factor', () => ask(`Turn off two-factor sign-in for ${user.name}?`, 'The password alone is then enough. Make sure you know who is asking.', 'Turn off', async () => { await v1(`users/${user.id}/second-factor`, 'DELETE'); await reload(); toast('Turned off.'); })),
        button('Remove', () => ask(`Remove ${user.name}?`, 'They are signed out now. The activity list keeps their name.', 'Remove user', async () => { await v1(`users/${user.id}`, 'DELETE'); await reload(); toast(`Removed ${user.name}.`); }))))))),
  h('div.block', {}, h('h2', {}, 'Approval'), h('label.check', {}, h('input', {id: 'approval', type: 'checkbox', checked: data.settings.require_approval,
    onchange: (event) => act(() => v1('settings', 'PUT', {require_approval: event.target.checked}), (out) => out.require_approval ? 'Every change now needs a second person.' : 'Changes start without approval again.').then(() => render(true))}), 'Every change needs the approval of a second person'))];
}
function userForm(user) {
  const name = h('input', {value: user?.name || '', disabled: Boolean(user), required: true, pattern: '[A-Za-z0-9][A-Za-z0-9_.@\\-]*', maxLength: 64, autocomplete: 'off'});
  const role = options(ROLES.map(key => [key, `${key[0].toUpperCase()}${key.slice(1)}: ${ROLE_TEXT[key].toLowerCase()}`]), user?.role || 'viewer');
  const password = h('input', {type: 'password', minLength: 15, required: !user, autocomplete: 'new-password'});
  openForm({title: user ? `Edit ${user.name}` : 'Add a user', submit: user ? 'Save' : 'Add user',
    body: [field('Name', name), field('Role', role), field(user ? 'New password' : 'Password', password, user ? 'Leave empty to keep the current one.' : 'At least 15 characters. They can change it after signing in.')],
    onSubmit: async () => {
      if (user) await v1(`users/${user.id}`, 'PUT', {role: role.value, ...(password.value ? {password: password.value} : {})});
      else await v1('users', 'POST', {name: name.value, role: role.value, password: password.value});
      await reload(); toast(`Saved ${name.value}.`);
    }});
}
function tokensTab() {
  return [h('div.block', {}, h('div.head', {}, h('div', {}, h('h2', {}, 'API tokens'), h('p.soft', {}, 'For monitoring tools. A token can read and never change anything.')), button('Create token', tokenForm, 'primary')),
    data.tokens.length ? h('ul.list', {}, data.tokens.map(token => h('li', {}, h('div.what', {}, h('strong', {}, token.name), h('span.soft', {}, `Created ${when(token.created_at)} · ${token.used_at ? `last used ${ago(token.used_at)}` : 'never used'}`)),
      button('Remove', () => ask(`Remove the token ${token.name}?`, 'Tools that use it lose access now.', 'Remove token', async () => { await v1(`tokens/${token.id}`, 'DELETE'); await reload(); toast('Token removed.'); })))))
      : h('div.empty', {}, h('p', {}, 'No tokens yet.')))];
}
function tokenForm() {
  const name = h('input', {placeholder: 'grafana', required: true, pattern: '[A-Za-z0-9][A-Za-z0-9_.\\-]*', maxLength: 64, autocomplete: 'off'});
  openForm({title: 'Create a token', submit: 'Create', body: field('Name', name, 'The tool that will use it.'), onSubmit: async () => {
    const out = await v1('tokens', 'POST', {name: name.value});
    await reload();
    openForm({title: 'Copy the token now', submit: 'I copied it', cancel: null, onSubmit: () => {}, body: [h('p', {}, 'It is not shown again.'), h('pre', {}, h('code.copy', {}, out.token)),
      h('p.hint', {}, 'Send it as the header ', h('code', {}, 'Authorization: Bearer <token>'), '.')]});
  }});
}
function backupTab() {
  const file = h('input', {type: 'file', accept: '.sqlite3,.bak', hidden: true, onchange: () => {
    const chosen = file.files[0];
    if (chosen) ask(`Restore ${chosen.name}?`, 'The hosts, groups, changes and saved states in NixFence are replaced. Users, passwords and the activity list stay. No host is changed.', 'Restore', async () => {
      const out = await v1('restore', 'POST', chosen);
      host = {}; await reload(); toast(`Restored ${plural(out.hosts, 'host')} and ${plural(out.operations, 'change')}.`);
    });
    file.value = '';
  }});
  return [h('div.block', {}, h('h2', {}, 'Backup'), h('p.soft', {}, 'Holds hosts, groups, changes, saved states and the activity list. It has no users, passwords or keys, so also keep a copy of the folder ', h('code', {}, 'secrets'), '.'),
    h('div.actions', {}, button('Download backup', () => download('/api/v1/backup', 'nixfence.sqlite3'), 'primary'), button('Restore a backup', () => file.click()), file))];
}

/* ---------- Account ---------- */

function accountPage() {
  return [h('div.head', {}, h('div', {}, h('h1', {tabIndex: -1}, me.username), h('p.soft', {}, `${me.role}. ${ROLE_TEXT[me.role]}.`))),
    h('div.block', {}, h('h2', {}, 'Password'), h('div', {}, button('Change password', passwordForm))),
    h('div.block', {}, h('div.actions', {}, h('h2', {}, 'Two-factor sign-in'), me.second_factor ? pill('on', 'good') : pill('off')),
      h('p.soft', {}, 'After your password, NixFence also asks for a code from an app on your phone. A stolen password alone is then useless.'),
      h('div', {}, me.second_factor ? button('Turn off', factorOff) : button('Set up', factorOn, 'primary')))];
}
const passwordInput = (autocomplete) => h('input', {type: 'password', required: true, autocomplete, ...(autocomplete === 'new-password' ? {minLength: 15} : {})});
const codeInput = () => h('input', {inputMode: 'numeric', pattern: '[0-9]{6}', maxLength: 6, required: true, autocomplete: 'one-time-code', placeholder: '123456'});
function passwordForm() {
  const current = passwordInput('current-password'), next = passwordInput('new-password'), repeat = passwordInput('new-password');
  openForm({title: 'Change password', submit: 'Change password', body: [field('Current password', current), field('New password', next, 'At least 15 characters. A few random words work well.'), field('New password again', repeat)],
    onSubmit: async () => {
      if (next.value !== repeat.value) throw new Error('The new passwords are not the same.');
      await api('/api/auth/password', 'POST', {current: current.value, new: next.value}); toast('Password changed. Your other sessions were signed out.');
    }});
}
function factorOn() {
  const password = passwordInput('current-password');
  openForm({title: 'Set up two-factor sign-in', submit: 'Next', body: [h('p', {}, 'You need an authenticator app on your phone, for example Google Authenticator, Microsoft Authenticator or Aegis.'), field('Your password', password)], onSubmit: async () => {
    const setup = await api('/api/auth/second-factor', 'POST', {password: password.value}), code = codeInput();
    openForm({title: 'Scan this with the app', submit: 'Turn on', body: [h('img.qr', {src: setup.qr, alt: 'QR code for the authenticator app'}),
      h('details', {}, h('summary', {}, 'Cannot scan? Enter this key by hand'), h('code.copy', {}, setup.secret)), field('Code the app shows', code)],
    onSubmit: async () => { await api('/api/auth/second-factor/confirm', 'POST', {code: code.value}); me.second_factor = true; await reload(); toast('On. From now on you need a code to sign in.'); }});
  }});
}
function factorOff() {
  const password = passwordInput('current-password'), code = codeInput();
  openForm({title: 'Turn off two-factor sign-in', submit: 'Turn off', kind: 'danger', body: [field('Your password', password), field('Code from your app', code)],
    onSubmit: async () => { await api('/api/auth/second-factor/remove', 'POST', {password: password.value, code: code.value}); me.second_factor = false; await reload(); toast('Turned off.'); }});
}

/* ---------- Frame ---------- */

const NAV = [['hosts', 'Hosts'], ['groups', 'Groups'], ['activity', 'Activity'], ['settings', 'Settings', 'administrator']];
let shown = '', shownPage = '';
function render(force = false) {
  if (!data) return;
  const [, page = 'hosts', first, second] = location.hash.split('/');
  // Nothing new: leave the page alone, so that nobody loses their place.
  const state = JSON.stringify([location.hash, data, {...host, seen: null}, me, running]);
  if (state === shown && !force) return;
  shown = state;
  $('nav').replaceChildren(...NAV.filter(([, , role]) => !role || can(role)).map(([key, label]) => h('a', {href: `#/${key}`, 'aria-current': key === page && 'page'}, label)));
  $('who').textContent = me.username;
  $('attention').replaceChildren(...attention());
  const focused = document.activeElement?.id, caret = document.activeElement?.selectionStart;
  const opened = [...$('page').querySelectorAll('details')].map(item => item.open);
  const pages = {groups: groupsPage, activity: activityPage, account: accountPage, settings: () => can('administrator') ? settingsPage(first) : hostsPage(), hosts: () => first ? hostPage(Number(first), second) : hostsPage()};
  $('page').replaceChildren(...(pages[page] || hostsPage)().flat().filter(Boolean));
  const title = $('page').querySelector('h1');
  document.title = `${title.textContent} | NixFence`;
  const place = `${page}/${first || ''}/${second || ''}`;
  if (place === shownPage) {
    $('page').querySelectorAll('details').forEach((item, index) => { item.open = Boolean(opened[index]); });
    const again = focused && $('page').contains($(focused)) && $(focused);
    if (again) { again.focus(); if (typeof caret === 'number') again.setSelectionRange(caret, caret); }
  } else if (shownPage) { window.scrollTo(0, 0); if (shownPage.split('/').slice(0, 2).join() !== place.split('/').slice(0, 2).join()) title.focus(); }
  shownPage = place;
}
window.addEventListener('hashchange', () => { if ($('toast').classList.contains('bad')) toast(''); render(); });

function showLogin() {
  csrf = null; data = null; host = {}; shown = shownPage = '';
  for (const dialog of document.querySelectorAll('dialog')) dialog.remove();
  $('page').replaceChildren(); $('attention').replaceChildren();
  askCode(false); $('app').hidden = true; $('auth-screen').hidden = false; document.title = 'Sign in | NixFence';
}
function askCode(needed) {
  $('login-code-label').hidden = !needed; $('login-code').required = needed; $('login-code').value = '';
  if (needed) $('login-code').focus();
}
async function signedIn(auth) {
  csrf = auth.csrf; me = auth;
  await reload();
  $('auth-screen').hidden = true; $('app').hidden = false;
  $('version').textContent = `NixFence Community ${(await v1('about')).version}`;
}
$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault(); $('login-error').textContent = '';
  try {
    const auth = await api('/api/auth/login', 'POST', {username: $('login-user').value, password: $('login-pass').value, ...($('login-code').value ? {code: $('login-code').value} : {})});
    $('login-pass').value = ''; askCode(false); await signedIn(auth);
  } catch (error) {
    if (error.status === 428) askCode(true);
    $('login-error').textContent = error.status === 401 && error.message === 'Invalid credentials' ? 'Wrong user name or password.' : error.message;
  }
});
$('logout').addEventListener('click', async () => {
  try { await api('/api/auth/logout', 'POST'); } catch (_) { /* Always hide everything locally. */ }
  toast(''); showLogin(); location.hash = '#/hosts';
});

// Ask the host once what happened after a deadline passed, leaving time for the rollback itself.
const asked = new Set();
async function checkExpired() {
  if (!can('operator')) return;
  for (const op of data.operations.filter(item => item.status === 'needs_review' && !asked.has(item.id)
    && item.detail.startsWith('Rollback deadline passed') && Date.now() / 1000 > item.expires_at + 10)) {
    asked.add(op.id);
    await act(() => v1(`operations/${op.id}/verify`, 'POST'), (out) => `Nobody kept "${describe(op)}" on ${hostName(op.host_id)} in time. It is ${STATES[out.status]?.[0] || out.status}.`);
    refreshHost(op.host_id);
  }
}
let waited = 0;
async function refresh() {
  waited += 5;
  const open = data && (data.operations.some(op => UNRESOLVED.includes(op.status)) || data.requests.some(item => item.status === 'waiting'));
  if (csrf && data && !document.hidden && !running && (open || waited >= 30)) {
    waited = 0;
    try { await reload(); await checkExpired(); } catch (_) { /* The next round tries again. */ }
  }
  setTimeout(refresh, 5000);
}
setInterval(tick, 1000);
(async () => {
  try { await signedIn(await api('/api/auth/session')); } catch (_) { showLogin(); }
  refresh();
})();
