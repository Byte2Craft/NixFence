'use strict';
const $ = (id) => document.getElementById(id);
let csrf = null;
let hosts = [];
let operations = [];
let audit = [];
let groups = [];
let rollouts = [];
let editedGroup = null;
let users = [];
let tokens = [];
let editedUser = null;
let me = {};
let requests = [];
const autoChecked = new Set();
const UNRESOLVED = ['pending', 'staging', 'confirming', 'reverting', 'needs_review'];
function flash(text, bad = false) {
  const el = $('flash');
  el.hidden = !text; el.textContent = text; el.classList.toggle('is-error', bad);
  if (text) el.scrollIntoView({block: 'nearest', behavior: 'smooth'});
}
async function api(path, method = 'GET', data = null) {
  const headers = {};
  if (data !== null) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
  const response = await fetch(path, {
    method, headers, credentials: 'same-origin', cache: 'no-store',
    ...(data !== null ? {body: JSON.stringify(data)} : {}),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && path !== '/api/auth/login') showLogin();
    const detail = typeof payload.detail === 'string' ? payload.detail
      : Array.isArray(payload.detail) ? payload.detail.map(d => `${d.loc.at(-1)}: ${d.msg}`).join('\n') : JSON.stringify(payload);
    throw Object.assign(new Error(detail || `HTTP ${response.status}`), {status: response.status});
  }
  return payload;
}
function signedIn(auth) {
  csrf = auth.csrf; me = auth; $('who').textContent = `${auth.username} (${auth.role})`;
  document.body.className = `role-${auth.role}`; showFactor(); showApp();
}
function showLogin() { csrf = null; askCode(false); $('token-new').hidden = true; $('token-value').textContent = ''; $('app').hidden = true; $('auth-screen').hidden = false; }
function askCode(needed) {
  $('login-code-label').hidden = !needed; $('login-code').required = needed; $('login-code').value = '';
  if (needed) $('login-code').focus();
}
function showFactor() {
  const on = me.second_factor;
  $('factor-state').textContent = on ? 'On. Signing in needs your password and a code from your app.'
    : 'Off. Turn it on to need a code from an authenticator app after your password.';
  $('factor-off-label').hidden = !on; $('factor-off-code').required = on;
  $('factor-save').textContent = on ? 'Turn off' : 'Set up';
  $('factor-form').reset(); $('factor-form').hidden = false;
  $('factor-confirm').reset(); $('factor-confirm').hidden = true;
  $('factor-qr').removeAttribute('src'); $('factor-secret').textContent = '';
}
function showApp() { $('auth-screen').hidden = true; $('app').hidden = false; }
function text(tag, value, className) {
  const el = document.createElement(tag); el.textContent = String(value ?? '');
  if (className) el.className = className;
  return el;
}
function cell(row, value) { row.appendChild(text('td', value)); }
function button(label, action, kind = 'secondary') {
  const el = document.createElement('button'); el.type = 'button'; el.className = kind;
  el.textContent = label; el.addEventListener('click', action); return el;
}
function hostLabel(id) { return hosts.find(h => h.id === id)?.name || `#${id}`; }
function fillHostSelect(id) {
  const select = $(id), oldValue = select.value;
  select.replaceChildren(new Option('Select a host', ''));
  for (const host of hosts) select.add(new Option(`${host.name} / ${host.address}`, String(host.id)));
  if (hosts.some(h => String(h.id) === oldValue)) select.value = oldValue;
  else if (hosts.length === 1) select.value = String(hosts[0].id);
}
async function reload() {
  const [a, b, c, d, e, f, g, m] = await Promise.all(['hosts', 'operations', 'audit', 'groups', 'rollouts', 'requests', 'settings', 'monitoring'].map(name => api(`/api/v1/${name}`)));
  users = me.role === 'administrator' ? (await api('/api/v1/users')).items : [];
  tokens = me.role === 'administrator' ? (await api('/api/v1/tokens')).items : [];
  hosts = a.items; operations = b.items; audit = c.items; groups = d.items; rollouts = e.items; requests = f.items;
  $('require-approval').checked = g.require_approval;
  showMonitoring(m);
  $('host-count').textContent = hosts.length;
  $('pending-count').textContent = operations.filter(op => UNRESOLVED.includes(op.status)).length;
  $('event-count').textContent = audit.length;
  fillHostSelect('firewall-host'); fillHostSelect('selinux-host');
  const hrows = $('host-rows'); hrows.replaceChildren();
  for (const h of hosts) {
    const tr = document.createElement('tr'); cell(tr, h.name); cell(tr, h.address);
    cell(tr, `${h.ssh_user}@${h.ssh_port}`);
    tr.append(checkCell(h.check));
    const td = document.createElement('td');
    td.append(button('Open', () => inspectHost(h.id)), button('Remove', () => removeHost(h), 'secondary needs-admin'));
    tr.appendChild(td); hrows.appendChild(tr);
  }
  if (!hosts.length) hrows.appendChild(emptyRow('No real hosts enrolled yet.', 5));
  showGroups(); showRequests(); showRollouts(); showUsers(); showTokens();
  const orows = $('operation-rows'); orows.replaceChildren();
  for (const op of operations) {
    const tr = document.createElement('tr');
    cell(tr, describe(op)); cell(tr, hostLabel(op.host_id));
    const state = text('td', op.status);
    if (op.detail) state.append(text('small', op.detail, 'detail'));
    tr.append(state); cell(tr, deadline(op));
    const td = document.createElement('td');
    if (op.status === 'pending') td.append(button('Confirm', () => operationAction(op.id, 'confirm'), 'primary needs-operator'));
    if (UNRESOLVED.includes(op.status)) {
      td.append(button('Revert', () => operationAction(op.id, 'revert'), 'secondary needs-operator'));
      if (op.status !== 'pending') td.append(button('Check host', () => operationAction(op.id, 'verify'), 'secondary needs-operator'));
    }
    tr.appendChild(td); orows.appendChild(tr);
  }
  if (!operations.length) orows.appendChild(emptyRow('No changes recorded.', 5));
  const ar = $('audit-rows'); ar.replaceChildren();
  for (const event of audit.slice(0, 50)) {
    const tr = document.createElement('tr');
    cell(tr, new Date(event.created_at * 1000).toLocaleString());
    cell(tr, event.actor); cell(tr, event.action); cell(tr, event.host_id ?? '—'); cell(tr, event.detail);
    ar.appendChild(tr);
  }
  if (!audit.length) ar.appendChild(emptyRow('No audit events yet.', 5));
}
const CHECKS = {ok: 'as expected', changed: 'changed outside NixFence', unreachable: 'could not be checked'};
function checkCell(check) {
  if (!check) return text('td', 'never');
  const td = text('td', CHECKS[check.status]);
  if (check.status !== 'ok') { td.className = 'warn'; td.title = check.detail.join('\n'); }
  td.append(text('small', new Date(check.checked_at * 1000).toLocaleString(), 'detail'));
  return td;
}
let monitoring = {};
function showMonitoring(state) {
  // Do not overwrite what is being edited while the page refreshes itself.
  if (state.minutes !== monitoring.minutes) $('monitor-minutes').value = String(state.minutes);
  monitoring = state;
  $('monitor-webhook').placeholder = state.webhook_host ? `Saved: ${state.webhook_host}. Empty keeps it.` : 'https://hooks.example.com/...';
  $('monitor-test').hidden = $('monitor-remove').hidden = !state.webhook_host;
  const every = $('monitor-minutes').querySelector(`option[value="${state.minutes}"]`).textContent.toLowerCase();
  $('monitor-state').textContent = [
    state.minutes ? `Hosts are checked ${every}.` : 'Hosts are not checked on a schedule.',
    state.webhook_error ? `Last message failed: ${state.webhook_error}.` : ''].join(' ');
}
async function saveMonitoring(webhook) {
  try {
    await api('/api/v1/monitoring', 'PUT', {minutes: Number($('monitor-minutes').value), ...(webhook === null ? {} : {webhook})});
    $('monitor-webhook').value = ''; await reload(); flash('Saved.');
  } catch (error) { flash(error.message, true); }
}
function showGroups() {
  $('group-rows').replaceChildren(...groups.map(group => {
    const tr = document.createElement('tr'), td = document.createElement('td');
    cell(tr, group.name); tr.append(text('td', group.host_ids.map(hostLabel).join(', ') || 'No hosts', 'rule'));
    td.append(button('Edit', () => editGroup(group), 'secondary needs-admin'), button('Remove', () => removeGroup(group), 'secondary needs-admin'));
    tr.append(td); return tr;
  }));
  if (!groups.length) $('group-rows').append(emptyRow('No groups yet.', 3));
  // Keep what is ticked in the form while the page refreshes itself.
  const ticked = new Set(tickedHosts());
  $('group-hosts').replaceChildren(...hosts.map(host => {
    const label = document.createElement('label'), box = document.createElement('input');
    box.type = 'checkbox'; box.value = String(host.id); box.checked = ticked.has(host.id);
    label.append(box, host.name); return label;
  }));
  for (const id of ['fw-scope', 'boolean-scope']) {
    const kept = $(id).value;
    $(id).replaceChildren(new Option('Selected host only', ''),
      ...groups.map(group => new Option(`Group ${group.name}, starting with the selected host`, String(group.id))));
    $(id).value = groups.some(group => String(group.id) === kept) ? kept : '';
  }
}
function showUsers() {
  $('user-rows').replaceChildren(...users.map(user => {
    const tr = document.createElement('tr'), td = document.createElement('td');
    cell(tr, user.name); cell(tr, user.role); cell(tr, user.second_factor ? 'on' : 'off');
    if (user.id === null) td.textContent = 'Built in';
    else if (user.name === me.username) td.textContent = 'You';
    else {
      td.append(button('Edit', () => editUser(user)), button('Remove', () => removeUser(user)));
      if (user.second_factor) td.append(button('Turn off two-factor', () => removeFactor(user)));
    }
    tr.append(td); return tr;
  }));
}
function editUser(user) {
  editedUser = user; $('user-form').reset();
  $('user-name').value = user ? user.name : ''; $('user-name').disabled = Boolean(user);
  $('user-role').value = user ? user.role : 'viewer';
  $('user-pass').required = !user; $('user-pass').placeholder = user ? 'Empty keeps the current one' : '';
  $('user-save').textContent = user ? 'Save user' : 'Add user';
  $('user-cancel').hidden = !user;
}
async function removeFactor(user) {
  if (!confirm(`Turn off two-factor sign-in for ${user.name}?\nTheir password alone is then enough. Do this only when you are sure who is asking.`)) return;
  try { await api(`/api/v1/users/${user.id}/second-factor`, 'DELETE'); await reload(); flash(`Two-factor sign-in is off for ${user.name}.`); }
  catch (error) { flash(error.message, true); }
}
function showTokens() {
  $('token-rows').replaceChildren(...tokens.map(token => {
    const tr = document.createElement('tr'), td = document.createElement('td');
    cell(tr, token.name); cell(tr, new Date(token.created_at * 1000).toLocaleString());
    cell(tr, token.used_at ? new Date(token.used_at * 1000).toLocaleString() : 'never');
    td.append(button('Remove', async () => {
      if (!confirm(`Remove the token ${token.name}? Tools that use it lose access now.`)) return;
      try { await api(`/api/v1/tokens/${token.id}`, 'DELETE'); await reload(); flash(`Removed the token ${token.name}.`); }
      catch (error) { flash(error.message, true); }
    }));
    tr.append(td); return tr;
  }));
  if (!tokens.length) $('token-rows').append(emptyRow('No tokens yet.', 4));
}
async function removeUser(user) {
  if (!confirm(`Remove the user ${user.name}? Their sessions end now. The audit trail keeps their name.`)) return;
  try {
    await api(`/api/v1/users/${user.id}`, 'DELETE');
    if (editedUser?.id === user.id) editUser(null);
    await reload(); flash(`Removed the user ${user.name}.`);
  } catch (error) { flash(error.message, true); }
}
function tickedHosts() { return [...$('group-hosts').querySelectorAll('input:checked')].map(box => Number(box.value)); }
function editGroup(group) {
  editedGroup = group ? group.id : null;
  $('group-name').value = group ? group.name : '';
  for (const box of $('group-hosts').querySelectorAll('input')) box.checked = Boolean(group?.host_ids.includes(Number(box.value)));
  $('group-save').textContent = group ? 'Save group' : 'Create group';
  $('group-cancel').hidden = !group;
}
async function removeGroup(group) {
  if (!confirm(`Remove the group ${group.name}? Its hosts stay in NixFence.`)) return;
  try {
    await api(`/api/v1/groups/${group.id}`, 'DELETE');
    if (editedGroup === group.id) editGroup(null);
    await reload();
  } catch (error) { flash(error.message, true); }
}
const REQUEST_STATES = {waiting: 'waiting for approval', approved: 'approved', rejected: 'rejected',
  withdrawn: 'withdrawn', expired: 'expired', failed: 'approved, but not staged'};
function requestedChange({operation}) {
  return describe({...operation, target: JSON.stringify(operation.target), desired: operation.desired ? 'on' : 'off'});
}
function requestText(request) {
  const names = request.host_ids.map(hostLabel).join(', ');
  return request.group_id === null ? names : `Group ${request.group_name || '(removed)'}: ${names}. Starts with ${hostLabel(request.host_id)}`;
}
function showRequests() {
  $('requests').hidden = !requests.length;
  $('request-rows').replaceChildren(...requests.slice(0, 20).map(request => {
    const tr = document.createElement('tr'), td = document.createElement('td');
    cell(tr, requestedChange(request)); tr.append(text('td', requestText(request), 'rule')); cell(tr, request.requested_by);
    const state = text('td', REQUEST_STATES[request.status] + (request.decided_by && request.status !== 'withdrawn' ? ` by ${request.decided_by}` : ''));
    if (request.detail) state.append(text('small', request.detail, 'detail'));
    tr.append(state);
    if (request.status === 'waiting') {
      if (!request.own) td.append(button('Approve', () => decide(request, 'approve'), 'primary needs-operator'));
      td.append(button(request.own ? 'Withdraw' : 'Reject', () => decide(request, 'reject'), 'secondary needs-operator'));
    }
    tr.append(td); return tr;
  }));
}
async function decide(request, action) {
  const what = `"${requestedChange(request)}" on ${requestText(request)}`;
  if (action === 'approve' && !confirm(`Approve ${what}?\nRequested by ${request.requested_by}. The change is staged now and rolls back in ${Math.round(request.operation.seconds / 60)} minutes unless somebody confirms it.`)) return;
  try {
    await api(`/api/v1/requests/${request.id}/${action}`, 'POST');
    flash(action === 'approve' ? 'Approved and staged. Check the host, then confirm the change under Change transactions.' : 'The request was closed. Nothing was changed.');
  } catch (error) { flash(error.message, true); }
  await reload();
  if (action === 'approve') await reloadShownZone(request.host_id);
}
const ASKED = 'The change waits for the approval of a second person. Nothing was changed yet.';
const PHASES = {canary: 'waiting for you to confirm the first host', ready: 'ready to continue', busy: 'changing a host',
  done: 'done', stopped: 'stopped', cancelled: 'cancelled'};
let runningRollout = false;
function showRollouts() {
  $('rollouts').hidden = !rollouts.length;
  $('rollout-rows').replaceChildren(...rollouts.map(rollout => {
    const tr = document.createElement('tr'), list = document.createElement('ul'), names = document.createElement('td'), td = document.createElement('td');
    cell(tr, describe(rollout)); cell(tr, rollout.group_name); cell(tr, PHASES[rollout.phase]);
    list.append(...rollout.hosts.map(host => text('li', `${host.name}: ${host.status}${host.detail ? ` (${host.detail})` : ''}`, 'rule')));
    names.className = 'rule'; names.append(list); tr.append(names);
    if (rollout.phase === 'ready' && !runningRollout) td.append(button('Continue', () => continueRollout(rollout), 'primary needs-operator'));
    if (['canary', 'ready'].includes(rollout.phase)) td.append(button('Cancel', () => cancelRollout(rollout), 'secondary needs-operator'));
    tr.append(td); return tr;
  }));
}
async function continueRollout(rollout) {
  const waiting = rollout.hosts.filter(host => host.status === 'waiting').map(host => host.name);
  if (!confirm(`Apply "${describe(rollout)}" to ${waiting.join(', ')}?\nEach host is confirmed automatically if it is still reachable. The first failure stops the rollout.`)) return;
  runningRollout = true;
  try {
    let state = rollout;
    while (state.phase === 'ready' && csrf) {
      flash(`Changing ${state.hosts.find(host => host.status === 'waiting').name}...`);
      state = await api(`/api/v1/rollouts/${rollout.id}/next`, 'POST');
      await reload();
    }
    flash(`Rollout "${describe(rollout)}": ${PHASES[state.phase]}.`, state.phase === 'stopped');
  } catch (error) { flash(error.message, true); } finally { runningRollout = false; }
  await reload();
}
async function cancelRollout(rollout) {
  if (!confirm(`Cancel "${describe(rollout)}" for ${rollout.group_name}?\nHosts that were already changed stay changed. An open change still has to be confirmed or reverted.`)) return;
  try { await api(`/api/v1/rollouts/${rollout.id}/cancel`, 'POST'); } catch (error) { flash(error.message, true); }
  await reload();
}
// Stage a change on one host, or start a rollout with that host first. Returns the text to show.
async function stageOn(host, scope, path, data) {
  if (!scope) {
    const result = await api(`/api/v1/hosts/${host}/changes/${path}`, 'POST', data);
    if (result.status === 'awaiting_approval') return ASKED;
    return `Change staged. ${result.confirmation_note}.\nConfirm before ${new Date(result.expires_at * 1000).toLocaleString()} or it will roll back.`;
  }
  const out = await api('/api/v1/rollouts', 'POST', {group_id: Number(scope), first_host_id: host, change: data});
  if (out.status === 'awaiting_approval') return ASKED;
  if (out.phase === 'done') return 'Every host in the group already has the requested state.';
  if (out.phase === 'stopped') throw new Error(`The first host failed. ${out.hosts.find(item => item.status === 'failed')?.detail || ''}`);
  return `Change staged on ${out.hosts.find(item => item.status === 'staged').name}. Check that host, confirm the change under Change transactions, then continue the rollout.`;
}
function scopeText(scope, host) {
  return scope ? `the group ${groups.find(group => String(group.id) === scope).name}, starting with ${hostLabel(host)}` : hostLabel(host);
}
function ruleName(target) {
  if (target.service) return `service ${target.service}`;
  const ports = target.port_end ? `${target.port}-${target.port_end}` : target.port;
  return `${ports}/${target.protocol}${target.source ? ` from ${target.source}` : ''}`;
}
function describe(op) {
  const target = JSON.parse(op.target);
  if (op.kind === 'selinux_boolean') return `Set ${target.name} ${op.desired}`;
  return `${op.desired === 'on' ? 'Allow' : 'Remove'} ${ruleName(target)} (${target.zone})`;
}
function deadline(op) {
  const left = Math.round(op.expires_at - Date.now() / 1000);
  if (op.status === 'pending' && left > 0) return `${Math.floor(left / 60)}m ${left % 60}s left`;
  return new Date(op.expires_at * 1000).toLocaleString();
}
// Ask the host once what happened after a deadline passed, leaving time for the rollback itself.
async function checkExpired() {
  const due = operations.filter(op => op.status === 'needs_review' && !autoChecked.has(op.id)
    && op.detail.startsWith('Rollback deadline passed') && Date.now() / 1000 > op.expires_at + 10);
  for (const op of due) {
    autoChecked.add(op.id);
    const label = `"${describe(op)}" on ${hostLabel(op.host_id)}`;
    try {
      const result = await api(`/api/v1/operations/${op.id}/verify`, 'POST');
      flash(`The deadline for ${label} passed. Host reports: ${result.status}`);
      await reloadShownZone(op.host_id);
    } catch (error) { flash(`The deadline for ${label} passed. ${error.message}`, true); }
  }
  if (due.length) await reload();
}
async function refreshWhileOpen() {
  if (csrf && !document.hidden && operations.some(op => UNRESOLVED.includes(op.status))) {
    try { await reload(); await checkExpired(); } catch (_) { /* The next refresh tries again. */ }
  }
  setTimeout(refreshWhileOpen, 5000);
}
function emptyRow(message, colspan) {
  const tr = document.createElement('tr'); const td = text('td', message, 'muted');
  td.colSpan = colspan; tr.appendChild(td); return tr;
}
async function inspectHost(id) {
  try {
    flash('Reading the live host state over verified SSH...');
    const info = await api(`/api/v1/hosts/${id}/inspect`);
    $('firewall-host').value = String(id); $('selinux-host').value = String(id);
    const kept = $('fw-zone').dataset.host === String(id) ? $('fw-zone').value : info.default_zone;
    $('fw-zone').replaceChildren(...info.zones.map(zone => new Option(zone)));
    $('service-options').replaceChildren(...info.services.map(name => new Option(name)));
    $('fw-zone').value = kept; $('fw-zone').dataset.host = String(id);
    $('host-summary').textContent = `${info.host}: ${info.os.name}, firewalld ${info.firewalld}, SELinux ${info.selinux}`;
    await loadZone(id); flash(''); loadDrift(id);
    $('firewall').scrollIntoView({block: 'nearest', behavior: 'smooth'});
  } catch (error) { clearZone('The host state could not be read.'); hideDrift(); flash(error.message, true); }
}
// "runtime/public/ports" -> "public ports, now"
function itemName(item) {
  const [scope, group, ...rest] = item.split('/');
  if (scope === 'firewall') return 'default zone';
  if (scope === 'selinux') return group === 'mode' ? 'SELinux mode' : `SELinux ${rest.join('/')}, ${group === 'runtime' ? 'now' : 'after reboot'}`;
  return `${group} ${rest.join('/')}, ${scope === 'runtime' ? 'now' : 'after reboot'}`;
}
const SINGLE_VALUE = /^(firewall|selinux)\/|\/(target|masquerade|forward|icmp-block-inversion)$/;
function describeDrift({item, added, removed}) {
  if (SINGLE_VALUE.test(item) && added.length && removed.length) return [`${itemName(item)}: changed from ${removed} to ${added}`];
  return [...added.map(entry => `${itemName(item)}: added ${entry}`), ...removed.map(entry => `${itemName(item)}: removed ${entry}`)];
}
let policy = null;
function hidePolicy() { policy = null; $('policy-file').value = ''; $('policy-result').hidden = true; }
async function previewPolicy() {
  const host = selectedHost('firewall-host'), zone = $('fw-zone').value;
  const open = operations.find(op => op.host_id === host && UNRESOLVED.includes(op.status));
  const show = (summary, notes, steps) => {
    $('policy-summary').textContent = summary;
    $('policy-notes').replaceChildren(...notes.map(note => text('li', note)));
    $('policy-rows').replaceChildren(...steps.map((step, index) => {
      const tr = document.createElement('tr'), td = document.createElement('td');
      tr.append(text('td', `${step.allow ? 'Allow' : 'Remove'} ${ruleName(step)}`, 'rule'));
      // One at a time and in order: access is opened before something else is closed.
      if (index === 0) td.append(button('Stage', () => stageFirewall(step), 'primary needs-operator')); else td.textContent = 'later';
      tr.append(td); return tr;
    }));
    $('policy-rows').closest('.host-table').hidden = !steps.length;
    $('policy-result').hidden = false;
  };
  if (open) { show('Confirm or revert the open change on this host to see the next step.', [], []); return; }
  const out = await api(`/api/v1/hosts/${host}/policy/preview`, 'POST', {zone, policy});
  if (out.blockers.length) { show(`${out.policy} cannot be applied to zone ${zone}:`, out.blockers, []); return; }
  show(out.steps.length ? `${out.policy}, zone ${zone} of ${hostLabel(host)}. Steps left: ${out.steps.length}` : `${out.policy}: nothing left to change in zone ${zone} of ${hostLabel(host)}.`,
    [...out.warnings.map(note => `Warning: ${note}`), ...out.kept], out.steps);
}
function snapshotLabel(item) {
  const when = new Date(item.created_at * 1000).toLocaleString();
  const op = item.reason.startsWith('change ') && operations.find(o => o.id === item.reason.slice(7));
  return `${when}: ${op ? describe(op) : {enrolled: 'host enrolled', accepted: 'state accepted'}[item.reason] || 'change confirmed'}`;
}
async function loadHistory(id) {
  const {items} = await api(`/api/v1/hosts/${id}/snapshots`);
  $('history').hidden = items.length < 2;
  if (items.length < 2) return;
  $('history').dataset.host = String(id);
  for (const [select, index] of [['history-old', 1], ['history-new', 0]]) {
    $(select).replaceChildren(...items.map(item => new Option(snapshotLabel(item), String(item.id))));
    $(select).selectedIndex = index;
  }
  await compareHistory();
}
async function compareHistory() {
  try {
    const out = await api(`/api/v1/hosts/${$('history').dataset.host}/snapshots/compare?old=${$('history-old').value}&new=${$('history-new').value}`);
    const lines = out.changes.flatMap(describeDrift);
    $('history-list').replaceChildren(...(lines.length ? lines : ['No differences.']).map(line => text('li', line)));
  } catch (error) { flash(error.message, true); }
}
let driftRequest = 0;
function hideDrift() { driftRequest += 1; $('drift').hidden = true; $('history').hidden = true; }
async function loadDrift(id) {
  hideDrift();
  if (policy) previewPolicy().catch(error => flash(error.message, true));
  const request = driftRequest;
  const show = (title, lines, digest) => {
    if (request !== driftRequest) return;  // another host was opened meanwhile
    $('drift-title').textContent = title;
    $('drift-list').replaceChildren(...lines.map(line => text('li', line)));
    $('drift-list').hidden = !lines.length;
    $('drift-accept').hidden = !digest;
    $('drift-accept').onclick = () => acceptDrift(id, digest);
    $('drift').classList.toggle('is-clean', !digest);
    $('drift').hidden = false;
  };
  try {
    await loadHistory(id);
    const out = await api(`/api/v1/hosts/${id}/drift`);
    if (!out.expected) { show('No expected state is saved for this host yet. Review the rules below, then accept them.', [], out.digest); return; }
    const lines = out.changes.flatMap(describeDrift);
    if (lines.length) show('Changed outside NixFence', lines, out.digest);
    else show('No changes outside NixFence.', []);
  } catch (error) { show(`Changes outside NixFence were not checked. ${error.message}`, []); }
}
async function acceptDrift(id, digest) {
  if (!confirm(`Accept the current state of ${hostLabel(id)} as expected?\nThe host itself is not changed. These differences will no longer be shown.`)) return;
  try {
    await api(`/api/v1/hosts/${id}/drift/accept`, 'POST', {digest});
    flash('Current state accepted.'); await reload();
  } catch (error) { flash(error.message, true); }
  await loadDrift(id);
}
function clearZone(message) {
  $('port-rows').replaceChildren(emptyRow(message, 4));
}
// Turn a firewalld entry into the change that removes it; null when the panel cannot manage it.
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
async function loadZone(id) {
  const zone = $('fw-zone').value;
  const state = await api(`/api/v1/hosts/${id}/firewall?zone=${encodeURIComponent(zone)}`);
  clearZone('No rules in this zone.');
  const rows = [];
  for (const [list, toTarget] of [[state.services, service => ({service})], [state.ports, portTarget], [state.rich_rules, sourceTarget]]) {
    const entries = [...new Set([...list.runtime, ...list.permanent])];
    entries.sort((a, b) => a.localeCompare(b, 'en', {numeric: true}));
    for (const entry of entries) {
      const target = toTarget(entry), tr = document.createElement('tr'), td = document.createElement('td');
      tr.append(text('td', target ? ruleName(target) : entry, 'rule'));
      cell(tr, list.runtime.includes(entry) ? 'yes' : 'no'); cell(tr, list.permanent.includes(entry) ? 'yes' : 'no');
      if (target) td.append(button('Remove', () => stageFirewall({zone, ...target, allow: false}), 'secondary needs-operator'));
      tr.append(td); rows.push(tr);
    }
  }
  if (rows.length) $('port-rows').replaceChildren(...rows);
}
async function reloadShownZone(hostId) {
  if ($('fw-zone').dataset.host === String(hostId) && $('firewall-host').value === String(hostId)) { await loadZone(hostId); loadDrift(hostId); }
}
async function removeHost(host) {
  const path = `/api/v1/hosts/${host.id}`;
  if (!confirm(`Remove ${host.name} from NixFence?\nThe host itself is not changed. Its SSH user and helper stay installed.`)) return;
  try {
    const open = operations.some(op => op.host_id === host.id && UNRESOLVED.includes(op.status));
    if (open && !confirm(`${host.name} has an unresolved change. If it was not confirmed, only the host's own timer will undo it.\nRemove the host anyway?`)) return;
    await api(open ? `${path}?force=true` : path, 'DELETE');
    if ($('fw-zone').dataset.host === String(host.id)) { $('host-summary').textContent = 'No host loaded.'; clearZone('Load a host to see what it allows.'); hideDrift(); }
    flash(`Removed ${host.name}.`); await reload();
  } catch (error) { flash(error.message, true); }
}
async function stageFirewall(change) {
  try {
    const host = selectedHost('firewall-host');
    const data = {...change, rollback_seconds: Number($('fw-timeout').value)}, scope = $('fw-scope').value;
    if (!confirm(`Stage ${data.allow ? 'ALLOW' : 'REMOVE'} ${ruleName(data)} in zone ${data.zone} on ${scopeText(scope, host)}?\nA remote rollback timer will be started before the runtime rule is changed.`)) return;
    flash(await stageOn(host, scope, data.service ? 'service' : 'firewall', data));
    await reload(); await loadZone(host); loadDrift(host);
  } catch (error) { flash(error.message, true); await reload(); }
}
async function operationAction(id, action) {
  const op = operations.find(o => o.id === id);
  const label = op ? `"${describe(op)}" on ${hostLabel(op.host_id)}` : id;
  if (action !== 'verify' && !confirm(`Are you sure you want to ${action} ${label}?`)) return;
  try {
    const result = await api(`/api/v1/operations/${id}/${action}`, 'POST');
    flash(`${action}: ${result.status}`);
    await reload();
    if (op) await reloadShownZone(op.host_id);
  } catch (error) { flash(error.message, true); await reload(); }
}
function selectedHost(id) {
  const value = Number($(id).value);
  if (!value) throw new Error('Select a managed host first.');
  return value;
}
$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault(); $('login-error').textContent = '';
  try {
    const credentials = {username: $('login-user').value, password: $('login-pass').value,
      ...($('login-code').value ? {code: $('login-code').value} : {})};
    const auth = await api('/api/auth/login', 'POST', credentials);
    $('login-pass').value = ''; askCode(false); signedIn(auth); await reload();
  } catch (error) {
    if (error.status === 428) askCode(true);
    $('login-error').textContent = error.message;
  }
});
$('logout').addEventListener('click', async () => {
  try { await api('/api/auth/logout', 'POST'); } catch (_) { /* Always hide credentials locally. */ }
  showLogin();
});
$('show-factor').addEventListener('click', () => { showFactor(); $('factor').hidden = !$('factor').hidden; });
$('factor-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const password = $('factor-pass').value;
  try {
    if (me.second_factor) {
      await api('/api/auth/second-factor/remove', 'POST', {password, code: $('factor-off-code').value});
      me.second_factor = false; showFactor(); await reload(); flash('Two-factor sign-in is off.');
      return;
    }
    const setup = await api('/api/auth/second-factor', 'POST', {password});
    $('factor-form').hidden = true; $('factor-confirm').hidden = false;
    $('factor-qr').src = setup.qr; $('factor-secret').textContent = setup.secret; $('factor-code').focus();
  } catch (error) { flash(error.message, true); }
});
$('factor-confirm').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    await api('/api/auth/second-factor/confirm', 'POST', {code: $('factor-code').value});
    me.second_factor = true; showFactor(); await reload(); flash('Two-factor sign-in is on. Other sessions were signed out.');
  } catch (error) { flash(error.message, true); }
});
$('token-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    const out = await api('/api/v1/tokens', 'POST', {name: $('token-name').value});
    $('token-form').reset(); await reload();
    $('token-value').textContent = out.token; $('token-new').hidden = false;
  } catch (error) { flash(error.message, true); }
});
$('show-password').addEventListener('click', () => { $('password-form').hidden = !$('password-form').hidden; });
$('password-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if ($('new-pass').value !== $('repeat-pass').value) { flash('The new passwords do not match.', true); return; }
  try {
    await api('/api/auth/password', 'POST', {current: $('current-pass').value, new: $('new-pass').value});
    $('password-form').reset(); $('password-form').hidden = true;
    flash('Password changed. Other sessions were signed out.');
  } catch (error) { flash(error.message, true); }
});
async function download(path, fallback) {
  try {
    const response = await fetch(path, {credentials: 'same-origin', cache: 'no-store'});
    if (!response.ok) { if (response.status === 401) showLogin(); throw new Error(`Download failed: HTTP ${response.status}`); }
    const link = document.createElement('a'), url = URL.createObjectURL(await response.blob());
    link.href = url;
    link.download = /filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '')?.[1] || fallback;
    link.click(); setTimeout(() => URL.revokeObjectURL(url), 10000);
    await reload();
  } catch (error) { flash(error.message, true); }
}
$('export-audit').addEventListener('click', () => download('/api/v1/audit/export', 'nixfence-audit.csv'));
$('backup-download').addEventListener('click', () => download('/api/v1/backup', 'nixfence.sqlite3'));
$('backup-restore').addEventListener('click', () => $('backup-file').click());
$('backup-file').addEventListener('change', async () => {
  const file = $('backup-file').files[0];
  if (!file) return;
  try {
    if (!confirm(`Restore ${file.name}?\nHosts, changes and saved states in NixFence are replaced. The audit trail and your password are kept. No managed host is changed.`)) return;
    const response = await fetch('/api/v1/restore', {method: 'POST', credentials: 'same-origin', body: file,
      headers: {'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf}});
    const out = await response.json().catch(() => ({}));
    if (!response.ok) { if (response.status === 401) showLogin(); throw new Error(out.detail || `HTTP ${response.status}`); }
    $('host-summary').textContent = 'No host loaded.'; clearZone('Load a host to see what it allows.'); hideDrift();
    delete $('fw-zone').dataset.host;
    await reload(); flash(`Backup restored: ${out.hosts} hosts, ${out.operations} changes, ${out.snapshots} saved states.`);
  } catch (error) { flash(error.message, true); } finally { $('backup-file').value = ''; }
});
for (const id of ['history-old', 'history-new']) $(id).addEventListener('change', compareHistory);
$('group-cancel').addEventListener('click', () => editGroup(null));
$('group-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    const data = {name: $('group-name').value, host_ids: tickedHosts()};
    await api(editedGroup ? `/api/v1/groups/${editedGroup}` : '/api/v1/groups', editedGroup ? 'PUT' : 'POST', data);
    flash(`Saved the group ${data.name}.`); editGroup(null); await reload();
  } catch (error) { flash(error.message, true); }
});
$('require-approval').addEventListener('change', async () => {
  try {
    const out = await api('/api/v1/settings', 'PUT', {require_approval: $('require-approval').checked});
    flash(out.require_approval ? 'New changes now need the approval of a second person.' : 'Changes are staged without approval again.');
  } catch (error) { flash(error.message, true); }
  await reload();
});
$('monitor-form').addEventListener('submit', (event) => {
  event.preventDefault(); saveMonitoring($('monitor-webhook').value.trim() || null);
});
$('monitor-remove').addEventListener('click', () => { if (confirm('Remove the webhook? No more messages are sent.')) saveMonitoring(''); });
$('monitor-test').addEventListener('click', async () => {
  try { await api('/api/v1/monitoring/test', 'POST'); flash('Test message sent.'); } catch (error) { flash(error.message, true); }
  await reload();
});
$('user-cancel').addEventListener('click', () => editUser(null));
$('user-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    const name = $('user-name').value, role = $('user-role').value, password = $('user-pass').value;
    if (editedUser) await api(`/api/v1/users/${editedUser.id}`, 'PUT', {role, ...(password ? {password} : {})});
    else await api('/api/v1/users', 'POST', {name, role, password});
    editUser(null); await reload(); flash(`Saved the user ${name}.`);
  } catch (error) { flash(error.message, true); }
});
$('policy-file').addEventListener('change', async () => {
  const file = $('policy-file').files[0];
  $('policy-result').hidden = true; policy = null;
  if (!file) return;
  flash('');
  try {
    try { policy = JSON.parse(await file.text()); } catch (_) { throw new Error(`${file.name} is not valid JSON.`); }
    if (!$('fw-zone').dataset.host) await inspectHost(selectedHost('firewall-host')); else await previewPolicy();
  } catch (error) { hidePolicy(); flash(error.message, true); }
});
$('refresh').addEventListener('click', () => reload().catch(e => flash(e.message, true)));
$('load-hosts').addEventListener('click', () => reload().catch(e => flash(e.message, true)));
$('host-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    flash('Checking host key, sudo privileges and real firewalld/SELinux state...');
    const data = {name: $('host-name').value, address: $('host-address').value,
                  ssh_user: $('host-user').value, ssh_port: Number($('host-port').value)};
    const out = await api('/api/v1/hosts', 'POST', data);
    $('host-form').reset(); $('host-port').value = '22';
    flash(`Enrolled real host #${out.id} — ${out.inspection.os.name}`); await reload();
  } catch (error) { flash(error.message, true); }
});
$('inspect-host').addEventListener('click', () => {
  try { inspectHost(selectedHost('firewall-host')); } catch (error) { flash(error.message, true); }
});
$('firewall-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const source = $('fw-source').value.trim();
  stageFirewall({zone: $('fw-zone').value, ...parsePorts($('fw-port').value.replace(/\s/g, '')), protocol: $('fw-protocol').value,
                 ...(source ? {source} : {}), allow: true});
});
$('service-form').addEventListener('submit', (event) => {
  event.preventDefault();
  stageFirewall({zone: $('fw-zone').value, service: $('fw-service').value.trim(), allow: true});
});
$('fw-zone').addEventListener('change', () => {
  if (!$('fw-zone').dataset.host) return;
  loadZone(selectedHost('firewall-host')).then(() => policy && previewPolicy()).catch(e => flash(e.message, true));
});
$('firewall-host').addEventListener('change', () => {
  if ($('firewall-host').value) inspectHost(Number($('firewall-host').value));
  else { $('host-summary').textContent = 'No host loaded.'; clearZone('Load a host to see what it allows.'); hideDrift(); }
});
$('load-booleans').addEventListener('click', async () => {
  try {
    const id = selectedHost('selinux-host');
    const out = await api(`/api/v1/hosts/${id}/selinux/booleans`);
    const list = $('boolean-list'); list.replaceChildren();
    for (const item of out.items) list.appendChild(new Option(item.name + (item.enabled ? ' (on)' : ' (off)'), item.name));
    flash(`Loaded ${out.items.length} real SELinux booleans (runtime states).`);
  } catch (error) { flash(error.message, true); }
});
$('selinux-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    const host = selectedHost('selinux-host');
    const data = {name: $('boolean-name').value, enabled: $('boolean-value').value === 'true',
                  rollback_seconds: Number($('boolean-timeout').value)}, scope = $('boolean-scope').value;
    if (!confirm(`Change SELinux boolean '${data.name}' on ${scopeText(scope, host)}?\nRequires an active host-side rollback timer.`)) return;
    flash(await stageOn(host, scope, 'selinux', data));
    await reload();
  } catch (error) { flash(error.message, true); await reload(); }
});
(async () => {
  try { const auth = await api('/api/auth/session'); signedIn(auth); await reload(); }
  catch (_) { showLogin(); }
  refreshWhileOpen();
})();
