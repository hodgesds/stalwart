// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  const base = '/api/community/management';
  const origin = window.location.origin;
  const $ = id => document.getElementById(id);
  // Authorization codes travel only from the exact callback window to its
  // opener. Clear the callback URL before handing off; tokens never enter URLs.
  if (window.location.pathname === base + '/callback') {
    const query = new URLSearchParams(window.location.search);
    const state = query.get('state'), code = query.get('code'), error = query.get('error');
    const unambiguous = ['state', 'code', 'error'].every(key => query.getAll(key).length <= 1);
    history.replaceState(null, '', base + '/callback');
    if (window.opener && unambiguous && state && /^[a-f0-9]{64}$/.test(state) && ((code && code.length <= 4096) || error)) {
      window.opener.postMessage({type: 'community-management-signin', state, code, error: !!error}, origin);
      $('callback-status').textContent = 'Sign-in returned. You can close this window.';
      window.close();
    } else $('callback-status').textContent = 'Sign-in could not be returned. Close this window and start again from mail management.';
    return;
  }

  const descriptions = {
    history: ['Delivery & alerts', 'Retained delivery observations, source health and alert episodes. Observations can contain gaps and do not prove inbox placement.'],
    recovery: ['Mail recovery', 'Inspect retained messages and explicitly restore a copy through the native recovery API.'],
    replicas: ['SQL blob replicas', 'Manage bounded replica-read settings. Authentication, state and writes remain on the primary.'],
    shards: ['Storage shards', 'Inspect storage policy and manage available limits. Slot ownership and data migration require a planned host operation.'],
    directories: ['Directory routing', 'Review domain authorities and configure LDAP transport deadlines. Authority changes require a reviewed migration.'],
    provisioning: ['Businesses & provisioning', 'Manage quotas and request limits for fixed bindings to separate business instances. Shared-instance tenant delegation is not implemented.'],
    backups: ['Backups & restore', 'Manage capture limits and run explicitly configured backup and staged-restore jobs.'],
    certificates: ['Certificates', 'Review native certificate metadata and schedule configured renewal jobs.'],
    feedback: ['Delivery feedback', 'Manage sender-correlation retention and publication limits. Acceptance by a remote server is distinct from inbox delivery.'],
    secrets: ['Runtime secrets', 'Review the pinned secret version and run a configured delivery job. Secret values stay outside this interface.'],
    branding: ['Console branding', 'Change the title and accent of the configured community console.'],
  };
  let token = '', generation = 0, viewGeneration = 0, selected = 'overview', capabilities = null;
  let pending = new Set(), expiry = null, auth = null, confirmation = null;
  const element = (tag, value, className) => {
    const node = document.createElement(tag);
    if (value !== undefined && value !== null) node.textContent = String(value);
    if (className) node.className = className;
    return node;
  };
  const button = (label, callback, secondary = false) => {
    const node = element('button', label, secondary ? 'secondary' : '');
    node.type = 'button'; node.addEventListener('click', callback); return node;
  };
  const random = count => Array.from(crypto.getRandomValues(new Uint8Array(count)), b => b.toString(16).padStart(2, '0')).join('');
  const identifier = () => random(16);
  const validView = (session, view) => token && generation === session && viewGeneration === view;
  const date = seconds => typeof seconds === 'number' && Number.isFinite(seconds) ? new Date(seconds * 1000).toLocaleString() : '—';
  const note = (message, warning = false) => element('p', message, warning ? 'notice warning' : 'notice');
  function reset(message = '') {
    generation++; viewGeneration++; token = ''; capabilities = null;
    for (const controller of pending) controller.abort();
    pending = new Set(); clearTimeout(expiry); expiry = null;
    if (auth) { clearTimeout(auth.timer); try { auth.popup.close(); } catch (_) {} auth = null; }
    if (confirmation) { confirmation(null); confirmation = null; }
    if ($('confirmation').open) $('confirmation').close();
    $('confirmation-value').value = ''; $('api-key').value = '';
    $('content').replaceChildren(); $('navigation').replaceChildren();
    $('workspace').hidden = $('navigation').hidden = $('identity').hidden = $('logout').hidden = true;
    $('login').hidden = false; $('signin').disabled = false; $('refresh').disabled = false;
    $('instance-label').textContent = 'Mail management'; $('identity').textContent = '';
    $('message').textContent = message;
    document.documentElement.style.removeProperty('--accent');
    document.title = 'Community mail management'; $('brand-title').textContent = 'Mail operations';
  }
  const errors = {
    management_not_configured: 'Management access has not been configured on this instance. A host administrator must install the private management policy.',
    operator_not_allowed: 'Your account is not authorized for this management interface.',
    permission_denied: 'Your account does not have permission for this operation.',
    configuration_changed: 'This configuration changed since you opened it. Refresh before editing again.',
    previous_request_requires_review: 'An earlier attempt has an uncertain result. Review its journal entry before another attempt.',
    request_id_conflict: 'This request identifier is already bound to another operation.',
    configuration_read_only: 'This configuration is read only.',
    configuration_unavailable: 'The configured policy file is unavailable or invalid.',
    invalid_settings: 'A setting is outside its permitted range or conflicts with another setting.',
    action_failed_or_unknown: 'The action could not be confirmed. Check its journal entry and systemd state before another attempt.',
    action_requires_review: 'The action result could not be recorded. Review the job before another attempt.',
    save_requires_review: 'The save result is uncertain. Review the file and journal before another attempt.',
    journal_unavailable: 'The operation journal is unavailable, full, or has an unresolved change. A host administrator must review it before changes can continue.',
    unit_status_unavailable: 'The configured job state is unavailable. Check that its unit is installed and permitted.',
    recovery_not_configured: 'Retained-mail recovery is not configured for this instance.',
    restore_requires_review: 'This restore conflicts with an existing operation or requires review. It has not been retried.',
  };
  const historyErrors = {
    disabled: 'Delivery history is not connected. A host administrator must configure the local history collector and its operations connection.',
    unavailable: 'The delivery-history connection is unavailable. A host administrator must review its private policy.',
    history_unavailable: 'The history collector could not be reached or verified. A host administrator must check the collector service, source and read credential.',
    operator_not_allowed: 'Your management login is valid, but this account is not authorized by the history connection policy.',
    rate_limited: 'Too many history requests. Wait briefly before refreshing.',
    busy: 'The history connection is busy. Wait briefly before refreshing.',
  };
  async function request(path, options = {}) {
    const session = generation, credential = token;
    if (!credential) throw new Error('Sign in to continue.');
    const controller = new AbortController(); pending.add(controller);
    const headers = {Authorization: 'Bearer ' + credential};
    if (options.body !== undefined) { headers['Content-Type'] = 'application/json'; headers['X-Community-Action'] = 'confirm'; }
    try {
      const response = await fetch(path, {method: options.body === undefined ? 'GET' : 'POST', headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal});
      if (session !== generation || credential !== token) throw new DOMException('Session ended', 'AbortError');
      const value = await response.json().catch(() => null);
      if (session !== generation || credential !== token) throw new DOMException('Session ended', 'AbortError');
      if (response.status === 401) { reset('Your session ended. Sign in again.'); throw new DOMException('Session ended', 'AbortError'); }
      if (!response.ok) {
        const history = path.startsWith('/api/community/operations/');
        throw new Error((history && historyErrors[value?.error]) || errors[value?.error] || (history && response.status === 404 ? historyErrors.disabled : response.status === 403 ? 'Access denied. Your current account or token lacks the required permission.' : 'The request could not be completed. Refresh or check the service.'));
      }
      return value;
    } finally { pending.delete(controller); }
  }
  function showError(error, session = generation) {
    if (session === generation && error.name !== 'AbortError') $('message').textContent = error.message || 'The request could not be completed.';
  }
  async function openSession(credential, lifetime = 900) {
    reset(); token = credential; const session = generation;
    try {
      const result = await request(base + '/session');
      if (session !== generation) return;
      capabilities = result;
      $('instance-label').textContent = result.instance; $('identity').textContent = 'Operator ' + result.account_id;
      if (typeof result.title === 'string') { document.title = result.title; $('brand-title').textContent = result.title; }
      if (/^#[a-fA-F0-9]{6}$/.test(result.accent || '')) document.documentElement.style.setProperty('--accent', result.accent);
      $('login').hidden = true; $('workspace').hidden = $('navigation').hidden = $('identity').hidden = $('logout').hidden = false;
      expiry = setTimeout(() => reset('Your management session expired. Sign in again.'), Math.min(900, Math.max(1, lifetime)) * 1000);
      const nav = $('navigation');
      for (const [id, label] of [['overview', 'Overview'], ...result.features.map(f => [f.id, descriptions[f.id]?.[0] || f.id]), ['jobs', 'My change journal']]) {
        const item = button(label, () => select(id)); item.dataset.page = id; nav.append(item);
      }
      select('overview');
    } catch (error) {
      if (session === generation && error.name !== 'AbortError') reset(error.message);
    }
  }
  async function beginSignIn() {
    reset(); const popup = window.open('about:blank', 'community-management-signin', 'popup,width=540,height=760');
    if (!popup) { $('message').textContent = 'Allow the sign-in popup and try again.'; return; }
    const state = {popup, nonce: random(32), verifier: random(32), client: null, timer: null};
    auth = state; $('signin').disabled = true;
    try {
      const redirect = origin + base + '/callback';
      state.client = origin + base + '/oauth-client.json';
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(state.verifier));
      const challenge = btoa(String.fromCharCode(...new Uint8Array(digest))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      if (auth !== state) return;
      const query = new URLSearchParams({client_id: state.client, response_type: 'code', redirect_uri: redirect,
        scope: 'urn:stalwart:oauth:scope:full', state: state.nonce, code_challenge: challenge, code_challenge_method: 'S256'});
      popup.location.replace(origin + '/login?' + query);
      state.timer = setTimeout(() => { if (auth === state) reset('Sign-in timed out. Start again.'); }, 5 * 60 * 1000);
      $('message').textContent = 'Complete sign-in in the Stalwart window.';
    } catch (error) { if (auth === state) reset(error.message || 'Sign-in could not be started.'); }
  }
  window.addEventListener('message', async event => {
    const state = auth;
    if (!state || event.origin !== origin || event.source !== state.popup || event.data?.type !== 'community-management-signin' || event.data.state !== state.nonce) return;
    // Consume this callback before the asynchronous exchange; duplicate or late
    // messages cannot redeem a code twice or replace a newer login.
    auth = null; clearTimeout(state.timer);
    try { state.popup.close(); } catch (_) {}
    if (event.data.error || typeof event.data.code !== 'string' || event.data.code.length > 4096) { reset('Sign-in was cancelled or denied.'); return; }
    const session = generation;
    try {
      const response = await fetch('/auth/token', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams({grant_type: 'authorization_code', client_id: state.client, code: event.data.code,
          code_verifier: state.verifier, redirect_uri: origin + base + '/callback'}), credentials: 'omit', cache: 'no-store', redirect: 'error'});
      const result = await response.json();
      if (session !== generation) return;
      if (!response.ok || typeof result.access_token !== 'string' || result.access_token.length > 4096 || result.token_type?.toLowerCase() !== 'bearer') throw new Error('Stalwart could not complete sign-in. Start again.');
      // Refresh tokens are deliberately not retained or used by this UI.
      await openSession(result.access_token, Number(result.expires_in) || 900);
    } catch (error) { if (session === generation) reset(error.message || 'Sign-in could not be completed.'); }
  });
  function confirmChange(title, description, phrase) {
    return new Promise(resolve => {
      if (confirmation) confirmation(null);
      confirmation = resolve; $('confirmation-title').textContent = title; $('confirmation-description').textContent = description;
      $('confirmation-label').textContent = 'Type ' + phrase + ' to confirm'; $('confirmation-value').value = '';
      $('confirmation-submit').disabled = true; $('confirmation').showModal(); $('confirmation-value').focus();
      $('confirmation-value').dataset.expected = phrase;
    });
  }
  function finishConfirmation(result) { const resolve = confirmation; confirmation = null; $('confirmation').close(); $('confirmation-value').value = ''; if (resolve) resolve(result); }
  $('confirmation-value').addEventListener('input', () => { $('confirmation-submit').disabled = $('confirmation-value').value !== $('confirmation-value').dataset.expected; });
  $('confirmation-form').addEventListener('submit', event => { event.preventDefault(); if ($('confirmation-value').value === $('confirmation-value').dataset.expected) finishConfirmation(true); });
  $('confirmation-cancel').addEventListener('click', () => finishConfirmation(false));
  $('confirmation').addEventListener('cancel', event => { event.preventDefault(); finishConfirmation(false); });

  function table(columns, rows) {
    const wrap = element('div', null, 'table-wrap'), node = document.createElement('table');
    const head = document.createElement('thead'), header = document.createElement('tr');
    for (const column of columns) header.append(element('th', column));
    head.append(header); const body = document.createElement('tbody');
    for (const cells of rows) { const row = document.createElement('tr'); for (const cell of cells) { const td = element('td'); if (cell instanceof Node) td.append(cell); else td.textContent = String(cell ?? '—'); row.append(td); } body.append(row); }
    node.append(head, body); wrap.append(node); return wrap;
  }
  function panel(title, description = '') {
    const node = element('section', null, 'panel'); node.append(element('h2', title));
    if (description) node.append(element('p', description, 'muted')); return node;
  }
  function overview() {
    const grid = element('div', null, 'grid');
    for (const feature of capabilities.features) {
      const card = element('section', null, 'card'), description = descriptions[feature.id];
      card.append(element('span', feature.write ? 'Read & write' : 'Read only', feature.write ? 'badge good' : 'badge'), element('h2', description?.[0] || feature.id),
        element('p', description?.[1] || ''), button('Open section', () => select(feature.id), true)); grid.append(card);
    }
    $('content').append(grid, note('Business isolation uses separate instances and credentials. These pages do not enable shared-instance tenant delegation.'));
  }
  function renderDocument(feature, doc, session, view) {
    const card = panel('Configuration', 'Only approved settings are exposed. Credentials, file paths and access grants are managed separately on the host.');
    if (!doc.configured) { card.append(note(feature.id === 'history' ? 'Collector settings are managed on the host. Dashboard data uses a separately configured history connection; this settings notice does not indicate whether that connection is working.' : 'No configuration is registered for this feature. A host administrator must connect its policy before settings can be managed here.')); return card; }
    if (doc.inventory?.length) {
      const keys = [...new Set(doc.inventory.flatMap(row => Object.keys(row)))];
      card.append(table(keys.map(k => k.replaceAll('_', ' ')), doc.inventory.map(row => keys.map(k => row[k]))));
    }
    if (!doc.fields?.length) { card.append(note('This policy has no settings that can be safely edited here. Topology and authority changes require a reviewed migration.')); return card; }
    const form = element('form'), grid = element('div', null, 'settings'), inputs = [];
    const writable = feature.write && doc.writable;
    for (const field of doc.fields) {
      const group = element('div', null, 'field'), id = 'field-' + inputs.length;
      const label = element('label', field.label); label.htmlFor = id;
      const input = document.createElement('input'); input.id = id; input.disabled = !writable; input.dataset.field = field.id;
      if (field.kind === 'boolean') { input.type = 'checkbox'; input.checked = field.value; }
      else if (field.kind === 'integer') { input.type = 'number'; input.min = field.min; input.max = Math.min(field.max, Number.MAX_SAFE_INTEGER); input.step = '1'; input.value = String(field.value); input.required = true; }
      else { input.type = 'text'; input.maxLength = field.kind === 'color' ? 7 : 80; input.value = field.value; input.required = true; }
      group.append(label, input);
      if (field.kind === 'integer') group.append(element('div', field.min + '–' + Math.min(field.max, Number.MAX_SAFE_INTEGER), 'help'));
      inputs.push({field, input}); grid.append(group);
    }
    form.append(grid); const footer = element('div', null, 'form-footer'), save = element('button', 'Save pending restart'); save.type = 'submit'; save.disabled = !writable;
    footer.append(save, element('p', writable ? 'Saving updates the policy file. It does not restart a service or migrate data.' : 'Your access or this configuration is read only.', 'muted')); form.append(footer);
    form.addEventListener('submit', async event => {
      event.preventDefault(); if (!writable || !validView(session, view)) return;
      const changes = {};
      for (const {field, input} of inputs) {
        let value = field.kind === 'boolean' ? input.checked : field.kind === 'integer' ? Number(input.value) : input.value;
        if (field.kind === 'integer' && (!Number.isSafeInteger(value) || value < field.min || value > field.max)) { $('message').textContent = 'Enter whole numbers within the displayed limits.'; return; }
        if (value !== field.value) changes[field.id] = value;
      }
      if (!Object.keys(changes).length) { $('message').textContent = 'No settings changed.'; return; }
      if (!await confirmChange('Save ' + descriptions[feature.id][0], 'The file will change. Restart the relevant service in a maintenance window after reviewing the configuration.', 'SAVE') || !validView(session, view)) return;
      save.disabled = true;
      try {
        await request(base + '/documents/' + feature.id, {body: {revision: doc.revision, request_id: identifier(), confirmation: 'SAVE', changes}});
        if (!validView(session, view)) return;
        await select(feature.id); $('message').textContent = 'Configuration saved. A service restart is required to activate the changes.';
      } catch (error) { if (validView(session, view)) { showError(error, session); save.disabled = false; } }
    });
    card.append(form); return card;
  }
  function renderActions(feature, session, view) {
    if (!feature.actions?.length) return null;
    const card = panel('Operations', 'Each action starts a fixed systemd job selected by the host administrator. Acceptance does not mean the job completed.');
    for (const action of feature.actions) {
      const row = element('div', null, 'action-row'), label = element('div'); label.append(element('h3', action.label));
      const status = element('p', 'Status has not been checked.', 'muted'); label.append(status);
      const controls = element('div', null, 'action-buttons');
      controls.append(button('Check status', async () => {
        try { const result = await request(base + '/actions/' + feature.id + '/' + action.id); if (validView(session, view)) status.textContent = Object.entries(result.state || {}).map(([k, v]) => k + ': ' + v).join(' · ') || 'No unit state returned.'; }
        catch (error) { if (validView(session, view)) status.textContent = error.message; }
      }, true));
      const run = button('Run action', async () => {
        if (!await confirmChange(action.label, 'This may change service state or data. Review the configured operation before continuing. The same request is never automatically retried.', action.id) || !validView(session, view)) return;
        run.disabled = true;
        try {
          const result = await request(base + '/actions/' + feature.id + '/' + action.id, {body: {request_id: identifier(), confirmation: action.id}});
          if (validView(session, view)) status.textContent = 'Accepted by systemd. Request ' + result.request_id + '. Check unit status for progress.';
        } catch (error) { if (validView(session, view)) status.textContent = error.message; }
        // Leave this action disabled until an explicit refresh, preventing an
        // accidental second operation after a lost acknowledgement.
      });
      run.disabled = !feature.write; controls.append(run); row.append(label, controls); card.append(row);
    }
    return card;
  }
  async function renderRecovery(feature, session, view) {
    const result = await request(base + '/native/recovery/records');
    if (!validView(session, view)) return;
    const card = panel('Retained messages', 'At most 50 records are shown. Restores use the existing recovery identity checks and durable restore receipts.');
    if (!result.records?.length) card.append(element('p', 'No retained messages are available.', 'empty'));
    else card.append(table(['Source account', 'Captured', 'Expires', 'State', 'Action'], result.records.map(record => {
      const restore = button('Restore copy', async () => {
        if (!await confirmChange('Restore retained message', 'Restore a copy to the original account’s Inbox. An uncertain restore must be reviewed before another attempt.', 'RESTORE') || !validView(session, view)) return;
        restore.disabled = true;
        try {
          const receipt = await request(base + '/native/recovery/restore', {body: {capsule_id: record.id, request_id: identifier(), target_account_id: null, target_created_at: null, confirmation: 'RESTORE'}});
          if (validView(session, view)) $('message').textContent = 'Restored document ' + receipt.document_id + ' into account ' + receipt.target_account_id + '.';
        } catch (error) { showError(error, session); }
      }, true);
      restore.disabled = !feature.write || record.status !== 'ready';
      return [record.sourceAccountId, date(record.capturedAt), date(record.expiresAt), record.status, restore];
    })));
    $('content').prepend(card);
  }
  async function renderCertificates(session, view) {
    const accountId = capabilities.jmap_account_id;
    const invoke = async (method, args) => {
      const result = await request('/jmap/', {body: {using: ['urn:ietf:params:jmap:core', 'urn:stalwart:jmap'],
        methodCalls: [[method, {accountId, ...args}, 'management-certificates']]}});
      const call = result?.methodResponses?.[0];
      if (!call || call[0] !== method) throw new Error('Native certificate access was denied or is unavailable. The account needs certificate query/read permission.');
      return call[1];
    };
    const query = await invoke('x:Certificate/query', {position: 0, limit: 50, calculateTotal: true});
    if (!validView(session, view)) return;
    if (!Array.isArray(query.ids) || query.ids.length > 50 || query.ids.some(id => typeof id !== 'string' || id.length > 13)) throw new Error('The certificate registry returned an invalid page.');
    const result = query.ids.length ? await invoke('x:Certificate/get', {ids: query.ids,
      properties: ['id', 'subjectAlternativeNames', 'notValidBefore', 'notValidAfter', 'issuer']}) : {list: [], notFound: []};
    if (!validView(session, view)) return;
    const records = result.list;
    if (!Array.isArray(records) || records.length > 50 || result.notFound?.length) throw new Error('The certificate registry changed. Refresh before continuing.');
    const card = panel('Native certificates', 'First 50 registry records; this does not establish which certificate a listener currently serves.');
    card.append(records.length ? table(['ID', 'Names', 'Valid from', 'Valid until'], records.map(item => [item.id, Array.isArray(item.subjectAlternativeNames) ? item.subjectAlternativeNames.join(', ') : '', item.notValidBefore, item.notValidAfter])) : element('p', 'No certificate records were returned.', 'empty'));
    if (query.total > 50) card.append(note('More certificates are available in native administration.'));
    $('content').prepend(card);
  }
  async function renderHistory(session, view) {
    const card = panel('Delivery observations'), toolbar = element('div', null, 'toolbar'), label = element('label', 'Observation window'), selectWindow = document.createElement('select');
    for (const [value, name] of [[15, '15 minutes'], [60, '1 hour'], [1440, '24 hours']]) { const option = element('option', name); option.value = value; selectWindow.append(option); }
    selectWindow.value = '60'; label.append(selectWindow); toolbar.append(label); card.append(toolbar);
    const data = element('div'), history = element('div'); card.append(data, history); $('content').prepend(card);
    let revision = 0;
    const refresh = async () => {
      const ticket = ++revision;
      try {
        const result = await request('/api/community/operations/metrics?window_minutes=' + selectWindow.value);
        if (!validView(session, view) || ticket !== revision) return;
        const summary = result.data?.summary, grid = element('div', null, 'grid');
        if (!summary) throw new Error('The history service returned an invalid summary.');
        for (const [name, value] of [['Remote-acceptance observations', summary.server_acceptance_observations], ['Failure observations', summary.failure_observations], ['Unattributed records', summary.unattributed_records]]) {
          const metric = element('div', null, 'card'); metric.append(element('strong', value, 'metric-number'), element('span', name, 'metric-label')); grid.append(metric);
        }
        data.replaceChildren(grid, note('Source: ' + result.source + '. ' + summary.sampled_events + ' retained observations.' + (summary.truncated ? ' This window is a partial sample.' : '')));
        const alerts = result.data.alerts;
        if (alerts) data.append(table(['Alert condition', 'State', 'Severity'], [...(alerts.open || []), ...(alerts.resolved || [])].map(a => [a.condition, a.status, a.severity])));
      } catch (error) { if (validView(session, view) && ticket === revision) data.replaceChildren(note(error.message, true)); }
    };
    selectWindow.addEventListener('change', refresh); await refresh();
    if (!validView(session, view)) return;
    try {
      const result = await request('/api/community/operations/history?limit=50');
      if (validView(session, view)) { history.append(element('h2', 'Recent observations')); history.append(table(['Event', 'Observed', 'Queue reference', 'SMTP code'], (result.data?.events || []).map(e => [e.event, date(e.observed_at_unix), e.queue_ref, e.smtp_code]))); }
    } catch (error) { if (validView(session, view)) history.replaceChildren(note(error.message, true)); }
  }
  async function select(page) {
    if (!token || !capabilities) return;
    selected = page; const session = generation, view = ++viewGeneration;
    $('message').textContent = ''; $('content').replaceChildren(); $('refresh').disabled = true;
    for (const node of $('navigation').children) { if (node.dataset.page === page) node.setAttribute('aria-current', 'page'); else node.removeAttribute('aria-current'); }
    $('section-eyebrow').textContent = page === 'overview' ? 'OVERVIEW' : page === 'jobs' ? 'AUDIT' : 'MANAGEMENT';
    $('section-title').textContent = page === 'overview' ? 'Mail operations' : page === 'jobs' ? 'My change journal' : descriptions[page]?.[0] || page;
    $('section-description').textContent = page === 'overview' ? 'Your authorized features and operational controls.' : page === 'jobs' ? 'Recorded requests belonging to your operator account. A recorded action is not proof of successful job completion.' : descriptions[page]?.[1] || '';
    try {
      if (page === 'overview') { overview(); return; }
      if (page === 'jobs') {
        const result = await request(base + '/jobs');
        if (validView(session, view)) { const card = panel('Recent requests'); card.append(result.jobs?.length ? table(['Request', 'Operation', 'Created', 'State'], result.jobs.map(j => [j.request_id, j.operation, date(j.created_at), j.status])) : element('p', 'No recorded requests for this account.', 'empty')); $('content').append(card); } return;
      }
      const feature = capabilities.features.find(f => f.id === page);
      if (!feature) throw new Error('This section is not authorized for your account.');
      const doc = await request(base + '/documents/' + page);
      if (!validView(session, view)) return;
      $('content').append(renderDocument(feature, doc, session, view));
      const actions = renderActions(feature, session, view); if (actions) $('content').append(actions);
      if (page === 'history') await renderHistory(session, view);
      if (page === 'recovery') await renderRecovery(feature, session, view);
      if (page === 'certificates') await renderCertificates(session, view);
    } catch (error) { if (validView(session, view)) showError(error, session); }
    finally { if (validView(session, view)) $('refresh').disabled = false; }
  }
  $('signin').addEventListener('click', beginSignIn);
  $('key-form').addEventListener('submit', event => {
    event.preventDefault(); const key = $('api-key').value.trim(); $('api-key').value = '';
    if (!/^API_[A-Za-z0-9_-]{38}$/.test(key)) { $('message').textContent = 'Enter a Stalwart-issued API_ key.'; return; }
    openSession(key);
  });
  $('logout').addEventListener('click', () => reset('Signed out of mail management.'));
  $('refresh').addEventListener('click', () => select(selected));
  window.addEventListener('pagehide', () => reset());
})();
