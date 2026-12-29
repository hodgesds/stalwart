// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  const base = '/api/community/operations';
  const $ = id => document.getElementById(id);
  let credential = '', generation = 0, sequence = 0, historyCursor = null, alertCursor = null;
  let pending = new Set();
  const text = (tag, value, className) => {
    const node = document.createElement(tag);
    node.textContent = String(value ?? '—');
    if (className) node.className = className;
    return node;
  };
  const empty = id => $(id).replaceChildren();
  const clear = () => {
    generation++; sequence++;
    credential = ''; $('key').value = ''; $('queue').value = '';
    for (const controller of pending) controller.abort();
    pending = new Set();
    for (const id of ['metrics', 'alerts', 'history', 'alert-detail']) empty(id);
    for (const id of ['instance', 'source', 'sample', 'message']) $(id).textContent = '';
    $('private').hidden = true; $('logout').hidden = true; $('alert-detail').hidden = true;
    $('more-history').hidden = true; $('older-alerts').hidden = true;
    historyCursor = alertCursor = null;
  };
  const request = async (route, session) => {
    const controller = new AbortController(); pending.add(controller);
    try {
      const result = await fetch(base + route, {method: 'GET', headers: {Authorization: 'Bearer ' + credential}, credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal});
      if (session !== generation || !credential) throw new Error('stale');
      if (result.status === 401 || result.status === 403) {
        clear(); $('message').textContent = 'Native operator access was denied. Enter an authorized API key.';
        throw new Error('denied');
      }
      if (!result.ok) throw new Error('unavailable');
      const value = await result.json();
      if (session !== generation || !credential) throw new Error('stale');
      return value;
    } finally { pending.delete(controller); }
  };
  const failed = (error, session) => {
    if (session === generation && credential && error.name !== 'AbortError') $('message').textContent = 'Read unavailable. The configured history source may be unavailable; retry later.';
  };
  const date = value => typeof value === 'number' ? new Date(value * 1000).toLocaleString() : '—';
  const metric = (label, value) => { const node = text('div', '', 'metric'); node.append(text('strong', value), text('span', label)); return node; };
  const showAlerts = (data, session, append = false) => {
    if (!append) empty('alerts');
    const records = append ? data.resolved : [...data.open, ...data.resolved];
    for (const item of records) {
      const node = text('div', '', 'alert'), description = text('div', '');
      description.append(text('strong', item.condition), text('p', [item.status, item.severity, 'episode ' + item.episode].join(' · ')));
      const button = text('button', 'View lifecycle', 'secondary');
      button.addEventListener('click', async () => {
        try {
          const detail = await request('/alerts/' + encodeURIComponent(String(item.id)), session);
          if (session !== generation) return;
          $('alert-detail').textContent = JSON.stringify(detail.data, null, 2); $('alert-detail').hidden = false;
        } catch (error) { failed(error, session); }
      });
      node.append(description, button); $('alerts').append(node);
    }
    if (!$('alerts').children.length) $('alerts').append(text('p', 'No retained alerts for this source.', 'muted'));
    alertCursor = data.next_before_id; $('older-alerts').hidden = !alertCursor;
  };
  const loadHistory = async (session, append = false) => {
    const query = new URLSearchParams({limit: '50'});
    if (append && historyCursor) query.set('after_id', String(historyCursor));
    if ($('queue').value) query.set('queue_ref', $('queue').value);
    const ticket = ++sequence;
    const result = await request('/history?' + query, session);
    if (session !== generation || ticket !== sequence) return;
    if (!append) empty('history');
    for (const item of result.data.events) {
      const row = document.createElement('tr');
      row.append(text('td', item.event), text('td', date(item.observed_at_unix)), text('td', item.queue_ref), text('td', item.smtp_code));
      $('history').append(row);
    }
    historyCursor = result.data.next_after_id; $('more-history').hidden = !historyCursor;
  };
  const load = async session => {
    const ticket = ++sequence;
    $('refresh').disabled = true; $('message').textContent = '';
    try {
      const result = await request('/metrics?window_minutes=' + $('window').value, session);
      if (session !== generation || ticket !== sequence) return;
      const data = result.data, summary = data.summary;
      $('instance').textContent = result.instance; $('source').textContent = 'Source: ' + result.source;
      $('metrics').replaceChildren(metric('Server-acceptance observations', summary.server_acceptance_observations), metric('Failure/rejection observations', summary.failure_observations), metric('Unattributed records', summary.unattributed_records), metric('Stored rows / source budget', data.status.stored_rows_including_pending_expiry + ' / ' + data.status.source_row_limit));
      $('sample').textContent = summary.window_minutes + ' minutes · ' + summary.sampled_events + ' retained observations' + (summary.truncated ? ' · Partial sample (latest ' + summary.sample_limit + ')' : '') + '. These are not unique-message counts or success rates.';
      showAlerts(data.alerts, session); $('private').hidden = false; $('logout').hidden = false;
      await loadHistory(session);
    } catch (error) { failed(error, session); }
    finally { if (session === generation) $('refresh').disabled = false; }
  };
  $('connect').addEventListener('submit', event => {
    event.preventDefault(); const key = $('key').value; clear();
    if (!/^API_[A-Za-z0-9_-]{38}$/.test(key)) { $('message').textContent = 'Enter a Stalwart-issued API_ key.'; return; }
    credential = key; load(generation);
  });
  $('logout').addEventListener('click', clear);
  $('refresh').addEventListener('click', () => load(generation));
  $('window').addEventListener('change', () => { if (credential) load(generation); });
  $('history-filter').addEventListener('submit', event => {
    event.preventDefault(); const session = generation;
    if ($('queue').value && !/^[a-fA-F0-9]{64}$/.test($('queue').value)) { $('message').textContent = 'Queue references must contain 64 hex characters.'; return; }
    loadHistory(session).catch(error => failed(error, session));
  });
  $('more-history').addEventListener('click', () => { const session = generation; loadHistory(session, true).catch(error => failed(error, session)); });
  $('older-alerts').addEventListener('click', async () => {
    const session = generation;
    try { const result = await request('/alerts?before_id=' + alertCursor + '&limit=20', session); if (session === generation) showAlerts(result.data, session, true); }
    catch (error) { failed(error, session); }
  });
  window.addEventListener('pagehide', clear);
  fetch(base + '/branding', {credentials: 'omit', cache: 'no-store', redirect: 'error'}).then(result => result.ok ? result.json() : null).then(brand => {
    if (!brand) return;
    $('title').textContent = brand.title; document.title = brand.title;
    if (brand.has_logo) { $('logo').src = base + '/logo.png'; $('logo').hidden = false; }
  }).catch(() => {});
})();
