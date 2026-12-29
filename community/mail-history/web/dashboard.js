// SPDX-License-Identifier: AGPL-3.0-only
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  let token = null, acknowledgementToken = null, generation = 0, viewVersion = 0, detailVersion = 0, controller = new AbortController(), nextBefore = null;
  const pendingAcks = new Map();
  const labels = {ingestion_gap:"Ingestion gap",unattributed_records:"Missing queue attribution",capacity_pressure:"History capacity pressure",failure_observations:"Failure and rejection observations"};
  const stamp = seconds => seconds ? new Date(seconds * 1000).toLocaleString() : "Never";
  function element(tag, text, className) { const node = document.createElement(tag); if (text !== undefined) node.textContent = String(text); if (className) node.className = className; return node; }
  function message(text) { $("message").textContent = text; }
  function clear() {
    generation++; viewVersion++; detailVersion++; controller.abort(); controller = new AbortController(); token = null; acknowledgementToken = null; nextBefore = null; pendingAcks.clear();
    $("token").value = ""; $("acknowledgement-token").value = ""; $("private").hidden = true; $("older").hidden = true; $("alert-detail").hidden = true;
    for (const id of ["source","metrics","observations","active-alerts","resolved-alerts","policy","sample-note","alert-detail"]) $(id).replaceChildren();
    $("connect-button").disabled = false; $("refresh").disabled = false; $("older").disabled = false; message("");
  }
  async function api(path, body, method = "POST") {
    const accessVersion = generation;
    const write = path === "/v1/history/alerts/ack", credential = write ? acknowledgementToken : token;
    if (!credential) throw new Error("Add the separate acknowledgement token to enable this action.");
    const response = await fetch(path, {method, headers:{Authorization:"Bearer " + credential,...(body === undefined ? {} : {"Content-Type":"application/json"})},body:body === undefined ? undefined : JSON.stringify(body),credentials:"omit",cache:"no-store",redirect:"error",referrerPolicy:"no-referrer",signal:controller.signal});
    if (response.status === 401) {
      if (accessVersion === generation) {
        if (write) { acknowledgementToken = null; pendingAcks.clear(); for (const button of document.querySelectorAll("button.acknowledge")) button.disabled = true; }
        else { clear(); message("Access expired or the source read token is invalid."); }
      }
      throw new Error(write ? "Acknowledgement credential is invalid or expired. Read access remains available; reopen access to replace it." : "access cleared");
    }
    if (!response.ok) throw new Error(response.status === 409 ? "This alert changed. Refresh before acknowledging." : "Request failed. Retry when the service is available.");
    return response.json();
  }
  function metric(label, value) { const box = element("div",undefined,"metric"); box.append(element("strong",value),element("span",label)); return box; }
  function requestId() { return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2,"0")).join(""); }
  function renderAlert(alert, version) {
    const box = element("article",undefined,"alert " + (alert.status === "resolved" ? "resolved" : alert.severity === "critical" ? "critical" : "warning"));
    box.append(element("h3",labels[alert.condition] || alert.condition));
    box.append(element("p",`${alert.severity} · Episode ${alert.episode} · Opened ${stamp(alert.opened_at)}`));
    box.append(element("p",alert.status === "resolved" ? "Resolved " + stamp(alert.resolved_at) : alert.acknowledged_at ? "Acknowledged " + stamp(alert.acknowledged_at) : "Awaiting operator acknowledgement"));
    box.append(element("pre",JSON.stringify(alert.details,null,2)));
    if (alert.status === "open" && !alert.acknowledged_at) {
      const button = element("button","Acknowledge","acknowledge"); button.type = "button"; button.disabled = !acknowledgementToken; button.title = acknowledgementToken ? "Record operator attention" : "Add a separate acknowledgement token to enable this action";
      button.addEventListener("click",async () => {
        if (version !== generation || !token || !acknowledgementToken) return;
        const key = alert.id + ":" + alert.revision;
        const input = pendingAcks.get(key) || {alert_id:alert.id,expected_revision:alert.revision,request_id:requestId()}; pendingAcks.set(key,input); if (pendingAcks.size > 128) pendingAcks.delete(pendingAcks.keys().next().value); button.disabled = true;
        try { const result = await api("/v1/history/alerts/ack",input); if (version !== generation) return; pendingAcks.delete(key); message(result.alert.acknowledged_at ? "Operator acknowledgement recorded." : "An earlier acknowledgement exists; this alert requires fresh acknowledgement."); await load(version); }
        catch (error) { if (version === generation) message(error.message); }
        finally { if (version === generation) button.disabled = !acknowledgementToken; }
      }); box.append(button);
    }
    const details = element("button","View lifecycle"); details.type = "button";
    details.addEventListener("click",async () => { const detail = ++detailVersion; try { const value = await api("/v1/history/alerts/" + encodeURIComponent(alert.id),undefined,"GET"); if (version !== generation || detail !== detailVersion) return; $("alert-detail").textContent = JSON.stringify(value,null,2); $("alert-detail").hidden = false; } catch (error) { if (version === generation && detail === detailVersion) message(error.message); } }); box.append(details);
    return box;
  }
  async function load(version) {
    const view = ++viewVersion;
    $("refresh").disabled = true;
    try {
      const data = await api("/v1/history/dashboard",{window_minutes:Number($("window").value)});
      if (version !== generation || view !== viewVersion) return;
      $("private").hidden = false; $("source").textContent = "Source: " + data.source;
      const summary = data.summary, status = data.status;
      $("sample-note").textContent = `${summary.sampled_events} retained observations sampled over ${summary.window_minutes} minutes (limit ${summary.sample_limit}). ${summary.truncated ? "Window exceeds the sample limit; counts are partial." : "Counts describe available telemetry observations."} These are not message success/failure rates. Ingestion counters use minute-rounded windows.`;
      $("metrics").replaceChildren(metric("Server acceptance observations",summary.server_acceptance_observations),metric("Failure/rejection observations",summary.failure_observations),metric("Records missing queue context",summary.unattributed_records),metric("Stored rows / source budget",status.stored_rows_including_pending_expiry + " / " + status.source_row_limit));
      const table = element("table"), head = element("tr"); head.append(element("th","Event"),element("th","Observations")); table.append(head);
      for (const [name,count] of Object.entries(summary.event_observations)) { const row = element("tr"); row.append(element("td",name),element("td",count)); table.append(row); } $("observations").replaceChildren(table);
      $("policy").textContent = data.alert_policy.enabled ? `Local evaluation enabled; ${data.alert_policy.window_minutes}-minute alert window. Last evaluation: ${stamp(data.last_alert_evaluation)}. Conditions are evaluated by the worker about once a minute.` : "Local alert evaluation is disabled in server configuration. Existing history remains available.";
      $("active-alerts").replaceChildren(...(data.alerts.open.length ? data.alerts.open.map(alert => renderAlert(alert,version)) : [element("p","No active local alerts.")]));
      $("resolved-alerts").replaceChildren(...data.alerts.resolved.map(alert => renderAlert(alert,version))); nextBefore = data.alerts.next_before_id; $("older").hidden = !nextBefore;
    } catch (error) { if (version === generation && view === viewVersion) message(error.message); }
    finally { if (version === generation && view === viewVersion) $("refresh").disabled = false; }
  }
  $("connect").addEventListener("submit",async event => { event.preventDefault(); const candidate = $("token").value.trim(), acknowledgement = $("acknowledgement-token").value.trim(); clear(); if (!/^[a-fA-F0-9]{64}$/.test(candidate) || (acknowledgement && !/^[a-fA-F0-9]{64}$/.test(acknowledgement))) { message("Use a 64-character read token and, optionally, a separate 64-character acknowledgement token."); return; } token = candidate; acknowledgementToken = acknowledgement || null; const version = generation; $("connect-button").disabled = true; await load(version); if (version === generation) $("connect-button").disabled = false; });
  $("clear").addEventListener("click",clear); $("refresh").addEventListener("click",() => { if (token) load(generation); }); $("window").addEventListener("change",() => { if (token) load(generation); });
  $("older").addEventListener("click",async () => { const version = generation, view = viewVersion, before = nextBefore; if (!token || !before) return; $("older").disabled = true; try { const data = await api("/v1/history/alerts/query",{before_id:before,limit:20}); if (version !== generation || view !== viewVersion) return; $("resolved-alerts").append(...data.resolved.map(alert => renderAlert(alert,version))); nextBefore = data.next_before_id; $("older").hidden = !nextBefore; } catch (error) { if (version === generation && view === viewVersion) message(error.message); } finally { if (version === generation) $("older").disabled = false; } });
  addEventListener("pagehide",clear);
})();
