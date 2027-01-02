"use strict";
const UtilitySync = (() => {
  const utility = "utility-sync";
  function validate(value, kind, minutes, runId) {
    if (!value || value.utilityId !== utility || value.schemaVersion !== "1" || value.windowMinutes !== minutes
        || runId && (value.syntheticRunId !== runId || value.synthetic !== true)
        || kind === "evidence" && (!Array.isArray(value.records) || value.records.length > 1000
          || value.records.some(row => row.utilityId !== utility || !row.payload?.SyntheticRunId
            || !["process", "hmi-health"].includes(row.kind)) || !Array.isArray(value.sourceErrors))
        || kind === "signals" && (!Array.isArray(value.concerns)
          || value.concerns.some(row => row.utilityId !== utility) || !value.visibility))
      throw new Error("Response differs from the selected Utility-Sync scope/window/run.");
    return value;
  }
  return {validate};
})();
if (typeof module !== "undefined") module.exports = UtilitySync;
if (typeof document !== "undefined") (async () => {
  const el = name => document.getElementById("sync-" + name);
  const utility = "utility-sync", query = new URLSearchParams(window.location.search);
  const runId = query.get("runId") || "";
  let session = null, epoch = 0, busy = false, review = null, reviewEpoch = 0;
  let activeView = null, viewEpoch = 0;
  async function api(path, body, allowPartialEvidence = false) {
    const response = await fetch(path, WaterGuardSession.options({
      cache: "no-store", redirect: "error", signal: AbortSignal.timeout(30000),
      ...(body ? {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)} : {})}));
    const value = await response.json();
    if (!response.ok && !(allowPartialEvidence && response.status === 503 && Array.isArray(value.sourceErrors)))
      throw new Error(value.error || `Private portal HTTP ${response.status}`);
    return value;
  }
  const utilityNavigation = UtilityNavigation.create(document, el("utility"), el("utility-selection-status"),
    utility, () => clear("Switching utility; prior readings and review selection cleared."),
    path => window.location.assign(path), () => activeView);
  const historyPanel = OperationsDashboard.create(document, utility, path => api(path, undefined, true),
    () => !!session && Date.now() < session.expiresAt && activeView === "dashboard", path => api(path));
  function showView() {
    const next = UtilityNavigation.monitoringView(window.location.hash, utility);
    if (next === activeView) return;
    viewEpoch++; busy = false; activeView = next;
    document.body?.classList.toggle("operations-view", next === "dashboard");
    clearReview("View changed; prior draft selection cleared.");
    el("review-case").replaceChildren(); el("review-case").disabled = true;
    historyPanel.clear("Open Dashboard to read retained plant history.");
    UtilityNavigation.renderMonitoring(document, utility, next);
    if (next === "dashboard") void historyPanel.load();
    else if (next === "signals") void refresh();
  }
  function clearReview(message) {
    reviewEpoch++; review = null;
    el("review").disabled = el("reviewed").disabled = true;
    el("reviewed").checked = false;
    el("review-draft").textContent = "";
    el("review-status").textContent = message;
  }
  function clearProgress(message) {
    el("run-progress-status").textContent = message;
    for (const name of ["upload-state", "ingestion-state", "assessment-state", "notification-gate"])
      el(name).textContent = "Not available";
    el("advisory-stages").replaceChildren();
  }
  function renderProgress(journal, signals, minutes) {
    if (!runId) return;
    clearProgress("Read-only saved run query finished; no stage was started.");
    if (journal.status === "rejected") {
      el("run-progress-status").textContent = "Run journal unavailable: " + journal.reason.message
        + " Configuration-view permission is separate from Evidence.Reader.";
    } else {
      const value = journal.value;
      el("upload-state").textContent = `${value.run.scenario}: ${value.run.status}`;
      el("ingestion-state").textContent = value.ingestion
        ? `${value.ingestion.queryable} / ${value.ingestion.expected} exact records queryable; ${
          value.ingestion.complete ? "ingestion verified" : "not yet verified or outside query retention"}. Not an assessment.`
        : "Unavailable: no ingestion receipt.";
      el("assessment-state").textContent = value.assessment
        ? `${value.assessment.status}: ${value.assessment.reason} ${
          (value.assessment.evaluations || []).map(row => `${row.outcome} (${row.completedAt})`).join("; ")}`
        : "Unavailable: no assessment receipt.";
      el("notification-gate").textContent = value.notifications
        ? `${value.notifications.status}: ${value.notifications.reason}` : "Unavailable: no gate receipt.";
    }
    const lines = [];
    if (signals.status === "rejected") lines.push("Correlated concerns unavailable: " + signals.reason.message);
    else if (!signals.value.concerns.length)
      lines.push(`No saved concern citing this run in the selected ${minutes}-minute window. Older concerns may remain in retained history.`);
    else for (const concern of signals.value.concerns) {
      const follow = concern.followup;
      if (follow && (follow.utilityId !== utility || follow.concernId !== concern.id))
        throw new Error("Saved advisory differs from the selected utility/concern.");
      lines.push(`${concern.summary || "Recorded preliminary concern"}: ${follow?.status || "no saved advisory"}`);
      for (const [key, label] of Object.entries({historical:"Historical assessment", operatorCoach:"Operator advice",
        responseCoordinator:"Response coordination", exposureAssessment:"Exposure assessment"})) {
        const stage = follow?.stages?.[key];
        if (stage) lines.push(`${label}: ${stage.status}${stage.reason ? " - " + stage.reason : ""}`);
      }
      if (follow?.notification) lines.push("Saved notification service receipt: "
        + (follow.notification.serviceStatus || "not recorded") + "; recipient delivery is not established.");
      if (follow) lines.push(follow.review ? "Human review recorded; resolution not established." : "Human review not recorded.");
    }
    el("advisory-stages").replaceChildren(...lines.map(text => {
      const item = document.createElement("li"); item.textContent = text; return item;
    }));
  }
  function clear(message) {
    epoch++; session = null; busy = false;
    el("refresh").disabled = el("utility").disabled = true;
    el("utility").replaceChildren();
    el("signin").disabled = false; el("signin").hidden = false; el("signout").hidden = true;
    el("process").textContent = el("signals").textContent = "";
    el("readings").textContent = "No authorized query.";
    el("visibility").textContent = "No authorized query. Empty Signals is not proof of health.";
    el("status").textContent = message;
    utilityNavigation.clear(); historyPanel.clear();
    clearProgress("No authorized run query.");
    clearReview("No authorized draft.");
    el("review-case").replaceChildren(); el("review-case").disabled = true;
  }
  async function refresh() {
    if (!session || busy || activeView !== "signals") return;
    const ticket = epoch, selectedView = viewEpoch, minutes = Number(el("window").value);
    busy = true; el("refresh").disabled = true;
    clearReview("Refresh clears the prior review selection.");
    el("review-case").replaceChildren(); el("review-case").disabled = true;
    el("process").textContent = el("signals").textContent = "";
    el("readings").textContent = "Reading actual Azure records...";
    el("visibility").textContent = "Reading persisted Monitoring state...";
    clearProgress("Reading this selected run; no upload, assessment or notification is started.");
    const suffix = `?windowMinutes=${minutes}` + (runId ? `&runId=${encodeURIComponent(runId)}` : "");
    const requests = ["evidence", "signals"].map(async kind =>
      UtilitySync.validate(await api(`/api/utilities/${utility}/${kind}${suffix}`), kind, minutes, runId));
    if (runId) requests.push((async () => {
      const value = SyntheticData.validate(await api(
        `/administration/api/configuration/utilities/${utility}/synthetic-data?runId=${encodeURIComponent(runId)}`), utility);
      if (value.run?.runId !== runId) throw new Error("Saved journal differs from the selected run.");
      return value;
    })());
    const results = await Promise.allSettled(requests);
    if (ticket !== epoch || selectedView !== viewEpoch || !session) return;
    results.slice(0, 2).forEach((result, index) => {
      const field = index ? "signals" : "process", status = index ? "visibility" : "readings";
      if (result.status === "rejected") {
        el(status).textContent = "Unavailable: " + result.reason.message + " No demo-state or healthy fallback.";
        return;
      }
      const value = result.value;
      if (index) {
        const blank = document.createElement("option"); blank.value = ""; blank.textContent = "Select a saved advisory draft";
        const options = value.concerns.filter(row => row.followup?.status === "awaiting-human-review"
          && !row.followup.review).map(row => {
          const option = document.createElement("option"); option.value = row.id; option.textContent = row.id; return option;
        });
        if (runId) {
          try { renderProgress(results[2], results[1], minutes); }
          catch (error) { clearProgress("Run progress unavailable: " + error.message); }
        }
        el("review-case").replaceChildren(blank, ...options); el("review-case").disabled = options.length === 0;
      }
      el(field).textContent = JSON.stringify(value, null, 2);
      el(status).textContent = index ? value.visibility.summary
        : value.process ? `SYNTHETIC tank ${value.process.payload.TankLevelPct}%; chlorine ${
          value.process.payload.ClResidual} mg/L; pump ${value.process.payload.PumpState ? "ON" : "OFF"
          }; observed ${value.process.observedAt}.` : "No process observation in this window; not a healthy result.";
    });
    el("status").textContent = "Read-only refresh finished. No upload, model invocation or notification was initiated by this page.";
    busy = false; el("refresh").disabled = false;
  }
  el("signin").addEventListener("click", WaterGuardSession.signIn);
  el("signout").addEventListener("click", async () => {
    await WaterGuardSession.signOut(); clear("Signed out of WaterGuard.");
  });
  el("refresh").addEventListener("click", refresh);
  el("window").addEventListener("change", () => { epoch++; busy = false; void refresh(); });
  el("review-case").addEventListener("change", async () => {
    clearReview("Reading exact saved draft...");
    const ticket = epoch, selected = reviewEpoch, caseId = el("review-case").value;
    if (!caseId) { clearReview("No draft selected."); return; }
    try {
      const value = await api(`/administration/api/configuration/utilities/${utility}/advisory-followup/${caseId}`);
      if (ticket !== epoch || selected !== reviewEpoch || !session) return;
      if (value.utilityId !== utility || value.caseId !== caseId || !Number.isInteger(value.revision)
          || value.followup?.status !== "awaiting-human-review" || value.followup.review
          || !/^[a-f0-9]{64}$/.test(value.followup.findingsSha256)
          || value.followup.draft?.utilityId !== utility || value.followup.draft?.caseId !== caseId)
        throw new Error("Saved draft differs from the selected review scope.");
      review = value;
      el("review-draft").textContent = JSON.stringify(value.attemptHistory
        ? {attemptHistory: value.attemptHistory, draft: value.followup.draft} : value.followup.draft, null, 2);
      el("reviewed").disabled = false;
      el("review-status").textContent = "Read the saved draft and its gaps before acknowledging review.";
    } catch (error) {
      if (ticket === epoch && selected === reviewEpoch) clearReview("Review unavailable: " + error.message);
    }
  });
  el("reviewed").addEventListener("change", () => { el("review").disabled = !review || !el("reviewed").checked; });
  el("review").addEventListener("click", async () => {
    if (!session || !review || !el("reviewed").checked || el("review").disabled) return;
    const saved = review, ticket = epoch, selected = reviewEpoch;
    el("review").disabled = el("reviewed").disabled = true;
    try {
      const value = await api(`/administration/api/configuration/utilities/${utility}/advisory-followup/${saved.caseId}`, {
        expectedRevision: saved.revision, findingsSha256: saved.followup.findingsSha256, contentReviewed: true});
      if (ticket !== epoch || selected !== reviewEpoch || !session) return;
      if (value.utilityId !== utility || value.caseId !== saved.caseId || !value.followup?.review)
        throw new Error("Review response differs; inspect saved state before any new action.");
      clearReview("Human review recorded. No adoption, equipment action, incident resolution or closure was authorized.");
    } catch (error) {
      if (ticket === epoch && selected === reviewEpoch)
        clearReview("Review outcome unavailable: " + error.message + " Refresh saved state before acting; no automatic retry.");
    }
  });
  window.addEventListener("waterguard-signed-out", () => clear("Shared WaterGuard session ended."));
  window.addEventListener("waterguard-session-unavailable", () => clear("Session service unavailable; no authorized query."));
  window.addEventListener("hashchange", showView);
  setInterval(() => {
    if (session && Date.now() >= session.expiresAt) clear("Session expired. Sign in again.");
  }, 1000);
  setInterval(() => {
    if (activeView === "dashboard") void historyPanel.load();
  }, 30000);
  showView();
  try {
    if (query.getAll("runId").length > 1 || [...query.keys()].some(key => key !== "runId")
        || runId && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(runId))
      throw new Error("Only one canonical synthetic run filter is accepted.");
    if (runId) {
      el("run-filter").hidden = el("run-progress").hidden = false;
      el("run-filter").textContent = `Exact SYNTHETIC run ${runId}`;
    }
    const connecting = epoch, value = await WaterGuardSession.connect();
    if (connecting !== epoch) return;
    session = value;
    el("signin").disabled = false;
    if (!session) { clear("Sign in to WaterGuard. Utility reader permission remains a separate check."); return; }
    const ticket = epoch, grants = await api("/api/utilities");
    if (ticket !== epoch || !session) return;
    const assigned = utilityNavigation.set(grants);
    if (!assigned) {
      el("signin").hidden = true; el("signout").hidden = false;
      el("status").textContent = "Utility-Sync is not assigned. Choose a granted utility above; no data fallback is used.";
      return;
    }
    el("signin").hidden = true; el("signout").hidden = false; el("refresh").disabled = false;
    el("status").textContent = "";
    if (activeView === "dashboard") await historyPanel.load();
    else await refresh();
  } catch (error) { clear(error.message); }
})();
