"use strict";
const SimulationData = (() => {
  const supported = {normal: "Normal operation: 3 plant + 3 health records",
    gap: "Missing plant readings: 3 health records only",
    concern: "Low chlorine: 3 plant + 3 health records; published chlorine minimum / 2"};
  const names = {normal: "Normal operation", gap: "Missing plant readings (health only)", concern: "Low chlorine"};
  const states = {"upload-accepted": "Upload accepted", "upload-outcome-unknown": "Submission outcome unknown",
    blocked: "Blocked", "not-evaluated": "Not evaluated", evaluated: "Evaluated", unavailable: "Unavailable"};
  function time(value) {
    return typeof value === "string" && Number.isFinite(Date.parse(value))
      ? new Intl.DateTimeFormat("en-GB", {dateStyle: "medium", timeStyle: "medium", timeZone: "UTC"}).format(new Date(value)) + " UTC"
      : "Not recorded";
  }
  function stage(value) {
    return value && typeof value.status === "string" && typeof value.reason === "string"
      ? `${states[value.status] || "Unrecognized saved status"}: ${value.reason}`
      : "Unavailable: no status receipt returned.";
  }
  function outcomes(value) {
    if (value?.status !== "evaluated") return "";
    if (!Array.isArray(value.evaluations) || !value.evaluations.length)
      return " No saved evaluation details returned.";
    return " " + value.evaluations.map(row => ({
      "no-concern": "No concern in the saved assessment",
      "potential-concern": "Potential concern",
      "insufficient-evidence": "Insufficient evidence",
    }[row.outcome] || "Unrecognized saved outcome") + " (" + time(row.completedAt) + ")").join("; ")
      + ". These are saved results, not a plant-safety or delivery confirmation.";
  }
  function create(document, api, basePath) {
    const el = name => document.getElementById("utility-" + name);
    const scenario = document.getElementById("scenario");
    let utility = "utility-demo-001";
    const path = () => `${basePath}/api/configuration/utilities/${utility}/synthetic-data`;
    let epoch = 0, connected = false, allowed = false, loaded = false, busy = false, uncertain = false;
    let latest = null, runs = [];
    let disconnectedReason = "", readError = "", submissionError = "", operation = "";
    function generationReason() {
      if (!connected) return disconnectedReason;
      if (!allowed) return "Your utility assignment does not include test-generate permission.";
      if (busy) return operation === "submit"
        ? "Submitting one real synthetic batch. Wait for its receipt; do not retry."
        : "Reading the saved run and results. No upload is being started.";
      if (!loaded) return readError ? `Saved-run read failed: ${readError} Use Show test result; no write was retried.`
        : "Saved-run checks must finish before generation is available.";
      if (uncertain) return "Latest submission outcome is unknown. Read the saved run; never retry the POST."
        + (submissionError ? " " + submissionError : "");
      if (!Object.hasOwn(supported, scenario.value)) return "This scenario is animation-only; utility generation is unsupported.";
      if (!el("confirm").checked) return "Check the authorization box below to enable one real synthetic batch.";
      return "Ready to submit one real synthetic batch. Server-side limits still apply.";
    }
    function buttons() {
      el("generate").disabled = !connected || !allowed || !loaded || busy || uncertain
        || !Object.hasOwn(supported, scenario.value) || !el("confirm").checked;
      el("read").disabled = !connected || busy;
      el("confirm").disabled = !connected || !allowed || !loaded || busy || uncertain
        || !Object.hasOwn(supported, scenario.value);
      el("run").disabled = !connected || busy || !runs.length;
      el("scenario").textContent = supported[scenario.value]
        || "Selected scenario is demonstration-only. No Azure generation is supported for it.";
      el("generate-reason").textContent = generationReason();
    }
    function receipt(value) {
      if (!value.run) { el("receipt").replaceChildren(); el("selection-state").textContent = ""; return; }
      const fields = [
        ["Scenario", names[value.run.scenario]], ["Selected run", value.run.runId],
        ["Submitted", time(value.run.submittedAt)],
        ["Submission", states[value.run.status] + (value.run.status === "upload-accepted"
          ? ". Acceptance is not ingestion verification." : ". Never retry this submission.")],
        ["Ingestion", value.ingestion
          ? `${value.ingestion.queryable} of ${value.ingestion.expected} exact records queryable. `
            + (value.ingestion.complete ? "Verified by this read; not an assessment."
              : "Not verified by this read; this does not prove the upload failed.")
          : "Unavailable: no ingestion verification receipt returned."],
        ["Assessment", stage(value.assessment) + outcomes(value.assessment)],
        ["Notifications", stage(value.notifications)],
      ];
      for (const [key, label, records] of [["portalEvidence", "Process evidence", "records"],
        ["portalSignals", "Signals", "concerns"]]) {
        const result = value[key];
        if (!result) continue;
        fields.push([label, result.status === "unavailable" ? `Unavailable: ${result.reason}`
          : `${result[records].length} ${key === "portalSignals" ? "persisted concerns" : "records"} citing this run returned.`
            + (result.visibility?.status ? ` Source status: ${result.visibility.status}.` : "")]);
        if (result.runAssessment)
          fields.push(["Persisted portal assessment", stage(result.runAssessment) + outcomes(result.runAssessment)]);
      }
      el("receipt").replaceChildren(...fields.flatMap(([label, text]) => {
        const term = document.createElement("dt"), description = document.createElement("dd");
        term.textContent = label; description.textContent = text; return [term, description];
      }));
      el("selection-state").textContent = value.run.runId !== latest
        ? `Viewing an older saved run. Latest saved run: ${latest}. Select it and Show test result to read its receipt.`
        : "Showing the latest saved run. This receipt is separate from the animation below.";
    }
    function show(value) {
      SyntheticData.validate(value, utility);
      if (value.runs) {
        runs = value.runs;
        latest = value.latestRunId;
      }
      if (value.run && !runs.some(run => run.runId === value.run.runId)) {
        runs.push(value.run); latest = value.run.runId;
      }
      const options = runs.map(run => {
        const option = document.createElement("option");
        option.value = run.runId;
        option.textContent = `${run.scenario} / ${run.runId} / ${run.status}`;
        return option;
      });
      el("run").replaceChildren(...options);
      el("run").value = value.run?.runId || "";
      loaded = true;
      uncertain = runs.at(-1)?.status === "upload-outcome-unknown";
      if (!uncertain) submissionError = "";
      receipt(value);
      el("result").textContent = JSON.stringify(value, null, 2);
      el("status").textContent = !value.run ? runs.length ? "No saved run selected. Choose a run and Show test result."
        : "No saved utility run. No upload started."
        : `${value.run.scenario} / ${value.run.runId}: ${value.run.status}. `
          + (uncertain ? "Latest submission outcome is unknown; new generation is held for inspection. Never replay."
            : value.ingestion?.complete ? "Exact records are queryable; this is not an assessment."
              : "Ingestion is not yet verified. Show test result checks the selected run.");
      for (const [name, view] of [["evidence", "process"], ["signals", "signals"]]) {
        el(name).hidden = !value.run;
        if (value.run) el(name).href = `${utility === "utility-sync" ? "/utilities/utility-sync/" : "/"
          }?runId=${encodeURIComponent(value.run.runId)}#${utility === "utility-sync" ? "signals" : view}`;
      }
    }
    function clear(message = "Sign in to WaterGuard; utility access and generation authority are checked separately.") {
      epoch++; connected = allowed = loaded = busy = uncertain = false; latest = null; runs = [];
      disconnectedReason = message; readError = submissionError = operation = "";
      el("confirm").checked = false; el("result").textContent = ""; el("run").replaceChildren();
      el("receipt").replaceChildren(); el("selection-state").textContent = "";
      el("evidence").hidden = el("signals").hidden = true;
      el("status").textContent = message; buttons();
    }
    async function read(portal = false) {
      if (!connected || busy) return;
      const ticket = epoch, selected = el("run").value;
      busy = true; operation = "read"; readError = ""; buttons();
      el("result").textContent = "";
      el("receipt").replaceChildren(); el("selection-state").textContent = "";
      el("status").textContent = "Reading saved run and exact ingestion evidence; no upload or assessment is started.";
      try {
        const value = await api(path() + (selected ? `?runId=${encodeURIComponent(selected)}` : ""));
        if (ticket !== epoch) return;
        if (selected && value.run?.runId !== selected) throw new Error("Saved result differs from the selected run.");
        show(value);
        if (portal && value.run) {
          const suffix = `?windowMinutes=60&runId=${encodeURIComponent(value.run.runId)}`;
          const results = await Promise.allSettled(["evidence", "signals"].map(async name => {
            const result = await api(`/api/utilities/${utility}/${name}${suffix}`);
            if (result.utilityId !== utility || result.syntheticRunId !== value.run.runId
                || !Array.isArray(result[name === "evidence" ? "records" : "concerns"]))
              throw new Error("Portal response differs from the selected utility/run.");
            return result;
          }));
          if (ticket !== epoch) return;
          const actual = Object.fromEntries(results.map((result, index) => [
            index ? "portalSignals" : "portalEvidence",
            result.status === "fulfilled" ? result.value
              : {status: "unavailable", reason: result.reason.message}]));
          el("result").textContent = JSON.stringify({...value, ...actual}, null, 2);
          receipt({...value, ...actual});
          el("status").textContent += " Portal reads require independent Evidence.Reader and utility grants. "
            + "Only persisted concerns citing this run appear in Signals; no row is promised for normal/gap runs or paused monitoring.";
        }
      } catch (error) {
        if (ticket === epoch) {
          loaded = false;
          readError = error.message;
          el("status").textContent = `${error.message} No write was retried. Read the saved run or request operator inspection.`;
        }
      } finally { if (ticket === epoch) { busy = false; buttons(); } }
    }
    scenario.addEventListener("change", () => { el("confirm").checked = false; buttons(); });
    el("confirm").addEventListener("change", buttons);
    el("run").addEventListener("change", () => {
      el("result").textContent = "";
      el("receipt").replaceChildren(); el("selection-state").textContent = "Selected receipt cleared. Show test result to read this run.";
      el("evidence").hidden = el("signals").hidden = true;
      el("status").textContent = "Selected saved run changed. Show test result to read it; old results were cleared.";
    });
    el("read").addEventListener("click", () => read(true));
    el("generate").addEventListener("click", async () => {
      if (el("generate").disabled) return;
      const ticket = epoch;
      const body = {runId: crypto.randomUUID(), previousRunId: latest, scenario: scenario.value, confirmed: true};
      busy = uncertain = true; operation = "submit"; submissionError = "";
      el("confirm").checked = false; el("result").textContent = ""; el("receipt").replaceChildren();
      el("selection-state").textContent = `New run ${body.runId}: awaiting the submission response.`; buttons();
      el("status").textContent = `Submitting ${body.scenario} / ${body.runId}. This cannot be cancelled or recalled.`;
      try {
        const value = await api(path(), body);
        if (ticket === epoch) {
          if (value.run?.runId !== body.runId || value.run?.scenario !== body.scenario)
            throw new Error("Response differs from the submitted run.");
          show(value);
        }
      } catch (error) {
        if (ticket === epoch) {
          submissionError = error.message;
          show({utilityId: utility, run: {runId: body.runId, scenario: body.scenario,
            status: "upload-outcome-unknown"}});
          el("status").textContent = `${error.message} Submission may have happened. Read this run; never retry the POST.`;
        }
      } finally { if (ticket === epoch) { busy = false; buttons(); } }
    });
    clear();
    return {clear, async connect(enabled, permissions, selected = "utility-demo-001") {
      clear();
      if (!["utility-demo-001", "utility-sync"].includes(selected)) {
        clear("Utility is outside the admitted synthetic scope."); return;
      }
      utility = selected;
      if (!enabled) { clear("Azure synthetic ingestion is disabled. No upload can be started; Play remains a browser demo."); return; }
      if (!permissions.includes("view")) { clear("No assigned lab utility view permission. Sign-in does not grant access."); return; }
      connected = true; allowed = permissions.includes("test-generate");
      await read();
    }};
  }
  return {create};
})();
if (typeof module !== "undefined") module.exports = SimulationData;
if (typeof document !== "undefined") (async () => {
  const basePath = window.location.pathname.replace(/\/simulation\/?$/, "");
  async function api(path, body) {
    const response = await fetch(path, WaterGuardSession.options({
      method: body ? "POST" : "GET", headers: body ? {"Content-Type": "application/json"} : {},
      body: body ? JSON.stringify(body) : undefined, cache: "no-store", redirect: "error",
      signal: AbortSignal.timeout(95000)}));
    const value = await response.json();
    if (!response.ok) throw new Error(value.error || `Private portal request failed (HTTP ${response.status}).`);
    return value;
  }
  const panel = SimulationData.create(document, api, basePath);
  let active = true;
  const signin = document.getElementById("utility-signin");
  signin.addEventListener("click", WaterGuardSession.signIn);
  window.addEventListener("waterguard-signed-out", () => { active = false; panel.clear(); signin.disabled = false; });
  window.addEventListener("waterguard-session-unavailable", () => {
    active = false; panel.clear("Session service unavailable. No write can be started."); signin.disabled = false;
  });
  try {
    const config = await api(basePath + "/admin-config");
    if (!active) return;
    if (config.authMode !== "server-session") {
      panel.clear("Shared WaterGuard sign-in is required for these controls. Play remains a browser demo."); return;
    }
    const session = await WaterGuardSession.connect();
    if (!active) return;
    signin.disabled = Boolean(session);
    if (!session) return;
    if (!config.syntheticDataEnabled) { await panel.connect(false, []); return; }
    const grants = await api(basePath + "/api/configuration/utilities");
    if (!active) return;
    const selection = document.getElementById("utility-selection");
    const available = grants.utilities.filter(item =>
      (config.syntheticUtilities || ["utility-demo-001"]).includes(item.utilityId));
    selection.replaceChildren(...available.map(item => {
      const option = document.createElement("option"); option.value = item.utilityId;
      option.textContent = item.displayName || item.utilityId; return option;
    }));
    const query = new URLSearchParams(window.location.search), requested = query.get("utilityId");
    if ([...query.keys()].some(key => key !== "utilityId") || query.getAll("utilityId").length > 1
        || query.has("utilityId") && !available.some(item => item.utilityId === requested)) {
      selection.value = ""; selection.disabled = true;
      throw new Error("Requested utility is not uniquely assigned and activated. No other utility was selected.");
    }
    selection.value = requested || available[0]?.utilityId || "";
    selection.disabled = !available.length;
    async function select() {
      const item = available.find(item => item.utilityId === selection.value);
      await panel.connect(Boolean(item), item?.permissions || [], item?.utilityId || "utility-demo-001");
    }
    selection.addEventListener("change", select);
    await select();
  } catch (error) { panel.clear(error.message + " No upload started or retried."); signin.disabled = false; }
})();
