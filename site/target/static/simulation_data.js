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
    const stagesOf = task => task?.followup?.stages || {};
    const el = name => document.getElementById("utility-" + name);
    const scenario = document.getElementById("scenario");
    let utility = "utility-demo-001";
    let managed = false, real = false, workflowEnabled = false, executionAllowed = false;
    let workflowUtility = "utility-demo-001";
    let timer = null, paused = false, polls = 0, terminal = true, pendingReview = false, interrupted = false, connection = null;
    const path = () => `${basePath}/api/configuration/utilities/${utility}/${real ? "synthetic-workflow" : "synthetic-data"}`;
    let epoch = 0, connected = false, allowed = false, loaded = false, busy = false, uncertain = false;
    let latest = null, runs = [];
    let disconnectedReason = "", readError = "", submissionError = "", operation = "";
    const modeTexts = [...(document.querySelectorAll?.(
      "#sources .description, #evidence .description, .map-note, #map-title, #map-description") || [])]
      .map(node => [node, node.textContent]);
    function clearReceipt(message = "") {
      el("result").textContent = "";
      el("receipt").replaceChildren();
      el("selection-state").textContent = message;
      el("evidence").hidden = el("signals").hidden = true;
      el("evidence").href = el("signals").href = "";
      if (real) paint({});
    }
    function pause() { clearTimeout(timer); timer = null; paused = true; }
    function observe() {
      clearTimeout(timer);
      if (real && (!terminal || pendingReview) && polls >= 180) {
        paused = true;
        el("status").textContent += " Observation budget ended. Server work is not cancelled; inspect the saved run.";
      }
      if (!real || paused || terminal && !pendingReview || readError || uncertain || !connected) return;
      timer = setTimeout(() => { polls++; read(true); }, 10000);
    }
    function paint(value) {
      if (!real || !document.querySelectorAll) return;
      const task = value.execution;
      const stages = task?.followup?.stages || {};
      const draft = task?.followup?.case?.followUp?.draft;
      const toolReads = stages.historical?.toolTrace?.filter(row => row.status === "completed").length;
      for (const node of document.querySelectorAll(".node")) {
        node.classList.remove("active", "done", "waiting", "error");
        const status = node.querySelector("[data-node-status]");
        if (status) status.textContent = value.run ? "Not executed by this test" : "Not read";
      }
      const marks = [
        ["sources", value.run ? "Actual synthetic upload " + value.run.status : "No run admitted", value.run?.status === "upload-accepted"],
        ["evidence", value.ingestion ? `${value.ingestion.queryable}/${value.ingestion.expected} exact records queryable` : "Awaiting exact ingestion", value.ingestion?.complete],
        ["iq", task?.status === "completed" ? "Included in saved task; no internal trace" : "No IQ preparation receipt", false],
        ["monitoring", task?.assessmentStatus || "Not assessed", task?.status === "completed"],
        ["validation", task?.status === "completed" ? "Saved outcome applied; details not traced"
          : "No saved application result", task?.status === "completed"],
        ["decision", task?.assessmentStatus || "No saved outcome", task?.status === "completed"],
        ["case", task?.cases?.length ? `${task.cases.length} linked persisted concern(s)` : "No linked case receipt", Boolean(task?.cases?.length)],
        ["notice", task?.notifications?.map(row => row.serviceStatus || row.status).join(", ") || "No new eligible outbox receipt", false],
        ["historical", stages.historical?.status || task?.followup?.status || "No historical receipt",
          stages.historical?.status === "completed"],
        ["reader", toolReads ? `${toolReads} actual scoped IQ read(s)` : "No saved IQ tool receipt", Boolean(toolReads)],
        ["finding-node", stages.historical?.result?.outcome || "No historical result",
          stages.historical?.status === "completed"],
        ["saved", draft ? "Immutable advisory draft saved" : "No saved advisory draft", Boolean(draft)],
        ["advisory", ["operatorCoach", "responseCoordinator", "exposureAssessment"].map(key =>
          `${key}: ${stages[key]?.status || "not recorded"}`).join("; "),
          ["operatorCoach", "responseCoordinator", "exposureAssessment"].every(key => stages[key]?.status === "completed")],
        ["human", task?.humanReview?.review ? `Actual human decision: ${task.humanReview.review.decision}`
          : task?.humanReview?.status || "No human review recorded", task?.humanReview?.status === "recorded"],
        ["normal", task?.assessmentStatus === "no-concern" ? "Actual no-concern outcome" : "Not selected", task?.assessmentStatus === "no-concern"],
        ["gap", task?.assessmentStatus === "insufficient-evidence" ? "Actual evidence-gap outcome" : "Not selected", task?.assessmentStatus === "insufficient-evidence"],
      ];
      for (const [id, text, done] of marks) {
        const node = document.getElementById(id);
        node?.classList.add(done ? "done" : "waiting");
        const label = node?.querySelector?.("[data-node-status]");
        if (label) label.textContent = text;
      }
      for (const [id, text] of [["record-count", value.ingestion?.queryable ?? "Not read"],
        ["case-count", task?.status === "completed" ? task.cases.length : "Not read"],
        ["tool-count", toolReads ?? (task?.status === "completed" ? "Not traced" : "Not read")],
        ["notice-count", !value.run ? "Not read" : task?.notifications?.length
          ? task.notifications.some(row => row.status === "unknown") ? "Service outcome unknown"
            : task.notifications.some(row => row.status === "failed" || ["Failed", "Canceled"].includes(row.serviceStatus))
              ? "Service failure recorded" : task.notifications.every(row => row.status === "queued-held")
                ? "Held; not submitted" : task.notifications.every(row => !row.attempts)
                  ? "Not submitted" : "Delivery unverified"
          : task?.status === "completed" ? "No eligible notice" : "Not evaluated"],
        ["finding", task?.assessment?.summary || "No saved assessment summary"],
        ["run-status", value.run?.runId || "Not read"], ["step-title", "Actual selected-run progression"],
        ["step-description", task?.error || task?.reason || "No task executed; inspect the readiness reason above"]]) {
        const node = document.getElementById(id);
        if (node) node.textContent = text;
      }
      const label = document.getElementById("notice-count")?.previousElementSibling;
      if (label) label.textContent = "Email delivery";
    }
    function generationReason() {
      if (real && interrupted) return "Selected execution was interrupted. Inspect the saved task; do not retry or assume cancellation.";
      if (managed && !real) return "Demo animation writes no data. Select Real utility test for the integrated workflow.";
      if (real && (!workflowEnabled || utility !== workflowUtility)) return "Targeted real workflow is not configured for this utility. No upload, assessment or email can start.";
      if (!connected) return disconnectedReason;
      if (!allowed) return "Your utility assignment does not include test-generate permission.";
      if (busy) return operation === "submit"
        ? "Submitting one real synthetic batch. Wait for its receipt; do not retry."
        : "Reading the saved run and results. No upload is being started.";
      if (!loaded) return readError ? `Saved-run read failed: ${readError} Use Show test result; no write was retried.`
        : "Saved-run checks must finish before generation is available.";
      if (real && !terminal) return "The selected real run is still active or held. Observe its receipt; do not start another run.";
      if (uncertain) return "Latest submission outcome is unknown. Read the saved run; never retry the POST."
        + (submissionError ? " " + submissionError : "");
      if (!Object.hasOwn(supported, scenario.value)) return "This scenario is animation-only; utility generation is unsupported.";
      if (real && !executionAllowed) return "Real execution requires Configuration.Administrator as well as utility ingestion permission.";
      if (real && !el("recipient").value.trim()) return "Enter the explicitly approved configured recipient before authorizing this run.";
      if (!el("confirm").checked) return "Check the authorization box below to enable one real synthetic batch.";
      return "Ready to submit one real synthetic batch. Server-side limits still apply.";
    }
    function buttons() {
      el("generate").disabled = !connected || !allowed || !loaded || busy || uncertain
        || !Object.hasOwn(supported, scenario.value) || !el("confirm").checked
        || managed && !real || real && (!workflowEnabled || utility !== workflowUtility
          || !executionAllowed || !terminal || interrupted || !el("recipient").value.trim());
      el("read").disabled = !connected || busy;
      el("confirm").disabled = !connected || !allowed || !loaded || busy || uncertain
        || !Object.hasOwn(supported, scenario.value)
        || real && (!workflowEnabled || utility !== workflowUtility || !executionAllowed || !terminal || interrupted);
      el("run").disabled = !connected || busy || !runs.length;
      el("scenario").textContent = (real ? "Scenario for next Start: " : "") + (supported[scenario.value]
        || "Selected scenario is demonstration-only. No Azure generation is supported for it.");
      el("generate-reason").textContent = generationReason();
    }
    function receipt(value) {
      if (!value.run) { el("receipt").replaceChildren(); el("selection-state").textContent = ""; return; }
      const fields = [
        [real ? "Saved run scenario" : "Scenario", names[value.run.scenario]], ["Selected run", value.run.runId],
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
      if (real) {
        const task = value.execution;
        fields.push(["Targeted assessment", task ? `${task.taskId || "Unavailable"}: ${task.assessmentStatus || task.status}. ${task.error || task.reason || ""}` : "No targeted task receipt"]);
        fields.push(["Linked cases", task?.cases?.map(row => `${row.id} (${row.creation})`).join("; ") || "No linked case receipt; none invented"]);
        fields.push(["Actual notifications", task?.notifications?.map(row =>
          `${row.messageId}: ${row.status}${row.serviceStatus ? " / service " + row.serviceStatus : ""}. ${row.reason}`).join("; ")
          || "No new eligible notification receipt; no notice is forced for normal/gap or reused cases"]);
        fields.push(["Historical/advisory", task?.followup ? `${task.followup.status}: ${task.followup.reason}` : "No continuation receipt"]);
        fields.push(["Saved full-pipeline stages", Object.entries(stagesOf(task)).map(([name, row]) =>
          `${name}: ${row.status}${row.agentVersion ? " / model version " + row.agentVersion : ""}`).join("; ")
          || "No saved full-pipeline stage yet"]);
        fields.push(["Human review", task?.humanReview ? `${task.humanReview.status}: ${task.humanReview.reason}` : "Not performed"]);
        if (task?.humanReview?.review)
          fields.push(["Actual human decision", `${task.humanReview.review.decision} / ${task.humanReview.review.actorId} / ${time(task.humanReview.review.reviewedAt)}`]);
        fields.push(["Actual timeline", task?.timeline?.map(row => `${row.stage}: ${time(row.at)}`).join("; ") || "No stage timestamps returned"]);
        fields.push(["Generated process inputs", task?.inputSummary?.map(row =>
          `${row.eventId}: ${row.assetId} / ${row.tag} ${row.value} ${row.unit} (${time(row.observedAt)})`).join("; ")
          || "No generated process input receipt; health-only runs may still assess other existing inputs"]);
      }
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
        term.textContent = label; description.textContent = text;
        if (label === "Linked cases" && value.execution?.cases.length && description.append) {
          description.textContent = "";
          for (const row of value.execution.cases) {
            const link = document.createElement("a");
            link.href = "/cases/?" + new URLSearchParams({utilityId: utility, source: "monitoring", caseId: row.id});
            link.textContent = `${row.id} (${row.creation})`;
            description.append(link, " ");
          }
        }
        return [term, description];
      }));
      el("selection-state").textContent = value.run.runId !== latest
        ? `Viewing an older saved run. Latest saved run: ${latest}. Select it and Show test result to read its receipt.`
        : real ? "Diagram follows this exact saved real run, not the demo animation."
          : "Showing the latest saved run. This receipt is separate from the animation below.";
      paint(value);
    }
    function show(value) {
      SyntheticData.validate(value, utility);
      if (real) {
        if (value.executionAuthority !== undefined) executionAllowed = value.executionAuthority === true;
        const task = value.execution;
        if (task?.taskId && (task.runId !== value.run?.runId || task.configurationVersion !== value.run?.configurationVersion
            || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(task.taskId)
            || !["waiting-ingestion", "running", "completed", "expired"].includes(task.status)
            || typeof task.terminal !== "boolean" || !Array.isArray(task.cases) || !Array.isArray(task.notifications)
            || task.cases.some(row => !["new", "existing"].includes(row.creation)
              || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(row.id))
            || task.notifications.some(row => !["queued-held", "not-configured", "pending", "sending",
              "submitted", "unknown", "failed", "delivered"].includes(row.status))))
          throw new Error("Targeted task differs from the selected run.");
        terminal = !value.run || task?.terminal === true || task?.status === "unavailable";
        pendingReview = task?.humanReview?.status === "pending";
        interrupted = task?.interrupted === true;
      }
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
      pause(); polls = 0; terminal = true; executionAllowed = false;
      epoch++; connected = allowed = loaded = busy = uncertain = false; latest = null; runs = [];
      disconnectedReason = message; readError = submissionError = operation = "";
      el("confirm").checked = false; el("run").replaceChildren(); clearReceipt();
      el("status").textContent = message; buttons();
    }
    async function read(portal = false) {
      if (!connected || busy) return;
      const ticket = epoch, selected = el("run").value;
      busy = true; operation = "read"; readError = ""; buttons();
      clearReceipt();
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
          if (results.some(result => result.status === "rejected")) pause();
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
      } finally { if (ticket === epoch) { busy = false; buttons(); observe(); } }
    }
    scenario.addEventListener("change", () => {
      pause(); el("confirm").checked = false;
      if (real) clearReceipt("Scenario for next Start changed. Show test result to read the selected saved run.");
      buttons();
    });
    el("confirm").addEventListener("change", buttons);
    el("run").addEventListener("change", () => {
      pause(); epoch++; busy = loaded = false; operation = ""; el("confirm").checked = false;
      clearReceipt("Selected receipt cleared. Show test result to read this run.");
      el("status").textContent = "Selected saved run changed. Show test result to read it; old results were cleared.";
      buttons();
    });
    el("read").addEventListener("click", () => { paused = false; polls = 0; return read(true); });
    el("generate").addEventListener("click", async () => {
      if (el("generate").disabled) return;
      const ticket = epoch;
      const body = {runId: crypto.randomUUID(), previousRunId: latest, scenario: scenario.value, confirmed: true};
      if (real) body.recipient = el("recipient").value.trim();
      busy = uncertain = true; operation = "submit"; submissionError = "";
      el("confirm").checked = false; clearReceipt();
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
      } finally { if (ticket === epoch) { busy = false; paused = false; polls = 0; buttons(); observe(); } }
    });
    clear();
    return {clear, pause, configureWorkflow(config) {
      managed = true; workflowEnabled = config.syntheticWorkflowEnabled === true;
      workflowUtility = config.syntheticWorkflowUtility || "utility-demo-001";
      const mode = el("mode");
      function change() {
        pause(); real = mode.value === "real";
        if (real && !Object.hasOwn(supported, scenario.value)) scenario.value = "normal";
        for (const option of scenario.options || [])
          option.disabled = real && !Object.hasOwn(supported, option.value);
        document.getElementById("reset")?.click?.();
        if (document.body) document.body.dataset.utilityMode = real ? "real" : "demo";
        for (const id of ["play", "step", "reset", "review", "delivery-fault", "speed", "packet"])
          document.getElementById(id).disabled = real;
        el("generate").textContent = "Start real utility test";
        el("recipient").value = "";
        if (!real) {
          const label = document.getElementById("notice-count")?.previousElementSibling;
          if (label) label.textContent = "Simulated notices delivered";
        }
        for (const [node, text] of modeTexts) node.textContent = text;
        if (real) {
          const descriptions = {
            sources: ["Synthetic plant process", "HMI-health telemetry", "No security input generated"],
            evidence: ["Private Log Analytics", "Exact plant / health EventIds", "Selected synthetic run only"],
          };
          for (const [id, values] of Object.entries(descriptions))
            [...(document.querySelectorAll?.(`#${id} .description`) || [])]
              .forEach((node, index) => { node.textContent = values[index]; });
          for (const node of document.querySelectorAll?.(".edge-label") || [])
            if (["Configured detection", "Same Monitoring step 4"].includes(node.textContent.trim()))
              node.classList.add("utility-native-lane-label");
          const title = document.getElementById("map-title"), description = document.getElementById("map-description");
          if (title) title.textContent = "Actual selected synthetic utility run";
          if (description) description.textContent = "Exact synthetic plant and HMI-health ingestion, saved Monitoring outcome and case, eligible initial notification, actual historical/advisory stages and final notice. Human review is an independent manual action.";
        }
        const note = document.querySelector?.(".map-note");
        if (real && note) note.textContent = "Actual full-accelerator receipts only. Generated inputs are plant/HMI-health, not security detections. Historical and advisory stages use the configured fresh-case pipeline; a person reviews the saved draft in Cases. Nothing approves equipment action.";
        if (el("flow-heading")) el("flow-heading").textContent = real
          ? "Actual selected-run workflow" : "Browser-only simulation";
        const pending = connection ? thisPanel.connect(...connection) : undefined;
        if (real) paint({});
        return pending;
      }
      const thisPanel = this;
      mode.addEventListener("change", change);
      el("recipient").addEventListener("input", () => { el("confirm").checked = false; buttons(); });
      el("pause").addEventListener("click", () => { pause(); el("status").textContent = "Observation paused; server work and irreversible actions are not cancelled."; });
      change();
    }, async connect(enabled, permissions, selected = "utility-demo-001") {
      connection = [enabled, permissions, selected];
      clear();
      if (!["utility-demo-001", "utility-sync"].includes(selected)) {
        clear("Utility is outside the admitted synthetic scope."); return;
      }
      utility = selected;
      if (!enabled) { clear("Azure synthetic ingestion is disabled. No upload can be started; Play remains a browser demo."); return; }
      if (!permissions.includes("view")) { clear("No assigned lab utility view permission. Sign-in does not grant access."); return; }
      connected = true; allowed = permissions.includes("test-generate");
      if (managed && !real || real && (!workflowEnabled || utility !== workflowUtility)) { buttons(); return; }
      paused = false;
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
    panel.configureWorkflow(config);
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
  window.addEventListener("pagehide", panel.pause);
})();
