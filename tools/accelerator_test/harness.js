/* External test controls; the canonical simulation does not import this file. */
(() => {
  "use strict";
  const scenario = document.getElementById("scenario");
  const generate = document.getElementById("generate");
  const status = document.getElementById("actual-status");
  const details = document.getElementById("actual-details");
  const flowStatus = document.getElementById("actual-flow-status");
  const flowEdges = ["ingest", "context", "monitor", "validate", "decide", "case", "historical",
    "initial", "request", "response", "read", "finding", "save", "advice", "advice-return",
    "review", "update", "normal", "gap"];
  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  }
  const readable = element("div", undefined, "inset");
  const readableSection = element("details", undefined, "panel");
  const rawSection = element("details", undefined, "panel");
  readableSection.id = "actual-readable-panel";
  rawSection.id = "actual-raw-panel";
  details.replaceWith(readableSection, rawSection);
  const readableToggle = element("summary", "Readable summary", "inset");
  readableToggle.id = "actual-readable-toggle";
  readableSection.append(readableToggle, readable);
  const rawToggle = element("summary", "Raw JSON", "inset");
  rawToggle.id = "actual-raw-toggle";
  const rawContent = element("div", undefined, "inset");
  rawContent.append(details);
  rawSection.append(rawToggle, rawContent);
  readable.append(element("p", "Show a test result to read its meaning and recorded data."));

  function table(headers, rows) {
    const wrapper = element("div", undefined, "diagram");
    const grid = element("table", undefined, "panel");
    const head = element("thead");
    const heading = element("tr");
    headers.forEach(text => {
      const cell = element("th", text, "inset");
      cell.setAttribute("scope", "col");
      heading.append(cell);
    });
    head.append(heading);
    const body = element("tbody");
    rows.forEach(values => {
      const row = element("tr");
      values.forEach((text, index) => {
        const cell = element(index === 0 ? "th" : "td", text, "inset");
        if (index === 0) cell.setAttribute("scope", "row");
        row.append(cell);
      });
      body.append(row);
    });
    grid.append(head, body);
    wrapper.append(grid);
    return wrapper;
  }
  function utc(value) {
    if (!value) return "Not recorded";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toISOString().replace("T", " ").replace("Z", " UTC");
  }
  function renderSummary(run) {
    const block = readiness(run);
    const assessment = run.assessment;
    const result = assessment?.result;
    const iq = assessment?.iq;
    const evaluation = assessment?.evaluation;
    const context = assessment?.evidenceContext;
    const expectation = assessment?.expectation;
    const observations = [...(evaluation?.observations || [])].sort(
      (a, b) => String(a.observedAt).localeCompare(String(b.observedAt)));
    const labels = {TankLevelPct: "Tank level", ClResidual: "Chlorine residual", PumpState: "Pump"};
    const measurements = new Map();
    observations.forEach(observation => {
      const key = `${labels[observation.tag] || observation.tag} (${observation.assetId}, ${observation.unit})`;
      if (!measurements.has(key)) measurements.set(key, []);
      const value = observation.tag === "PumpState" && [0, 1].includes(observation.value)
        ? (observation.value === 1 ? "On (1)" : "Off (0)") : String(observation.value);
      measurements.get(key).push(value);
    });
    const counts = new Map();
    run.plan?.records?.forEach(record => counts.set(record.Kind, (counts.get(record.Kind) || 0) + 1));
    const kinds = {process: "plant snapshots", "hmi-health": "HMI collection-health records"};
    const healthFreshness = new Map();
    iq?.evidence?.health?.forEach(record => {
      const freshness = record.freshness ?? "not recorded";
      healthFreshness.set(freshness, (healthFreshness.get(freshness) || 0) + 1);
    });
    const processRecords = new Set(observations.map(observation => observation.provenance?.recordId).filter(Boolean));
    const limits = iq?.configuration?.assets?.flatMap(asset => (asset.limits || []).map(limit =>
      `${labels[limit.tag] || limit.tag} (${asset.id}): ${limit.minimum} to ${limit.maximum} ${limit.unit}`)) || [];
    const known = value => value ?? "Not recorded";
    const yesNo = value => value === true ? "Yes" : value === false ? "No" : "Not recorded";
    const gaps = values => Array.isArray(values) ? (values.length ? values.map(value =>
      typeof value === "string" ? value : value.code === "reading-missing" ?
        `Missing ${labels[value.tag] || value.tag} reading for ${value.assetId}` :
        value.source === "process" && value.code === "no-records-in-window" ?
          "No plant process records in the assessment window" :
          value.message || value.reason || value.code || "Detailed gap (see Raw JSON)").join("; ") :
      "none reported") : "not recorded";
    const finished = terminal(run);
    const before = assessment?.before;
    const after = assessment?.after;
    const keys = [...new Set([...Object.keys(before || {}), ...Object.keys(after || {})])];
    const unchanged = keys.length > 0 && keys.every(key => before?.[key] !== undefined && before[key] === after?.[key]);
    const limitations = [];
    if (iq?.configuration?.activeVersionVerified === false || iq?.context?.activeVersionVerified === false) {
      limitations.push("Published versions were read; active or historically effective plant versions are not independently verified.");
    }
    if (iq?.coverage?.some(source => source.completeHistoryVerified === false)) {
      limitations.push("Returned samples do not establish complete history for the assessment window.");
    }
    if (iq?.coverage?.some(source => source.truncated === true)) limitations.push("Some source results were truncated.");
    if (Object.values(iq?.evidence || {}).some(records => records.some(record => record.replayStatus === "unknown"))) {
      limitations.push("Evidence replay status is unknown.");
    }
    if (evaluation) limitations.push(`Assessment window: ${utc(evaluation.windowStart)} to ${utc(evaluation.windowEnd)}.`);
    const rows = [
      ["Run", "The recorded test and its expectation check, not overall utility safety.",
        `${run.scenario === "normal" ? "Normal operation" : run.scenario === "gap" ?
          "HMI health only; no new plant readings" : known(run.scenario)}; ${stageLabel(run)}. ` +
        `Expectation: ${block ? "not evaluated (readiness blocked)" :
          expectation?.status === "context-dependent" ? "context-dependent (existing plant readings present)" :
          finished ? (run.passed === true ? "passed" : "not met") : "pending"}. Run ID: ${run.runId}`],
      ["Generated inputs", "Synthetic utility-format records prepared by the separate harness.",
        run.plan ? `${run.plan.records.length} records: ${[...counts].map(([kind, count]) => `${count} ${kinds[kind] || kind}`).join("; ")}. ` +
          `Utility: ${known(run.plan.utilityId)}. Stream: ${known(run.plan.stream)}.` :
          block ? "No records generated; readiness blocked." : "Not generated yet."],
      ["Ingestion", "Records actually confirmed queryable in real Log Analytics, not merely submitted.",
        run.ingestion ? `${known(run.ingestion.queryable)} of ${known(run.ingestion.expected)} records queryable. ` +
          `Exact-record verification: ${run.ingestion.complete === true ? "complete" : "not complete"}.` :
          block ? "No upload attempted." : "Not verified."],
      ["Assessed evidence", "IQ includes existing records in its real read scope, not just this generated batch.",
        context ? `New batch: ${context.generatedProcessRecords} plant and ${context.generatedHealthRecords} health records. ` +
          `Existing returned context: ${context.existingProcessRecords} plant and ${context.existingHealthRecords} health records. ` +
          `Assessment context totals: ${context.assessedProcessRecords} plant and ${context.assessedHealthRecords} health records. ` +
          (healthFreshness.size ? `Health freshness: ${[...healthFreshness].map(([label, count]) => `${count} ${label}`).join("; ")}.` : "") :
          "No generated-versus-existing breakdown recorded; see IQ coverage when available."],
      ["Actual assessment", assessment?.modelInvocationPerformed === false ?
        "The installed assessor's production evidence gate returned this decision without calling the model." :
        "The installed Monitoring assessor's returned decision.",
        result ? `${result.summary} Outcome: ${result.outcome}. Severity: ${known(result.severity)}. ` +
          `Agent version: ${known(assessment.agentVersion)}. Assessed at: ${utc(evaluation?.evaluatedAt)}.` :
          block ? "Not run: blocked before generation." : "No assessment result returned."],
      ["Measurements", "Values from normalized assessment evidence, ordered by observation time; not current live readings.",
        observations.length ? `${observations.length} metric readings` +
          (processRecords.size ? ` from ${processRecords.size} source process snapshots. ` : ". ") +
          [...measurements].map(([label, values]) => `${label}: ${values.join(" -> ")}.`).join(" ") : "No assessed readings returned."],
      ["IQ and configuration", "Context and operating limits supplied to the assessment.",
        iq ? `Configuration version: ${known(iq.configuration?.version)}. Context version: ${known(iq.context?.version)}. ` +
          `Approval mode: ${iq.configuration?.approvalMode === "role-authorized-self-approval" ?
            "role-authorized self-approval (not independent review)" : known(iq.configuration?.approvalMode)}. ` +
          `Knowledge status: ${known(iq.knowledgeStatus)}. Operating limits: ${limits.length ? limits.join("; ") : "not recorded"}.` :
          "No IQ package returned."],
      ["Knowledge", "Reference documents available to the assessor; presence does not mean a procedure ran.",
        iq?.knowledge?.length ? iq.knowledge.map(item => {
          const doc = item.document || {};
          return `${known(doc.title || doc.id || doc.documentId)}; version ${known(doc.version)}; ` +
            `approval verified: ${yesNo(doc.approvalVerified)}.`;
        }).join(" ") : "No reference documents recorded."],
      ["Evidence references and gaps", "Citations support the returned answer; gaps describe missing evidence in its scope.",
        result ? `${Array.isArray(result.evidenceIds) ? result.evidenceIds.length : "Unrecorded"} cited readings. ` +
          `Result gaps: ${gaps(result.gaps)}. IQ gaps: ${gaps(iq?.gaps)}.` : "No assessment citations returned."],
      ["Integrity checks", "SHA-256 fingerprints compare checked persisted documents, not agent executions. Full hashes remain in Raw JSON.",
        keys.length ? (unchanged ? `All ${keys.length} checked document fingerprints match; checked state was unchanged.` :
          "Document fingerprints differ or a comparison is missing; inspect Raw JSON.") : "No before/after comparison returned."],
      ["Evidence limitations", "Uncertainty must not be interpreted as a safety or security all-clear.",
        limitations.join(" ") || "No detailed coverage verification returned."],
      ["Test boundaries", "This slice does not exercise scheduler/case workflows or equipment control.",
        `Security assessment performed: ${yesNo(block ? false : assessment?.securityAssessmentPerformed)}. ` +
          `Email sent: ${yesNo(block ? false : assessment?.emailSent)}. ` +
          `Model invocation performed: ${yesNo(block ? false : assessment?.modelInvocationPerformed)}. ` +
          `Mode: ${block ? "Readiness check only; no generation or assessment" :
            known(assessment?.assessmentMode || run.scope)}.`]
    ];
    if (expectation) rows.push(["Scenario expectation", "A scenario label does not override actual evidence or force an outcome.",
      `${expectation.status}. ${expectation.reason}`]);
    if (block) rows.push(["Historical readiness block", "This stopped attempt used the former empty-window restriction.",
      `${block.message} ${retryAdvice()}` +
      (block.legacy ? " Original receipt used the generic failed stage; Raw JSON is preserved unchanged." : "")]);
    if (run.error && !block) rows.push(["Failure", "The recorded service or test error; no automatic replay.",
      `${known(run.error.type)}: ${run.error.message}`]);
    readable.replaceChildren(
      element("p", block ? "Readiness stopped this attempt before data generation. No ingestion or assessment was performed." :
        "Synthetic input, real Azure ingestion and installed assessment. This receipt describes a recorded test, not current plant state."),
      table(["Section", "Meaning", "Data"], rows));
    if (run.events?.length) {
      const timeline = element("details");
      timeline.append(element("summary", "Observed progress timeline"),
        table(["Time (UTC)", "Checkpoint"], run.events.map(event => [utc(event.at),
          block && event.stage === "failed" ? stageLabel(run) : stages[event.stage] || event.stage])));
      readable.append(timeline);
    }
  }
  const token = document.getElementById("harness-token").value;
  const simulationButtons = ["play", "step", "reset", "review"].map(id => document.getElementById(id));
  const showResult = document.getElementById("show-result");
  let currentRun = null;
  let submitting = false;
  let uncertain = false;
  let simulationLocked = false;
  let awaitingNewRun = false;
  let previousRunId = null;
  let pollTimer = null;
  let readVersion = 0;
  const stages = {
    preflight: "Checking private lab and published configuration",
    "context-binding-verified": "Approved configuration binding verified",
    "upload-submitted": "Upload submitted; ingestion not yet verified",
    "awaiting-ingestion": "Waiting for records to become queryable",
    "ingestion-verified": "Exact generated records verified in Log Analytics",
    "assessment-submitted": "Actual IQ preparation and installed assessment running",
    completed: "Actual assessment completed",
    "failed-expectation": "Assessment completed; expected outcome not met",
    "blocked-readiness": "Historical attempt blocked by the former empty-window rule",
    failed: "Test failed; inspect the error. No automatic replay."
  };
  function readiness(run) {
    if (run.stage === "blocked-readiness") return run.readiness;
    if (run.stage === "failed" && !run.plan && !run.ingestion && !run.assessment &&
        run.error?.type === "RuntimeError" && [
          "Process assessment window already contains data; wait for it to leave the window before a new isolated run",
          "Health assessment window already contains data; wait for it to leave the window before a new isolated run"
        ].includes(run.error.message)) {
      return {legacy: true, message: run.error.message};
    }
    return null;
  }
  function retryAdvice() {
    return "The empty-window restriction has been removed; IQ may use existing history. " +
      "Generate test data starts a fresh attempt with normal scope and integrity checks. " +
      "Show test result only reads this historical receipt; no automatic replay.";
  }
  function stageLabel(run) {
    return readiness(run) ? stages["blocked-readiness"] : stages[run.stage] || run.stage;
  }
  function terminal(run) {
    return ["completed", "failed-expectation", "failed", "blocked-readiness"].includes(run.stage);
  }
  function selection() {
    const busy = submitting || uncertain || Boolean(currentRun && (!terminal(currentRun) || currentRun.interrupted));
    generate.disabled = busy || !["normal", "gap"].includes(scenario.value);
    scenario.disabled = busy;
    showResult.disabled = submitting;
  }
  function setNode(id, text, state) {
    const node = document.getElementById(id);
    node.classList.remove("active", "done", "error", "waiting", "skipped", "partial", "evidence-gap");
    node.classList.add(state);
    node.querySelector("[data-node-status]").textContent = text;
  }
  function resetPaths() {
    document.getElementById("map").classList.add("actual-flow");
    flowEdges.forEach(id => document.getElementById(`e-${id}`).classList.remove("visited"));
  }
  function visitPath(id) {
    document.getElementById(`e-${id}`).classList.add("visited");
  }
  function render(run) {
    const block = readiness(run);
    resetPaths();
    flowStatus.hidden = false;
    flowStatus.textContent = stageLabel(run);
    flowStatus.setAttribute("data-outcome", "pending");
    status.textContent = `Current ${block ? "test attempt" : "generated run"} ${run.runId}: ${stageLabel(run)}` +
      (block ? `. ${retryAdvice()}` : run.error ? `: ${run.error.message}` : "") +
      (run.interrupted ? ". Interrupted run; outcome unconfirmed. Verify the receipt; no automatic replay." : "");
    details.textContent = JSON.stringify(run, null, 2);
    renderSummary(run);
    document.querySelector(".badge").textContent = "ACTUAL ACCELERATOR TEST / SYNTHETIC UTILITY INPUT";
    document.getElementById("run-status").textContent = block ? "Readiness blocked; not assessed" : run.stage;
    document.getElementById("step-title").textContent = stageLabel(run);
    document.getElementById("step-description").textContent =
      "Observed checkpoints only. No live security all-clear, scheduler test, email or equipment control.";
    const progress = document.getElementById("progress");
    progress.max = 1;
    progress.value = terminal(run) ? 1 : 0;
    progress.setAttribute("aria-label", "Test attempt completion, not workflow coverage");
    const elapsed = Math.floor((Date.parse(run.events?.at(-1)?.at) - Date.parse(run.events?.[0]?.at)) / 1000);
    document.getElementById("clock").textContent = Number.isFinite(elapsed) && elapsed >= 0 ?
      `${String(Math.floor(elapsed / 60)).padStart(2, "0")}:${String(elapsed % 60).padStart(2, "0")}` : "Not recorded";
    document.getElementById("clock").setAttribute("title", "Elapsed time between recorded checkpoints");
    document.querySelector(".map-note").textContent =
      "Recorded test result. Green: completed steps. Amber: evidence limitations or the selected insufficient-evidence outcome. " +
      "Gray: not exercised or not selected. Highlighted arrows show the recorded route, not a live execution trace. No equipment control.";
    document.getElementById("expected").textContent =
      run.scenario === "gap" ?
        "Generate HMI health only. IQ may use existing plant readings. Return insufficient-evidence when required readings " +
          "are missing or unusable; the scenario does not force an outcome or a model call." :
        "Generate in-limit plant readings. The actual assessment may also use existing evidence. Native security coverage is not tested.";
    document.querySelector(".hint").hidden = true;
    const descriptions = document.getElementById("sources").querySelectorAll(".description");
    (block ? ["No test data generated", "Earlier evidence still in lookback", "Readiness check only"] :
      [run.scenario === "gap" ? "HMI health; history allowed" : "New plant + HMI health",
        "Native security not generated", "Real collector envelope"]).forEach(
      (text, index) => { descriptions[index].textContent = text; });
    document.getElementById("record-count").textContent = run.ingestion?.queryable ?? 0;
    document.getElementById("case-count").textContent = "Not exercised";
    document.getElementById("tool-count").textContent = "Not traced";
    document.getElementById("notice-count").textContent = "Disabled";
    document.getElementById("finding").textContent = "No assessment result for the current generated run yet.";
    document.getElementById("finding").setAttribute("data-outcome", "pending");
    for (const id of ["case", "historical", "reader", "notice", "finding-node", "saved", "advisory", "human"]) {
      setNode(id, "Not exercised in this slice", "skipped");
    }
    for (const id of ["iq", "monitoring", "validation", "decision", "normal", "gap"]) {
      setNode(id, "Awaiting current run assessment", "waiting");
    }
    setNode("sources", run.plan ? "Generated collector-format records" : "Checking readiness", run.plan ? "done" : "active");
    setNode("evidence", run.ingestion?.complete ? "Exact records queryable" : "Awaiting confirmation",
      run.ingestion?.complete ? "done" : "waiting");
    if (run.ingestion?.complete) visitPath("ingest");
    if (run.stage === "assessment-submitted") {
      setNode("iq", "Actual IQ + assessor running; no internal trace", "active");
      setNode("monitoring", "Awaiting actual assessment result", "waiting");
    }
    if (run.assessment) {
      const outcome = run.assessment.result.outcome;
      const gap = outcome === "insufficient-evidence";
      const state = gap ? "evidence-gap" : outcome === "no-concern" ? "done" : "error";
      const partial = run.assessment.iq?.status === "partial";
      setNode("iq", partial ? "Real IQ returned: partial context" : "Real IQ package returned", partial ? "partial" : "done");
      setNode("monitoring", outcome, state);
      setNode("validation", "Result validation completed", "done");
      setNode("decision", outcome, state);
      setNode("gap", "Not selected by actual assessment", "skipped");
      setNode("normal", "Not selected by actual assessment", "skipped");
      ["context", "monitor", "validate", "decide"].forEach(visitPath);
      if (gap) {
        setNode("gap", "Selected: insufficient evidence", state);
        visitPath("gap");
      } else if (outcome === "no-concern") {
        setNode("normal", "Actual validated no-concern", "done");
        visitPath("normal");
      }
      const completion = `Assessment complete: ${outcome.replaceAll("-", " ")}`;
      document.getElementById("step-title").textContent = completion;
      document.getElementById("run-status").textContent = run.stage === "failed-expectation" ?
        "Assessment complete; test expectation not met" : completion;
      flowStatus.textContent = completion + (gap ? ". Record evidence gap selected. Not a healthy verdict." : ".") +
        (run.assessment.modelInvocationPerformed === false ? " Evidence gate returned without a model call." : "") +
        " Case and notification workflows were not exercised." +
        (run.stage === "failed-expectation" ? " Test expectation was not met." : "");
      flowStatus.setAttribute("data-outcome", outcome);
      document.getElementById("finding").textContent = run.assessment.result.summary;
      document.getElementById("finding").setAttribute("data-outcome", outcome);
    }
    if (block) {
      setNode("sources", "Blocked: earlier evidence in lookback", "waiting");
      setNode("evidence", "No new records submitted", "waiting");
      for (const id of ["iq", "monitoring", "validation", "decision", "normal", "gap"]) {
        setNode(id, "Not run: blocked before generation", "skipped");
      }
      document.getElementById("tool-count").textContent = "Not run";
      document.getElementById("finding").textContent = "Not assessed. " + retryAdvice();
      document.getElementById("step-description").textContent =
        "Stopped at readiness: no generation, ingestion, IQ assessment or model call. " + retryAdvice();
    } else if (run.error) {
      if (!run.ingestion?.complete) setNode("evidence", "Ingestion not verified; run stopped", "error");
      setNode("monitoring", "Run failed - see receipt", "error");
    }
  }
  async function readRun() {
    const response = await fetch("/api/run", {headers: {"X-Harness-Token": token}});
    if (!response.ok) throw new Error(`Progress read failed: HTTP ${response.status}`);
    return response.json();
  }
  function stopPolling() {
    if (pollTimer !== null) clearTimeout(pollTimer);
    pollTimer = null;
  }
  function clearOutput(message) {
    resetPaths();
    flowStatus.hidden = false;
    flowStatus.textContent = message;
    flowStatus.setAttribute("data-outcome", "pending");
    document.getElementById("progress").value = 0;
    document.getElementById("clock").textContent = "Not recorded";
    details.textContent = "";
    readable.replaceChildren(element("p", message));
    status.textContent = message;
    document.getElementById("finding").textContent = message;
    document.getElementById("run-status").textContent = "Awaiting new run";
    document.getElementById("step-title").textContent = "Preparing a fresh test";
    document.getElementById("record-count").textContent = 0;
    for (const id of ["sources", "evidence", "iq", "monitoring", "validation", "decision", "normal", "gap"]) {
      setNode(id, "Awaiting new run", "waiting");
    }
  }
  function follow(run) {
    currentRun = run;
    uncertain = false;
    awaitingNewRun = false;
    lockSimulation();
    render(run);
    selection();
    stopPolling();
    if (!terminal(run) && !run.interrupted) {
      pollTimer = setTimeout(() => { pollTimer = null; poll(); }, 2000);
    }
  }
  async function poll() {
    if (submitting) return;
    stopPolling();
    const version = ++readVersion;
    try {
      const run = await readRun();
      if (version !== readVersion) return;
      if (awaitingNewRun && (!run || run.runId === previousRunId)) {
        status.textContent = "The new run is not confirmed yet. The previous run's result is not shown. No automatic retry.";
        return;
      }
      if (!run) {
        clearOutput("No generated run yet. Generate test data to create one; Show test result only reads its progress.");
        return;
      }
      follow(run);
    } catch (error) {
      if (version !== readVersion) return;
      status.textContent = error.message + ". Submission may still be running; do not regenerate.";
    }
  }
  function lockSimulation(reset = false) {
    if (!simulationLocked || reset) {
      const resetButton = document.getElementById("reset");
      resetButton.disabled = false;
      resetButton.click();
      simulationLocked = true;
    }
    scenario.disabled = true;
    document.getElementById("delivery-fault").disabled = true;
    document.getElementById("speed").disabled = true;
    simulationButtons.forEach(button => { button.disabled = true; });
  }
  showResult.addEventListener("click", poll);
  generate.addEventListener("click", async () => {
    if (generate.disabled || !["normal", "gap"].includes(scenario.value)) return;
    const selectedScenario = scenario.value;
    submitting = true;
    uncertain = false;
    awaitingNewRun = false;
    ++readVersion;
    stopPolling();
    lockSimulation(true);
    clearOutput("Preparing a fresh generated-data run; the previous result has been cleared.");
    selection();
    try {
      const existing = await readRun();
      if (existing && (!terminal(existing) || existing.interrupted)) {
        submitting = false;
        follow(existing);
        return;
      }
      previousRunId = existing?.runId ?? null;
      awaitingNewRun = true;
      status.textContent = "Submitting explicit synthetic ingestion request...";
      const response = await fetch("/api/run", {
        method: "POST",
        headers: {"Content-Type": "application/json", "X-Harness-Token": token},
        body: JSON.stringify({scenario: selectedScenario, previousRunId})
      });
      if (response.status === 409) {
        submitting = false;
        uncertain = true;
        selection();
        await poll();
        return;
      }
      if (!response.ok) throw new Error(`Run submission failed: HTTP ${response.status}`);
      const run = await response.json();
      if (!run || run.runId === previousRunId) throw new Error("A fresh run was not confirmed");
      submitting = false;
      follow(run);
      await poll();
    } catch (error) {
      submitting = false;
      uncertain = true;
      selection();
      status.textContent = error.message + ". No automatic retry.";
    }
  });
  scenario.addEventListener("change", () => {
    if (simulationLocked && currentRun) {
      lockSimulation();
      render(currentRun);
    }
    selection();
  });
  scenario.value = "normal";
  scenario.dispatchEvent(new Event("change", {bubbles: true}));
  selection();
})();
