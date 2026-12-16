/* External test controls; the canonical simulation does not import this file. */
(() => {
  "use strict";
  const scenario = document.getElementById("scenario");
  const generate = document.getElementById("generate");
  const status = document.getElementById("actual-status");
  const details = document.getElementById("actual-details");
  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  }
  const tabs = element("div");
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "Test result format");
  const readable = element("div");
  const raw = element("div");
  details.replaceWith(tabs, readable, raw);
  raw.append(details);
  const views = [
    {label: "Readable summary", id: "readable", panel: readable},
    {label: "Raw JSON", id: "raw", panel: raw}
  ];
  function selectView(index, focus = false) {
    views.forEach((view, position) => {
      const selected = index === position;
      view.button.setAttribute("aria-selected", String(selected));
      view.button.tabIndex = selected ? 0 : -1;
      view.button.classList.toggle("primary", selected);
      view.panel.hidden = !selected;
    });
    if (focus) views[index].button.focus();
  }
  views.forEach((view, index) => {
    const button = element("button", view.label);
    view.button = button;
    button.type = "button";
    button.id = `actual-${view.id}-tab`;
    button.setAttribute("role", "tab");
    button.setAttribute("aria-controls", `actual-${view.id}-panel`);
    view.panel.id = `actual-${view.id}-panel`;
    view.panel.setAttribute("role", "tabpanel");
    view.panel.setAttribute("aria-labelledby", button.id);
    view.panel.tabIndex = 0;
    button.addEventListener("click", () => selectView(index));
    button.addEventListener("keydown", event => {
      const next = {ArrowRight: (index + 1) % views.length, ArrowLeft: (index + views.length - 1) % views.length,
        Home: 0, End: views.length - 1}[event.key];
      if (next !== undefined) {
        event.preventDefault();
        selectView(next, true);
      }
    });
    tabs.append(button);
  });
  selectView(0);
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
    const assessment = run.assessment;
    const result = assessment?.result;
    const iq = assessment?.iq;
    const evaluation = assessment?.evaluation;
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
    const processRecords = new Set(observations.map(observation => observation.provenance?.recordId).filter(Boolean));
    const limits = iq?.configuration?.assets?.flatMap(asset => (asset.limits || []).map(limit =>
      `${labels[limit.tag] || limit.tag} (${asset.id}): ${limit.minimum} to ${limit.maximum} ${limit.unit}`)) || [];
    const known = value => value ?? "Not recorded";
    const yesNo = value => value === true ? "Yes" : value === false ? "No" : "Not recorded";
    const gaps = values => Array.isArray(values) ? (values.length ? values.map(value =>
      typeof value === "string" ? value : value.message || value.reason || "Detailed gap (see Raw JSON)").join("; ") :
      "none reported") : "not recorded";
    const terminal = ["completed", "failed-expectation", "failed"].includes(run.stage);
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
        `${run.scenario === "normal" ? "Normal operation" : known(run.scenario)}; ${stages[run.stage] || run.stage}. ` +
        `Expectation: ${terminal ? (run.passed === true ? "passed" : "not met") : "pending"}. Run ID: ${run.runId}`],
      ["Generated inputs", "Synthetic utility-format records prepared by the separate harness.",
        run.plan ? `${run.plan.records.length} records: ${[...counts].map(([kind, count]) => `${count} ${kinds[kind] || kind}`).join("; ")}. ` +
          `Utility: ${known(run.plan.utilityId)}. Stream: ${known(run.plan.stream)}.` : "Not generated yet."],
      ["Ingestion", "Records actually confirmed queryable in real Log Analytics, not merely submitted.",
        run.ingestion ? `${known(run.ingestion.queryable)} of ${known(run.ingestion.expected)} records queryable. ` +
          `Exact-record verification: ${run.ingestion.complete === true ? "complete" : "not complete"}.` : "Not verified."],
      ["Actual assessment", "The installed Monitoring assessor's returned decision.",
        result ? `${result.summary} Outcome: ${result.outcome}. Severity: ${known(result.severity)}. ` +
          `Agent version: ${known(assessment.agentVersion)}. Assessed at: ${utc(evaluation?.evaluatedAt)}.` :
          "No assessment result returned."],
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
        `Security assessment performed: ${yesNo(assessment?.securityAssessmentPerformed)}. ` +
          `Email sent: ${yesNo(assessment?.emailSent)}. Mode: ${known(assessment?.assessmentMode || run.scope)}.`]
    ];
    if (run.error) rows.push(["Failure", "The recorded service or test error; no automatic replay.",
      `${known(run.error.type)}: ${run.error.message}`]);
    readable.replaceChildren(
      element("p", "Synthetic input, real Azure ingestion and installed assessment. This receipt describes a recorded test, not current plant state."),
      table(["Section", "Meaning", "Data"], rows));
    if (run.events?.length) {
      const timeline = element("details");
      timeline.append(element("summary", "Observed progress timeline"),
        table(["Time (UTC)", "Checkpoint"], run.events.map(event => [utc(event.at), stages[event.stage] || event.stage])));
      readable.append(timeline);
    }
  }
  const token = document.getElementById("harness-token").value;
  const simulationButtons = ["play", "step", "reset", "review"].map(id => document.getElementById(id));
  let submitted = false;
  let recovered = false;
  const stages = {
    preflight: "Checking private lab and published configuration",
    "context-binding-verified": "Approved configuration binding verified",
    "upload-submitted": "Upload submitted; ingestion not yet verified",
    "awaiting-ingestion": "Waiting for records to become queryable",
    "ingestion-verified": "Exact generated records verified in Log Analytics",
    "assessment-submitted": "Actual IQ preparation and installed assessment running",
    completed: "Actual assessment completed",
    "failed-expectation": "Assessment completed; expected outcome not met",
    failed: "Test failed; inspect the error. No automatic replay."
  };
  function selection() {
    generate.disabled = submitted || scenario.value !== "normal";
  }
  function setNode(id, text, state) {
    const node = document.getElementById(id);
    node.classList.remove("active", "done", "error", "waiting");
    node.classList.add(state);
    node.querySelector("[data-node-status]").textContent = text;
  }
  function render(run) {
    status.textContent = (recovered ? "Existing run recovered; no new records submitted. " : "") +
      `${stages[run.stage] || run.stage} - run ${run.runId}` +
      (run.error ? `: ${run.error.message}` : "");
    details.textContent = JSON.stringify(run, null, 2);
    renderSummary(run);
    document.querySelector(".badge").textContent = "ACTUAL ACCELERATOR TEST / SYNTHETIC UTILITY INPUT";
    document.getElementById("run-status").textContent = run.stage;
    document.getElementById("step-title").textContent = stages[run.stage] || run.stage;
    document.getElementById("step-description").textContent =
      "Observed checkpoints only. No live security all-clear, scheduler test, email or equipment control.";
    document.getElementById("expected").textContent =
      "A cited no-concern process assessment within published limits. Native security coverage is not tested.";
    document.querySelector(".hint").hidden = true;
    const descriptions = document.getElementById("sources").querySelectorAll(".description");
    ["Plant snapshots + HMI health", "Native security not generated", "Real collector envelope"].forEach(
      (text, index) => { descriptions[index].textContent = text; });
    document.getElementById("record-count").textContent = run.ingestion?.queryable ?? 0;
    document.getElementById("case-count").textContent = "Not exercised";
    document.getElementById("tool-count").textContent = "Not traced";
    document.getElementById("notice-count").textContent = "Disabled";
    for (const id of ["case", "historical", "reader", "notice", "finding-node", "saved", "advisory", "human"]) {
      setNode(id, "Not exercised in this slice", "waiting");
    }
    setNode("sources", run.plan ? "Generated collector-format records" : "Checking readiness", run.plan ? "done" : "active");
    setNode("evidence", run.ingestion?.complete ? "Exact records queryable" : "Awaiting confirmation",
      run.ingestion?.complete ? "done" : "waiting");
    if (run.stage === "assessment-submitted") {
      setNode("iq", "Actual IQ + assessor running; no internal trace", "active");
      setNode("monitoring", "Awaiting actual assessment result", "waiting");
    }
    if (run.assessment) {
      setNode("iq", "Real IQ package returned", "done");
      setNode("monitoring", run.assessment.result.outcome, run.passed ? "done" : "error");
      setNode("validation", "Production result validation completed", "done");
      setNode("decision", run.assessment.result.outcome, run.passed ? "done" : "error");
      if (run.passed) setNode("normal", "Actual validated no-concern", "done");
      document.getElementById("finding").textContent = run.assessment.result.summary;
    }
    if (run.error) {
      if (!run.ingestion?.complete) setNode("evidence", "Ingestion not verified; run stopped", "error");
      setNode("monitoring", "Run failed - see receipt", "error");
    }
  }
  async function readRun() {
    const response = await fetch("/api/run", {headers: {"X-Harness-Token": token}});
    if (!response.ok) throw new Error(`Progress read failed: HTTP ${response.status}`);
    return response.json();
  }
  function follow(run) {
    if (!submitted) lockSimulation();
    render(run);
    if (!["completed", "failed-expectation", "failed"].includes(run.stage)) setTimeout(poll, 2000);
  }
  async function poll() {
    try {
      const run = await readRun();
      if (!run) throw new Error("Run receipt unavailable; do not regenerate automatically");
      follow(run);
    } catch (error) {
      status.textContent = error.message + ". Submission may still be running; do not regenerate.";
    }
  }
  function lockSimulation() {
    document.getElementById("reset").click();
    submitted = true;
    selection();
    scenario.disabled = true;
    document.getElementById("delivery-fault").disabled = true;
    document.getElementById("speed").disabled = true;
    simulationButtons.forEach(button => { button.disabled = true; });
  }
  document.getElementById("show-result").addEventListener("click", poll);
  generate.addEventListener("click", async () => {
    if (scenario.value !== "normal" || submitted) return;
    // Reset the local animation, then prevent it from replacing actual observed results.
    lockSimulation();
    status.textContent = "Checking for an existing test before submitting...";
    try {
      const existing = await readRun();
      if (existing) {
        recovered = true;
        follow(existing);
        return;
      }
      status.textContent = "Submitting explicit synthetic ingestion request...";
      const response = await fetch("/api/run", {
        method: "POST",
        headers: {"Content-Type": "application/json", "X-Harness-Token": token},
        body: JSON.stringify({scenario: "normal"})
      });
      if (response.status === 409) {
        recovered = true;
        await poll();
        return;
      }
      if (!response.ok) throw new Error(`Run submission failed: HTTP ${response.status}`);
      render(await response.json());
      await poll();
    } catch (error) {
      status.textContent = error.message + ". No automatic retry.";
    }
  });
  scenario.addEventListener("change", selection);
  scenario.value = "normal";
  scenario.dispatchEvent(new Event("change", {bubbles: true}));
  selection();
})();
