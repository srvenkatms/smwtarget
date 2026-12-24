/* External test controls; the canonical simulation does not import this file. */
(() => {
  "use strict";
  const scenario = document.getElementById("scenario");
  const generate = document.getElementById("generate");
  const status = document.getElementById("actual-status");
  const details = document.getElementById("actual-details");
  const flowStatus = document.getElementById("actual-flow-status");
  const confirmDelivery = document.getElementById("confirm-delivery");
  const hmiEnabled = document.getElementById("hmi-receipts-enabled").value === "true";
  const sentinelEnabled = document.getElementById("sentinel-test-enabled")?.value === "true";
  const sentinelExecutionEnabled = document.getElementById("sentinel-execution-enabled")?.value === "true";
  const sentinelGenerationEnabled = document.getElementById("sentinel-generation-enabled")?.value === "true";
  const admittedScenarios = ["normal", "gap"];
  if (sentinelGenerationEnabled) admittedScenarios.push("sentinel");
  if (document.getElementById("workflow-test-enabled").value === "true") admittedScenarios.push("concern");
  const flowEdges = ["ingest", "context", "monitor", "validate", "decide", "case", "historical",
    "initial", "request", "response", "read", "finding", "save", "advice", "advice-return",
    "review", "update", "normal", "gap", "sentinel-detect", "sentinel-intake", "sentinel-monitor"];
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
    const workflow = assessment?.workflow;
    const continuation = run.followup;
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
          "HMI health only; no new plant readings" : run.scenario === "concern" ?
          "Low chlorine; real case and one test email" : known(run.scenario)}; ${stageLabel(run)}. ` +
        `Expectation: ${block ? "not evaluated (readiness blocked)" :
          run.stage === "awaiting-recipient-confirmation" ? "pending recipient confirmation" :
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
          (assessment.assessmentInterface === "microsoft-decision-v1" ?
            `Decision deployment: ${known(assessment.modelDeployment)}. Policy SHA-256: ${known(assessment.policySha256)}. ` :
            `Agent version: ${known(assessment.agentVersion)}. `) +
          `Assessed at: ${utc(evaluation?.evaluatedAt)}.` :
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
          workflow && assessment.protectedRecordsUnchanged === true ?
            "Protected configuration and other workflow fingerprints match. The Monitoring workflow changed: see its recorded task/case/outbox." :
          "Document fingerprints differ or a comparison is missing; inspect Raw JSON.") : "No before/after comparison returned."],
      ["Evidence limitations", "Uncertainty must not be interpreted as a safety or security all-clear.",
        limitations.join(" ") || "No detailed coverage verification returned."],
      ["Test boundaries", workflow ?
        continuation ? "Original Monitoring run plus a separately recorded existing-case continuation. Workers and equipment control remain off." :
        "One manually invoked Monitoring workflow; background workers, historical/advisory stages and equipment control remain off." :
        "This slice does not exercise scheduler/case workflows or equipment control.",
        `Security assessment performed: ${yesNo(block ? false : assessment?.securityAssessmentPerformed)}. ` +
          `Email submitted to service: ${yesNo(block ? false : assessment?.emailSent)}. ` +
          `Model invocation performed: ${yesNo(block ? false : assessment?.modelInvocationPerformed)}. ` +
          `Mode: ${block ? "Readiness check only; no generation or assessment" :
            known(assessment?.assessmentMode || run.scope)}.`]
    ];
    if (workflow) {
      rows.push(
        ["Case workflow", "Actual persisted case, not a browser-only illustration or confirmed incident.",
          `Task: ${known(workflow.taskId)}; status: ${known(workflow.tickStatus)}. ` +
          `${workflow.cases.length} case(s): ${workflow.cases.map(item =>
            `${item.id}, ${item.assetId}/${item.tag}, ${item.condition}, incident: ${item.incidentStatus}`).join("; ") || "none saved"}.`],
        ["Notification", "Durable outbox and actual email service result; submission is not recipient delivery.",
          workflow.notifications.map(item => `${item.messageId}; attempts: ${item.attempts}; status: ${item.status}; ` +
            `service operation: ${known(item.operationId)}; service status: ${known(item.serviceStatus)}`).join("; ") ||
            "No notification saved or submitted."],
        ["Recipient receipt", "Operator-reported inbox receipt is recorded separately from service telemetry.",
          workflow.recipientConfirmation ?
            `Received, reported by the operator at ${utc(workflow.recipientConfirmation.at)}. Not independently verified delivery telemetry.` :
            "Not confirmed. Check the email matching the displayed case ID before confirming receipt. No automatic resend."]);
      if (workflow.error) rows.push(["Workflow test failure", "Persisted results remain visible; no automatic replay.",
        workflow.error]);
    }
    if (continuation) {
      const saved = continuation.projection?.followUp;
      if (saved?.recovery) {
        const prior = saved.recovery.originalAttempt?.stages?.historical;
        rows.push(["Recovery audit", "The rejected prior attempt is retained; recovery authorization is not approval of findings.",
          `Prior historical responses: ${prior?.modelCallTrace?.filter(item => item.status === "returned").length ?? "not recorded"}; ` +
          `prior IQ reads: ${prior?.toolTrace?.length ?? "not recorded"}. The current attempt is reported separately below.`]);
      }
      for (const call of continuation.calls || []) {
        const stage = saved?.stages?.[call.stage];
        rows.push([call.stage, call.verifiedInvocation ? "Actual pinned agent invocation and validated result recorded." :
          call.agentCalled ? "Actual pinned agent called; no validated completion." : "Actual invocation not verified.",
          `${known(call.agentName)} v${known(call.agentVersion)}; response: ${known(call.responseId)}; ` +
          `model calls: ${known(call.actualModelCalls)}; IQ reads: ${known(call.iqReadCount)}. ` +
          `Outcome: ${known(stage?.result?.outcome)}. ${stage?.result?.summary || stage?.reason || ""}`]);
      }
      rows.push(
        ["Step-10 notice", "Assessment ready for human review, never a resolution or approved operating instruction.",
          saved?.notification ? `Outbox: ${saved.notification.status}; attempts: ${saved.notification.attempts}; ` +
            `service: ${known(saved.notification.serviceStatus)}. Inbox arrival is not independently verified.` :
            "No assessment-ready notice recorded."],
        ["Step-11 human review", "Only the native signed-in application can record the bound human decision.",
          saved?.review ? `Decision: ${saved.review.decision}. No equipment action, verified recovery or case closure follows automatically.` :
            "Awaiting human review. Neither agent completion nor email submission is approval."]);
    }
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
    const events = [...(run.events || []), ...(workflow?.events || [])].sort((a, b) => String(a.at).localeCompare(String(b.at)));
    if (events.length) {
      const timeline = element("details");
      timeline.append(element("summary", "Observed progress timeline"),
        table(["Time (UTC)", "Checkpoint"], events.map(event => [utc(event.at),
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
    "awaiting-recipient-confirmation": "Case saved; email service succeeded; inbox receipt not confirmed",
    "workflow-recorded": "Actual Monitoring task/case/outbox state read back",
    "email-submission-recorded": "Actual email submission result recorded",
    "email-status-recorded": "Actual email operation status read back",
    "recipient-confirmed": "Operator reported receipt of the matching case email",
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
    if (run.mode === "actual-azure-monitoring") {
      return ["monitoring-passed", "failed"].includes(run.stage);
    }
    if (run.scenario === "sentinel") return run.mode !== "actual-azure-intake" ||
      ["intake-passed", "failed", "blocked-private-connectivity"].includes(run.status);
    return ["completed", "failed-expectation", "failed", "held", "blocked-readiness", "awaiting-recipient-confirmation"].includes(run.stage);
  }
  function selection() {
    const busy = submitting || uncertain || Boolean(currentRun && (!terminal(currentRun) || currentRun.interrupted));
    const receiptPending = currentRun?.stage === "awaiting-recipient-confirmation";
    generate.disabled = busy || receiptPending || !admittedScenarios.includes(scenario.value);
    generate.textContent = scenario.value === "sentinel" && !sentinelGenerationEnabled ? (sentinelExecutionEnabled ?
      "Native Sentinel intake - read-only progress" : "Sentinel execution not wired - preparation only") :
      scenario.value === "hmi" ? "HMI data already generated - observing only" : "Generate test data";
    showResult.textContent = scenario.value === "sentinel" ? (sentinelExecutionEnabled ?
      "Refresh actual Sentinel progress" : "Show Sentinel preparation") :
      scenario.value === "hmi" ? "Refresh actual HMI progress" : "Show test result";
    scenario.disabled = busy || receiptPending;
    showResult.disabled = submitting || scenario.value === "sentinel-design";
    confirmDelivery.disabled = busy;
    if (scenario.value === "sentinel") simulationButtons.forEach(button => { button.disabled = true; });
  }
  function setNode(id, text, state) {
    const node = document.getElementById(id);
    node.classList.remove("active", "done", "error", "waiting", "skipped", "partial", "evidence-gap");
    node.classList.add(state);
    node.querySelector("[data-node-status]").textContent = text;
  }
  const sentinelNodes = ["sources", "evidence", "detection", "incident", "automation", "playbook",
    "job", "notice", "queue", "worker", "context", "blob", "index", "ack", "human"];
  const sentinelEdges = ["ingest", "detect", "incident", "automate", "playbook", "start",
    "mail", "queue", "worker", "join", "blob", "index", "ack", "review"];
  function resetPaths(sentinel = false) {
    document.getElementById("map").toggleAttribute("hidden", sentinel);
    document.getElementById("sentinel-map").toggleAttribute("hidden", !sentinel);
    document.getElementById("map").classList.add("actual-flow");
    document.getElementById("sentinel-map").classList.add("actual-flow");
    flowEdges.forEach(id => document.getElementById(`e-${id}`).classList.remove("visited"));
    sentinelEdges.forEach(id => document.getElementById(`s-e-${id}`).classList.remove("visited"));
    sentinelNodes.forEach(id => setNode(`s-${id}`, "Not independently verified", "waiting"));
    for (const id of ["native-detection", "native-intake"]) setNode(id, "Not verified in this run", "waiting");
  }
  function visitPath(id) {
    document.getElementById(`e-${id}`).classList.add("visited");
  }
  function renderInspector(run) {
    if (run.scenario === "sentinel") {
      document.getElementById("inspector").textContent = JSON.stringify(run, null, 2);
      return;
    }
    if (run.scenario === "hmi") {
      const packets = {records: {synthetic: true, runId: run.runId, records: run.plan.records},
        knowledge: run.procedure, assessment: {caseId: run.caseId, steps: run.steps, calls: run.calls},
        continuation: run.steps,
        tool: {agentInitiatedToolCalls: 0, note: "The application prepares the HMI history packet; no agent tool calls are claimed."}};
      document.getElementById("inspector").textContent =
        JSON.stringify(packets[document.getElementById("packet").value || "records"], null, 2);
      return;
    }
    const packets = {
      records: {synthetic: true, runId: run.runId, records: run.plan?.records || []},
      knowledge: run.assessment?.iq?.knowledge || {state: "No assessed knowledge recorded"},
      assessment: {result: run.assessment?.result || null, workflow: run.assessment?.workflow || null},
      continuation: run.followup || null,
      tool: {state: "Tool-call execution trace not collected; this is the returned IQ package",
        iq: run.assessment?.iq || null}
    };
    document.getElementById("inspector").textContent =
      JSON.stringify(packets[document.getElementById("packet").value || "records"], null, 2);
  }
  function renderFollowup(run) {
    const verified = run.followup, projection = verified?.projection, saved = projection?.followUp;
    if (!saved) return;
    const calls = verified.calls || [];
    const historical = calls.find(call => call.stage === "historical");
    const finding = saved.stages?.historical?.result;
    if (historical?.verifiedInvocation || historical?.agentCalled) {
      const partial = !historical.verifiedInvocation || finding?.outcome === "insufficient-evidence";
      setNode("historical", `${historical.agentName} v${historical.agentVersion}: actually called` +
        (historical.verifiedInvocation ? "" : "; result held"),
        partial ? "evidence-gap" : "done");
      setNode("reader", `${historical.iqReadCount} actual bounded IQ read(s)`,
        historical.iqReadCount > 0 ? "done" : "error");
      setNode("finding-node", finding?.outcome || "No validated finding; inspect held response trace",
        partial ? "evidence-gap" : "done");
      ["historical", "request", "response", "read"].forEach(visitPath);
      if (historical.verifiedInvocation) visitPath("finding");
      document.getElementById("finding").textContent = finding?.summary ||
        `Historical agent was called, but its result was held: ${historical.error || saved.error || "inspect saved trace"}.`;
      document.getElementById("finding").setAttribute("data-outcome", finding?.outcome || "pending");
    }
    const advisory = calls.filter(call => ["operatorCoach", "responseCoordinator", "exposureAssessment"].includes(call.stage));
    const invoked = advisory.filter(call => call.verifiedInvocation).length;
    const called = advisory.filter(call => call.agentCalled || call.verifiedInvocation).length;
    setNode("advisory", `${called}/3 advisory agents actually called; ${invoked}/3 validated; inspect individual outcomes`,
      invoked === 3 ? "partial" : "waiting");
    if (invoked === 3) ["advice", "advice-return"].forEach(visitPath);
    if (/^[a-f0-9]{64}$/.test(saved.findingsSha256 || "")) {
      setNode("saved", "Validated update persisted; advisory, not resolution", "partial");
      visitPath("save");
    } else {
      setNode("saved", "No validated update or assessment-ready outbox saved", "waiting");
    }
    const notice = saved.notification;
    if (notice) {
      setNode("notice", `Step 7: original receipt retained. Step 10: ${notice.status}; arrival unverified`, "partial");
      if (notice.attempts === 1 && notice.status === "submitted") visitPath("update");
      document.getElementById("notifications").append(element("li",
        `Assessment-ready notice: message ${notice.messageId}; attempts ${notice.attempts}; outbox ${notice.status}. ` +
        `Email service ${notice.serviceStatus || "not confirmed"}. Arrival unverified; not a resolution.`));
      document.getElementById("no-notifications").hidden = true;
      document.getElementById("notice-count").textContent =
        run.assessment?.workflow?.recipientDelivery === "operator-confirmed"
          ? "1 operator-reported; follow-up unverified" : "Unverified";
    }
    const review = saved.review, held = projection.status.startsWith("held");
    setNode("human", review ? `Human decision saved: ${review.decision}; case not automatically closed` :
      held ? "Held before completed assessment review" : "Awaiting authenticated human review",
      review ? "partial" : "waiting");
    if (review) visitPath("review");
    document.getElementById("step-title").textContent = `Existing-case continuation: ${projection.status}`;
    document.getElementById("run-status").textContent = held ? "Continuation held; remaining agents not completed" :
      review ? "Human decision recorded; no automatic resolution" :
      "Assessment saved; human review pending";
    status.textContent = `Original run ${run.runId} is preserved. Existing-case continuation: ${projection.status}. ` +
      (held ? "No automatic retry, follow-up notification or human decision." :
        review ? "Human decision recorded; equipment action, recovery and resolution remain separate." :
        "Human review is still required; an email or agent response is not approval.");
    document.getElementById("step-description").textContent =
      "Actual saved continuation invocations and IQ calls are shown separately from the original Monitoring run. " +
      "Both background workers remain paused; there is no equipment action or automatic resolution.";
    document.getElementById("tool-count").textContent =
      `${calls.reduce((total, call) => total + (Number.isSafeInteger(call.iqReadCount) ? call.iqReadCount : 0), 0)} follow-up; initial not traced`;
    flowStatus.textContent += verified.allContinuationAgentsInvoked
      ? " All four continuation agents actually ran. Findings remain advisory; human review is separate."
      : " Not all continuation agent calls are verified; inspect their saved states.";
  }
  function renderHmi(run) {
    resetPaths();
    const steps = new Map(run.steps.map(step => [step.id, step]));
    const completed = id => steps.get(id)?.status === "completed";
    const historical = steps.get("historical");
    const held = run.steps.find(step => step.status === "held");
    const models = ["monitoring", "coach", "historical", "responseCoordination", "exposureAssessment"];
    const processed = ["cybersecurity-initial", "utility-impact-final"].filter(completed).length;
    const validated = models.filter(completed).length;
    const headline = run.passed ? "Synthetic HMI chain completed: five validated agents and two processed test emails" :
      held ? `Synthetic HMI test held at ${held.name}: ${held.summary}` :
      `Synthetic HMI test in progress: ${validated}/5 agents validated`;
    flowStatus.hidden = false;
    flowStatus.textContent = headline;
    flowStatus.setAttribute("data-outcome", historical?.outcome || "pending");
    status.textContent = `Saved actual run ${run.runId}; case ${run.caseId || "not admitted yet"}. ` +
      `Last native read: ${utc(run.observedAt)}. Auto-refresh reads receipts only; it never repeats a model, upload or email.`;
    details.textContent = JSON.stringify(run, null, 2);
    const inputDescription = run.plantContext ?
      `Five synthetic failed-login audit inputs, ${run.plantContext.processRecords} plant snapshots and ` +
      `${run.plantContext.healthRecords} health records across 15 minutes. ` :
      "Five synthetic audit inputs. ";
    readable.replaceChildren(element("p",
      inputDescription + "Real Azure ingestion and actual pinned agents. No HMI login requests or equipment actions. " +
      "This view observes the administrator's bounded run; the data is already generated, not generated again by refresh."),
    table(["Step", "Actual saved state", "Evidence"], run.steps.map(step => [
      step.name, step.status + (step.outcome ? `: ${step.outcome}` : ""),
      `${step.summary || ""}${step.agentVersion ? ` Agent version: ${step.agentVersion}.` : ""}` +
        `${step.responseId ? ` Response: ${step.responseId}.` : ""}`])));
    renderInspector(run);
    document.querySelector(".badge").textContent = run.plantContext ?
      "ACTUAL HMI TEST / SYNTHETIC PLANT + AUDIT INPUTS / READ-ONLY PROGRESS" :
      "ACTUAL HMI TEST / SYNTHETIC AUDIT INPUT / READ-ONLY PROGRESS";
    document.getElementById("record-count").textContent = run.ingestion.queryable;
    document.getElementById("case-count").textContent = run.caseId ? "1" : "0";
    document.getElementById("tool-count").textContent = "0 agent-initiated";
    document.getElementById("notice-label").textContent = "ACS-processed test emails";
    document.getElementById("notice-count").textContent = `${processed}/2; inbox unverified`;
    document.getElementById("run-status").textContent = held ? "Held; no automatic replay" :
      run.passed ? "Completed; advisory findings only" : "Actual run in progress";
    document.getElementById("step-title").textContent = headline;
    document.getElementById("step-description").textContent =
      "Observed receipt-backed stages, not Play simulation. Missing history stays missing. " +
      "No recipient acknowledgement, human approval, physical procedure or automatic resolution is claimed.";
    document.getElementById("expected").textContent =
      inputDescription + "Five real validated agents, initial and final labelled test emails. " +
      "Plant-impact findings require before/during/after process citations; missing history must remain insufficient-evidence.";
    document.getElementById("finding").textContent = held?.summary || historical?.summary ||
      "Awaiting a validated Historical result; no final plant-impact verdict is claimed.";
    document.getElementById("finding").setAttribute("data-outcome", historical?.outcome || "pending");
    document.getElementById("progress").max = run.steps.length;
    document.getElementById("progress").value = run.steps.filter(step => step.status === "completed").length;
    document.getElementById("progress").setAttribute("aria-label", "Completed actual HMI test checkpoints");
    document.getElementById("clock").textContent = utc(run.observedAt);
    document.getElementById("timeline").replaceChildren(...run.steps.map(step =>
      element("li", `${step.name}: ${step.status}. ${step.summary ||
        (step.status === "completed" ? "Validated native result persisted." : "Native stage is not completed.")}`)));
    document.getElementById("review").hidden = true;
    document.querySelector(".hint").hidden = true;
    document.querySelector(".map-note").textContent =
      "Receipt-backed progress. Green: validated and saved, not an all-clear. Amber: concerns, gaps or pending. Red: held. " +
      "HTTP request rejection is not a completed model invocation. Refresh never submits test data.";
    ["sources", "evidence", "iq", "monitoring", "validation", "decision", "case", "historical",
      "reader", "notice", "finding-node", "saved", "advisory", "human", "normal", "gap"].forEach(
      id => setNode(id, "Not completed", "waiting"));
    setNode("sources", run.plantContext ?
      `5 audit + ${run.plantContext.processRecords} plant + ${run.plantContext.healthRecords} health` :
      "5 synthetic failed-login audit rows", "done");
    setNode("evidence", completed("ingestion") ? `${run.ingestion.queryable} exact Azure rows verified` : "Awaiting ingestion",
      completed("ingestion") ? "done" : "waiting");
    if (completed("ingestion")) visitPath("ingest");
    if (completed("monitoring")) {
      ["context", "monitor", "validate", "decide"].forEach(visitPath);
      setNode("iq", "Actual approved context + procedure", "done");
      setNode("monitoring", steps.get("monitoring").outcome, "done");
      setNode("validation", "Monitoring result validated", "done");
      setNode("decision", "Potential concern; not compromise", "partial");
    }
    if (run.caseId) { setNode("case", `Actual case ${run.caseId.slice(0, 8)}`, "done"); visitPath("case"); }
    const historicalState = historical.status === "held" ? "error" : completed("historical") ?
      historical.outcome === "insufficient-evidence" ? "evidence-gap" : "done" : "waiting";
    setNode("historical", completed("historical") ? "Historical result validated" : historical.status, historicalState);
    if (completed("historical")) {
      ["historical", "response", "finding", "save"].forEach(visitPath);
      const historicalOutcomeLabel = {
        "no-impact-observed-in-available-evidence": "No impact observed in sampled data",
        "observed-operational-anomaly": "Operational anomaly observed",
        "insufficient-evidence": "Insufficient evidence"
      }[historical.outcome] || historical.outcome;
      setNode("finding-node", historicalOutcomeLabel, historicalState);
      setNode("saved", "Historical result saved", "done");
    }
    setNode("reader", "App-prepared; no agent tool calls", completed("historical") ? "done" : "partial");
    const advisoryCompleted = ["coach", "responseCoordination", "exposureAssessment"].filter(completed).length;
    setNode("advisory", `${advisoryCompleted}/3 advisers completed`, advisoryCompleted === 3 ? "done" : "partial");
    if (completed("responseCoordination") && completed("exposureAssessment")) ["advice", "advice-return"].forEach(visitPath);
    setNode("notice", `Initial: ${completed("cybersecurity-initial") ? "done" : steps.get("cybersecurity-initial").status}; ` +
      `final: ${completed("utility-impact-final") ? "done" : steps.get("utility-impact-final").status}`,
      processed === 2 ? "done" : "partial");
    if (completed("cybersecurity-initial")) visitPath("initial");
    if (completed("utility-impact-final")) visitPath("update");
    setNode("human", "No human approval in this test", "skipped");
    setNode("normal", "Not the selected HMI scenario", "skipped");
    setNode("gap", historical.outcome === "insufficient-evidence" ? "Actual missing-history verdict" :
      completed("historical") ? "Not the historical outcome" : "Awaiting Historical result",
      historical.outcome === "insufficient-evidence" ? "evidence-gap" : completed("historical") ? "skipped" : "waiting");
    confirmDelivery.hidden = true;
    document.getElementById("notification-heading").textContent = "Actual synthetic-test notification status";
    document.getElementById("notifications").replaceChildren(...run.notifications.filter(item => item.operationId).map(
      item => element("li", `${item.kind}: operation ${item.operationId}; service ${item.serviceStatus}; ` +
        `attempts ${item.attempts}. ${item.syntheticLabelVerified ? "Labelled SYNTHETIC TEST" :
          "Synthetic label proof unavailable"}; inbox receipt unverified.`)));
    document.getElementById("no-notifications").hidden = run.notifications.some(item => item.operationId);
  }
  function renderSentinel(run) {
    if (run.mode === "actual-azure-intake") { renderSentinelExecution(run); return; }
    resetPaths(true);
    const message = "Sentinel test prepared, not executed. " + run.readiness.blockers.join(" ");
    status.textContent = message;
    flowStatus.hidden = false;
    flowStatus.textContent = message;
    flowStatus.setAttribute("data-outcome", "pending");
    details.textContent = JSON.stringify(run, null, 2);
    document.getElementById("inspector").textContent = details.textContent;
    document.querySelector(".badge").textContent = "SENTINEL TEST PREPARATION / NO AZURE WRITES";
    document.querySelector(".map-note").textContent =
      "DESIGN SIMULATION / NOT LIVE AZURE VERIFICATION. Consumption Logic App + private Container Apps dispatch job; tenant policy unchanged. Preparation is not a Sentinel run trace. No incident, model, email or worker execution is claimed.";
    readable.replaceChildren(element("p",
      "67 planned synthetic records: five failed logins in 20 seconds, 31 plant snapshots and 31 health records. " +
      "Submit the 47 initial records first; submit the remaining 20 only as their timestamps become due over five real minutes. " +
      "These are planned timestamps, not observed live equipment data. Nothing has been uploaded by preparation."),
      table(["Azure readiness", "Observed value"], [
        ["Snapshot time (not a live Azure poll)", utc(run.readiness.observedAt)],
        ["Rule enabled", String(run.readiness.ruleEnabled)],
        ["Native incident creation", String(run.readiness.createsIncidents)],
        ["Automation rules observed", String(run.readiness.automationRules.length)],
        ["Still requires acceptance", run.readiness.requiresAcceptance.join("; ")]
      ]));
    document.getElementById("timeline").replaceChildren(...run.steps.map(step =>
      element("li", `${step.name}: ${step.status}.`)));
    document.getElementById("record-count").textContent = "0 uploaded; 67 planned";
    document.getElementById("case-count").textContent = "Not observed";
    document.getElementById("tool-count").textContent = "0";
    document.getElementById("notice-label").textContent = "Sentinel test emails";
    document.getElementById("notice-count").textContent = "0; not executed";
    document.getElementById("progress").value = 0;
    document.getElementById("clock").textContent = "Not started";
    for (const id of ["run-status", "step-title", "finding"]) document.getElementById(id).textContent = message;
    document.getElementById("step-description").textContent = "Read-only Azure prerequisite inspection and local fixture preparation only.";
    document.getElementById("expected").textContent =
      "A native scheduled detection must create the incident and trigger Consumption/job dispatch. Initial ACS notification and private queue delivery are independent. Private IQ intake saves Blob packet/receipt and append-only Cosmos index before queue acknowledgment; genuine review remains outstanding.";
    document.getElementById("notifications").replaceChildren();
    document.getElementById("no-notifications").hidden = false;
    document.getElementById("review").hidden = true;
    confirmDelivery.hidden = true;
    for (const id of ["sources", "evidence", "iq", "monitoring", "validation", "decision", "case",
      "historical", "reader", "notice", "finding-node", "saved", "advisory", "human", "normal", "gap"]) {
      setNode(id, "Not executed: Sentinel preparation", "skipped");
    }
    setNode("sources", "67 synthetic records planned", "partial");
    sentinelNodes.forEach(id => setNode(`s-${id}`, "Not executed / preparation only", "skipped"));
    setNode("s-sources", "67 synthetic records planned", "partial");
    setNode("s-human", "Genuine review outstanding", "waiting");
  }
  function renderSentinelExecution(run) {
    resetPaths(true);
    const message = `Actual Sentinel-to-IQ intake: ${run.status}. ` + (run.error?.message || "");
    const passed = key => run.steps.some(step => step.id === key && step.status === "passed");
    const uploaded = run.uploadedEventIds.length;
    const mail = run.notification;
    const context = run.contextVerification;
    const playbook = run.playbookRun, execution = run.dispatchExecution, queue = run.queueDelivery;
    const runtimeResource = "/subscriptions/cdc3a3af-3639-47eb-89d6-31497f8b169f/resourceGroups/rg-swutgt-sentinel-runtime/providers/";
    const dispatchVerified = passed("dispatch") &&
      playbook?.status === "Succeeded" && typeof playbook.name === "string" &&
      /^[a-zA-Z0-9-]{1,128}$/.test(playbook.name) &&
      playbook.workflowResourceId === runtimeResource + "Microsoft.Logic/workflows/la-swutgt-sentinel" &&
      execution?.status === "Succeeded" && typeof execution.name === "string" && execution.name.length <= 128 &&
      /^job-swutgt-sentinel-dispatch-[a-z0-9]+(?:-[a-z0-9]+)*$/.test(execution.name) &&
      execution.jobResourceId === runtimeResource + "Microsoft.App/jobs/job-swutgt-sentinel-dispatch" &&
      queue?.status === "queue-accepted" && typeof queue.messageId === "string" &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(queue.messageId) &&
      queue.playbookRunId === playbook.name && queue.dispatchExecutionName === execution.name;
    status.textContent = message;
    flowStatus.hidden = false;
    flowStatus.textContent = message;
    flowStatus.setAttribute("data-outcome", run.status === "failed" ? "insufficient-evidence" : "pending");
    details.textContent = JSON.stringify(run, null, 2);
    document.getElementById("inspector").textContent = details.textContent;
    document.querySelector(".badge").textContent = "ACTUAL AZURE SENTINEL / SYNTHETIC UTILITY INPUTS";
    document.querySelector(".map-note").textContent =
      (dispatchVerified
        ? "CORRELATED NATIVE RECEIPTS: Consumption workflow run, private dispatch-job execution and queue acceptance verified for this recorded run. "
        : "RECORDED AZURE RECEIPTS over a proposed keyless design. Consumption/job/queue hops are not verified by older, missing or mismatched receipts. ") +
      "Unobserved hops remain unverified, including queue acknowledgment and genuine review. ACS and queue delivery are independent; AI, confirmed compromise, proven cyber-to-plant causation, human approval and equipment actions are not implied.";
    readable.replaceChildren(element("p", message), table(["Actual stage", "Recorded evidence"], [
      ["Run", run.runId],
      ["Last observed", utc(run.observedAt)],
      ["Inputs", `${uploaded}/67 uploaded; five failed logins, 31 plant snapshots and 31 health records planned. Future observations are not uploaded early.`],
      ["Log Analytics", `${run.ingestion?.queryable ?? 0}/67 exact records confirmed queryable.`],
      ["Native Sentinel incident", run.caseId || "Not observed"],
      ["Native playbook", run.playbookRun ? `${run.playbookRun.name}: ${run.playbookRun.status}` : "Not observed"],
      ["Hosting design", dispatchVerified
        ? `Correlated native Consumption run ${playbook.name} and private Container Apps execution ${execution.name} verified. Tenant policy unchanged; this does not verify queue acknowledgment or review.`
        : "Consumption Logic App -> managed-identity ARM start -> private Container Apps dispatch job. Replacement hosting not verified by this receipt; tenant policy unchanged. A playbook run alone does not verify this redesign."],
      ["Private queue delivery", dispatchVerified
        ? `Queue accepted message ${queue.messageId}; playbook run and dispatch execution match. Queue acknowledgment remains unverified.`
        : "Not independently verified: exact successful workflow/job resources and correlated queue-acceptance receipt required."],
      ["Independent deliveries", "Initial ACS notification and private storage queue delivery have separate outcomes. Email failure must not block worker intake; no queue acknowledgment is inferred from packet persistence."],
      ["Initial email", mail ? `ACS ${mail.serviceOperation.status}; inbox receipt unverified.` : "Not observed"],
      ["IQ evidence", context ? `${context.plantRecords} plant, ${context.auditRecords} audit and ${context.healthRecords} health records matched; ` +
        `${context.nativeAlertCount} native alerts, ${context.nativeEntityCount} returned entities. Cosmos index verified: ${run.caseIndexVerified === true}.` :
        "No verified native/plant packet yet."],
      ["Not exercised", "No model calls, confirmed compromise, proven cyber-to-plant causation, human approval, final impact email or OT action. Await genuine native/human review."]
    ]));
    document.getElementById("timeline").replaceChildren(...run.steps.map(step => element("li", `${step.name}: ${step.status}.`)));
    document.getElementById("record-count").textContent = `${uploaded} uploaded; ${run.ingestion?.queryable ?? 0} queryable`;
    document.getElementById("case-count").textContent = run.caseId ? "1 native incident" : "Not observed";
    document.getElementById("tool-count").textContent = "0 model calls";
    document.getElementById("notice-label").textContent = "Initial Sentinel email";
    document.getElementById("notification-heading").textContent = "Initial Sentinel notification - actual service evidence";
    document.getElementById("notice-count").textContent = mail?.serviceSucceeded ? "1; inbox unverified" :
      mail ? `${mail.serviceOperation.status}; inbox unverified` : "Not observed";
    document.getElementById("progress").value = run.steps.filter(step => step.status === "passed").length / run.steps.length * 100;
    document.getElementById("clock").textContent = utc(run.observedAt);
    for (const id of ["run-status", "step-title", "finding"]) document.getElementById(id).textContent = message;
    document.getElementById("step-description").textContent = "Native analytics, managed-identity playbook dispatch and private IQ evidence intake; no fabricated incidents.";
    document.getElementById("expected").textContent = "A native Sentinel alert and all 67 exact audit/plant/health records in a verified IQ packet and Cosmos case index.";
    document.getElementById("notifications").replaceChildren(...(mail ? [
      element("li", `Initial Sentinel email: ${mail.serviceOperation.status}; inbox receipt unverified.`)
    ] : []));
    document.getElementById("no-notifications").hidden = Boolean(mail);
    document.getElementById("review").hidden = true;
    confirmDelivery.hidden = true;
    for (const id of ["sources", "evidence", "iq", "monitoring", "validation", "decision", "case",
      "historical", "reader", "notice", "finding-node", "saved", "advisory", "human", "normal", "gap"]) {
      setNode(id, "Not exercised by native intake", "skipped");
    }
    setNode("sources", `${uploaded}/67 synthetic records uploaded`, uploaded ? "partial" : "waiting");
    ["Synthetic failed HMI logins", "Synthetic plant + health readings", "No real sign-ins or OT commands"].forEach(
      (text, index) => { document.getElementById("sources").querySelectorAll(".description")[index].textContent = text; });
    for (const [id, key, label] of [["evidence", "ingestion", "Exact Azure records"], ["monitoring", "detection", "Native Sentinel detection"],
      ["case", "detection", "Native incident"], ["notice", "notification", "Initial email service outcome"],
      ["reader", "dispatch", "Private worker dispatch"], ["iq", "context", "Native findings + plant IQ"], ["saved", "context", "Blob + Cosmos case index"]]) {
      setNode(id, `${label}: ${passed(key) ? "verified" : "not verified"}`, passed(key) ? "done" : "waiting");
    }
    setNode("s-sources", `${uploaded}/67 uploaded (synthetic)`, uploaded ? "partial" : "waiting");
    for (const [id, key, label, admitted = true] of [
      ["evidence", "ingestion", "Exact records"],
      ["detection", "detection", "Native detection"],
      ["incident", "detection", "Native incident"],
      ["notice", "notification", "ACS service outcome"],
      ["worker", "context", "Worker packet"],
      ["context", "context", "Native + utility evidence"],
      ["blob", "context", "Packet + receipt"],
      ["index", "context", "Cosmos index", run.caseIndexVerified === true]
    ]) {
      const verified = passed(key) && admitted;
      const failed = run.steps.some(step => step.id === key && step.status === "failed");
      setNode(`s-${id}`, `${label}: ${verified ? "verified" : failed ? "failed" : "not verified"}`,
        verified ? "done" : failed ? "error" : "waiting");
    }
    setNode("s-playbook", dispatchVerified ? "Native Consumption run verified" :
      passed("dispatch") ? "Run seen / hosting unverified" : "Hosting not independently verified", dispatchVerified ? "done" : "waiting");
    setNode("s-job", dispatchVerified ? "Native job execution verified" : "Job execution not verified", dispatchVerified ? "done" : "waiting");
    setNode("s-queue", dispatchVerified ? "Queue acceptance verified" : "Queue delivery not verified", dispatchVerified ? "done" : "waiting");
    if (dispatchVerified) {
      document.getElementById("s-e-start").classList.add("visited");
      document.getElementById("s-e-queue").classList.add("visited");
    }
    setNode("s-human", "Genuine review outstanding", "waiting");
    for (const [edge, key] of [["detect", "detection"], ["incident", "detection"], ["mail", "notification"], ["join", "context"]]) {
      if (passed(key)) document.getElementById(`s-e-${edge}`).classList.add("visited");
    }
    if (passed("context") && run.caseIndexVerified === true) document.getElementById("s-e-index").classList.add("visited");
  }
  function renderConnectedSentinel(run) {
    resetPaths();
    const steps = run.steps || [];
    const passed = key => steps.some(step => step.id === key && step.status === "passed");
    const task = run.monitoring?.readOnly === true ? run.monitoring.task : null;
    const reference = task?.sentinelTrigger;
    const correlated = Boolean(reference && run.workerReceipt &&
      reference.incidentResourceId === run.nativeFindings?.incident?.resourceId &&
      reference.packetBlob === run.workerReceipt.packetBlob &&
      reference.packetSha256 === run.workerReceipt.packetSha256 &&
      reference.configurationVersion === run.monitoringPreflight?.configurationVersion &&
      reference.configurationSha256 === run.monitoringPreflight?.configurationSha256);
    const completed = correlated && task.status === "completed" &&
      run.monitoring.status === "completed" && passed("monitoring");
    const uploaded = run.uploadedEventIds?.length || 0;
    const currentBatches = run.currentTelemetry?.batches || [];
    const mail = run.notification;
    const message = `Actual Sentinel to Monitoring: ${run.stage}. ` +
      (run.error?.message || (completed ? `Worker outcome: ${task.assessmentStatus}.` :
        "Only recorded Azure checkpoints are highlighted; waiting is not simulated completion."));
    status.textContent = message;
    flowStatus.hidden = false;
    flowStatus.textContent = message;
    flowStatus.setAttribute("data-outcome", run.stage === "failed" ? "insufficient-evidence" : "pending");
    details.textContent = JSON.stringify(run, null, 2);
    document.getElementById("inspector").textContent = details.textContent;
    document.querySelector(".badge").textContent = "ACTUAL AZURE FLOW / SYNTHETIC UTILITY INPUTS";
    document.querySelector(".map-note").textContent =
      "Azure evidence -> configured Sentinel detection -> admitted private intake -> the same Monitoring Agent at step 4. " +
      "Green means verified receipt evidence, not animation. Monitoring is observed, never invoked twice. " +
      "Perception is separately gated and not invoked; downstream advisory and human actions remain unverified.";
    readable.replaceChildren(element("p", message), table(["Actual stage", "Recorded evidence"], [
      ["Input", `${uploaded}/67 incident-window records uploaded; ${currentBatches.length} separate current-telemetry batches recorded.`],
      ["Log Analytics", `${run.ingestion?.queryable ?? 0}/67 exact incident-window records queryable.`],
      ["Native incident", run.caseId || "Not observed"],
      ["Private intake", passed("context") && run.caseIndexVerified === true ?
        "Native findings and all 67 records verified in the immutable packet and Cosmos case index." : "Not verified"],
      ["Monitoring", completed ? `Persisted task ${task.id}: ${task.assessmentStatus}.` :
        correlated ? `Persisted task ${task.id}: ${task.status}; completion not verified.` : "Matching worker task not observed"],
      ["Security and plant status", completed ?
        `Security: ${task.decision.security}; current plant: ${task.decision.operational}; cyber causation: ${task.decision.cyberCausation}.` :
        "No assessment outcome inferred from intake or normal synthetic readings."],
      ["Model calls", "Not counted by this receipt. Monitoring may stop at its evidence gate; no forced or substitute model call."],
      ["Initial test email", mail ? `ACS ${mail.serviceOperation.status}; inbox receipt unverified. No resend.` : "Not observed"],
      ["Not exercised", "Perception, later advisory agents, final impact email, human approval and equipment actions."]
    ]));
    for (const id of ["sources", "evidence", "iq", "native-detection", "native-intake", "monitoring", "validation",
      "decision", "case", "historical", "reader", "notice", "finding-node", "saved", "advisory", "human", "normal", "gap"]) {
      setNode(id, "Not verified in this run", "skipped");
    }
    setNode("sources", `${uploaded}/67 synthetic records uploaded`, uploaded ? "partial" : "waiting");
    for (const [id, key, label] of [
      ["evidence", "ingestion", "Exact Azure records"],
      ["native-detection", "detection", "Native incident"],
      ["native-intake", "context", "Verified packet + case index"],
      ["iq", "context", "Native findings + scoped plant context"]
    ]) {
      setNode(id, `${label}: ${passed(key) ? "verified" : "waiting"}`, passed(key) ? "done" : "waiting");
    }
    setNode("monitoring", completed ? `Worker: ${task.assessmentStatus}` :
      correlated ? `Actual task: ${task.status}` : "Awaiting matching native packet",
      completed ? task.assessmentStatus === "insufficient-evidence" ? "evidence-gap" : "done" :
        correlated ? "partial" : "waiting");
    if (completed) {
      setNode("validation", "Persisted worker decision verified", "done");
      setNode("decision", `Security retained; plant: ${task.decision.operational}`, "done");
    }
    for (const [edge, verified] of [
      ["ingest", passed("ingestion")], ["sentinel-detect", passed("detection")],
      ["sentinel-intake", passed("context") && run.caseIndexVerified === true],
      ["context", passed("context")], ["monitor", completed],
      ["sentinel-monitor", correlated], ["validate", completed], ["decide", completed]
    ]) if (verified) document.getElementById(`e-${edge}`).classList.add("visited");
    document.getElementById("timeline").replaceChildren(...steps.map(step => element("li", `${step.name}: ${step.status}.`)));
    document.getElementById("record-count").textContent = `${uploaded} uploaded; ${run.ingestion?.queryable ?? 0} queryable`;
    document.getElementById("case-count").textContent = run.caseId ? "1 native incident" : "Not observed";
    document.getElementById("tool-count").textContent = "Not counted";
    document.getElementById("notice-label").textContent = "Initial Sentinel email";
    document.getElementById("notice-count").textContent = mail ? `${mail.serviceOperation.status}; inbox unverified` : "Not observed";
    document.getElementById("notification-heading").textContent = "Actual initial Sentinel notification";
    document.getElementById("notifications").replaceChildren(...(mail ?
      [element("li", `Initial Sentinel email: ACS ${mail.serviceOperation.status}; inbox receipt unverified.`)] : []));
    document.getElementById("no-notifications").hidden = Boolean(mail);
    document.getElementById("progress").max = 1;
    document.getElementById("progress").value = steps.length ? steps.filter(step => step.status === "passed").length / steps.length : 0;
    document.getElementById("clock").textContent = utc(run.observedAt);
    for (const id of ["run-status", "step-title"]) document.getElementById(id).textContent = run.stage;
    document.getElementById("step-description").textContent = "Real native detection and private intake, followed by receipt-backed observation of the existing Monitoring worker.";
    document.getElementById("expected").textContent = "The generated native incident and exact saved packet reach the same Monitoring worker, without fabricated incidents or duplicate invocation.";
    document.getElementById("finding").textContent = completed ?
      `Security: ${task.decision.security}. Plant: ${task.decision.operational}. Cyber causation: ${task.decision.cyberCausation}.` : message;
    document.getElementById("review").hidden = true;
    confirmDelivery.hidden = true;
  }
  function render(run) {
    if (run.scenario === "sentinel" && run.mode === "actual-azure-monitoring") {
      renderConnectedSentinel(run); return;
    }
    if (run.scenario === "sentinel") { renderSentinel(run); return; }
    if (run.scenario === "hmi") { renderHmi(run); return; }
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
    renderInspector(run);
    const workflow = run.assessment?.workflow;
    const received = workflow?.recipientDelivery === "operator-confirmed";
    confirmDelivery.hidden = run.stage !== "awaiting-recipient-confirmation" ||
      workflow?.delivery?.serviceStatus !== "Succeeded" || Boolean(workflow.error);
    confirmDelivery.textContent = `Confirm I received the test email for case ${workflow?.cases?.[0]?.id || "(not recorded)"}`;
    document.querySelector(".badge").textContent = "ACTUAL ACCELERATOR TEST / SYNTHETIC UTILITY INPUT";
    document.getElementById("run-status").textContent = block ? "Readiness blocked; not assessed" : run.stage;
    document.getElementById("step-title").textContent = stageLabel(run);
    document.getElementById("step-description").textContent =
      workflow ? "One real workflow tick and recorded case/email results. Background workers remain off. " +
        "Email service success is not inbox receipt; historical/advisory workflows and equipment control are not exercised." :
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
      run.scenario === "concern" ?
        "Generate low chlorine with other fresh plant readings and HMI health. Invoke one real Monitoring workflow; " +
          "verify its case/outbox and one test email. The actual evidence determines the outcome; inbox receipt requires confirmation." :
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
    document.getElementById("case-count").textContent = workflow ? workflow.cases.length : "Not exercised";
    document.getElementById("tool-count").textContent = "Not traced";
    document.getElementById("notice-label").textContent = "Recipient-confirmed test emails";
    document.getElementById("notice-count").textContent = workflow ? (received ? "1 (operator report)" : "Unconfirmed") : "Not exercised";
    document.getElementById("notification-heading").textContent = "Actual notification status";
    document.getElementById("notifications").replaceChildren();
    document.getElementById("no-notifications").hidden = Boolean(workflow?.notifications.length);
    if (workflow) workflow.notifications.forEach(entry => {
      document.getElementById("notifications").append(element("li",
        `Case ${entry.concernId}; message ${entry.messageId}. Outbox: ${entry.status}; attempts: ${entry.attempts}. ` +
        `Email service: ${entry.serviceStatus || "not confirmed"}. ` +
        (received ? "Inbox receipt: operator-reported, not independently verified." : "Inbox receipt: unverified. No automatic resend.")));
    });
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
      const state = gap ? "evidence-gap" : outcome === "no-concern" ? "done" : "partial";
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
        (workflow ? (workflow.error ? ` Case/email test stopped: ${workflow.error}.` :
          received ? " Case saved. Matching test email received, as reported by the operator." :
            " Case saved. Email service succeeded; inbox receipt awaits confirmation. No automatic resend.") :
          " Case and notification workflows were not exercised.") +
        (run.stage === "failed-expectation" ? " Test expectation was not met." : "");
      flowStatus.setAttribute("data-outcome", outcome);
      document.getElementById("finding").textContent = run.assessment.result.summary;
      document.getElementById("finding").setAttribute("data-outcome", outcome);
      if (workflow) {
        setNode("case", workflow.cases.length ? `${workflow.cases.length} actual case saved` : "No case saved",
          workflow.cases.length ? "done" : "error");
        setNode("notice", workflow.error ? "Stopped; inspect actual receipt" :
          received ? "Email received: operator report" : "Service succeeded; receipt pending",
          received ? "done" : "partial");
        if (workflow.cases.length) visitPath("case");
        if (workflow.emailSubmitted) visitPath("initial");
      }
      renderFollowup(run);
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
    const response = await fetch(scenario.value === "sentinel" && !sentinelGenerationEnabled ? (sentinelExecutionEnabled ?
      "/api/sentinel-execution" : "/api/sentinel-preparation") :
      scenario.value === "hmi" ? "/api/hmi-run" : "/api/run",
      {headers: {"X-Harness-Token": token}});
    if (!response.ok) throw new Error(`Progress read failed: HTTP ${response.status}`);
    return response.json();
  }
  function stopPolling() {
    if (pollTimer !== null) clearTimeout(pollTimer);
    pollTimer = null;
  }
  function clearOutput(message) {
    confirmDelivery.hidden = true;
    resetPaths();
    flowStatus.hidden = false;
    flowStatus.textContent = message;
    flowStatus.setAttribute("data-outcome", "pending");
    document.getElementById("progress").value = 0;
    document.getElementById("clock").textContent = "Not recorded";
    details.textContent = "";
    document.getElementById("inspector").textContent = JSON.stringify({state: message}, null, 2);
    readable.replaceChildren(element("p", message));
    status.textContent = message;
    document.getElementById("finding").textContent = message;
    document.getElementById("run-status").textContent = "Awaiting new run";
    document.getElementById("step-title").textContent = "Preparing a fresh test";
    document.getElementById("record-count").textContent = 0;
    document.getElementById("case-count").textContent = "Not recorded";
    document.getElementById("notice-count").textContent = "Not recorded";
    document.getElementById("notifications").replaceChildren();
    document.getElementById("no-notifications").hidden = false;
    for (const id of ["case", "historical", "reader", "notice", "finding-node", "saved", "advisory", "human"]) {
      setNode(id, "Not exercised in this slice", "skipped");
    }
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
    if (run.scenario === "hmi" || run.scenario === "sentinel" && sentinelExecutionEnabled || !terminal(run) && !run.interrupted) {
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
      if (sentinelGenerationEnabled && scenario.value === "sentinel" && run.scenario !== "sentinel" && terminal(run)) {
        currentRun = run;
        clearOutput("Ready for a new Sentinel test. Generation can create a real native incident and initial test email; the previous run stays saved.");
        selection();
        return;
      }
      follow(run);
    } catch (error) {
      if (version !== readVersion) return;
      status.textContent = error.message + (scenario.value === "hmi" ?
        ". Saved progress is temporarily unavailable; no result is invented and no operation is replayed." :
        ". Submission may still be running; do not regenerate.");
      if (scenario.value === "hmi") pollTimer = setTimeout(poll, 3000);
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
  document.getElementById("packet").addEventListener("change", () => {
    if (currentRun && !submitting && !awaitingNewRun) renderInspector(currentRun);
  });
  confirmDelivery.addEventListener("click", async () => {
    if (confirmDelivery.hidden || confirmDelivery.disabled || submitting) return;
    const workflow = currentRun?.assessment?.workflow;
    if (!workflow || currentRun.stage !== "awaiting-recipient-confirmation") return;
    submitting = true;
    selection();
    try {
      const response = await fetch("/api/run/recipient-confirmation", {
        method: "POST", headers: {"Content-Type": "application/json", "X-Harness-Token": token},
        body: JSON.stringify({runId: currentRun.runId, caseId: workflow.cases[0].id, received: true,
          messageId: workflow.delivery.messageId, operationId: workflow.delivery.operationId})
      });
      if (!response.ok) throw new Error(`Receipt confirmation not saved: HTTP ${response.status}`);
      submitting = false;
      follow(await response.json());
    } catch (error) {
      submitting = false;
      uncertain = true;
      status.textContent = error.message + ". Show test result to verify; no automatic retry or resend.";
      selection();
    }
  });
  generate.addEventListener("click", async () => {
    if (generate.disabled || !admittedScenarios.includes(scenario.value)) return;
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
    if (scenario.value === "sentinel" && sentinelGenerationEnabled) {
      ++readVersion;
      stopPolling();
      currentRun = null;
      clearOutput("Ready for a real Sentinel test: synthetic ingestion, a native incident and initial test email, then observation of the existing Monitoring worker. Perception is not invoked.");
      selection();
      poll();
      return;
    }
    if (scenario.value === "hmi") {
      ++readVersion;
      stopPolling();
      currentRun = null;
      selection();
      poll();
      return;
    }
    if (currentRun?.scenario === "hmi") {
      ++readVersion;
      stopPolling();
      currentRun = null;
      selection();
      poll();
      return;
    }
    if (simulationLocked && currentRun) {
      lockSimulation();
      render(currentRun);
    }
    selection();
  });
  scenario.value = sentinelEnabled || sentinelGenerationEnabled ? "sentinel" : hmiEnabled ? "hmi" : "normal";
  scenario.dispatchEvent(new Event("change", {bubbles: true}));
  selection();
  if (sentinelExecutionEnabled) poll();
})();
