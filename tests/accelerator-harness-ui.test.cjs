const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const {readFileSync} = require("node:fs");
const source = readFileSync(require("node:path").join(__dirname, "../tools/accelerator_test/harness.js"), "utf8");

function harness(responses = [], {workflowEnabled = false, sentinelExecutionEnabled = false,
  sentinelGenerationEnabled = false} = {}) {
  const nodes = new Map(), requests = [], timers = new Map();
  let nextTimer = 0;
  function createNode(tag = "div") {
    let id, text = "";
    const classes = new Set();
    return {
      tag, children: [], attributes: {}, hidden: false, open: false,
      get id() { return id; },
      set id(value) { id = value; nodes.set(value, this); },
      get textContent() { return text + this.children.map(child => child.textContent).join(""); },
      set textContent(value) { text = String(value); this.children = []; },
      value: "", disabled: false, events: {}, clicks: 0,
      classList: {
        remove(...values) { values.forEach(value => classes.delete(value)); },
        add(...values) { values.forEach(value => classes.add(value)); },
        toggle(value, force) { if (force) classes.add(value); else classes.delete(value); },
        contains(value) { return classes.has(value); }
      },
      setAttribute(name, value) { this.attributes[name] = value; },
      toggleAttribute(name, force) { assert.equal(name, "hidden"); this.hidden = force; },
      append(...children) { this.children.push(...children); },
      replaceWith(...children) { this.replacements = children; },
      replaceChildren(...children) { text = ""; this.children = children; },
      focus() { this.focused = true; },
      querySelector() { return this.label ||= {textContent: ""}; },
      querySelectorAll() { return this.descriptions ||= [{}, {}, {}]; },
      addEventListener(name, callback) { this.events[name] = callback; },
      dispatchEvent(event) { this.events[event.type]?.(event); },
      click() { this.clicks++; return this.events.click?.(); }
    };
  }
  function node(id) {
    if (!nodes.has(id)) {
      const value = createNode();
      value.id = id;
      value.value = id === "harness-token" ? "session-token" :
        id === "workflow-test-enabled" ? String(workflowEnabled) :
        id === "sentinel-generation-enabled" ? String(sentinelGenerationEnabled) :
        ["sentinel-test-enabled", "sentinel-execution-enabled"].includes(id) ? String(sentinelExecutionEnabled) : "";
    }
    return nodes.get(id);
  }
  const document = {getElementById: node, querySelector: node, createElement: createNode};
  vm.runInNewContext(source, {
    document, window: {addEventListener() {}}, Event: class {constructor(type) {this.type = type;}},
    setTimeout: callback => { timers.set(++nextTimer, callback); return nextTimer; },
    clearTimeout: id => timers.delete(id),
    fetch: async (url, options) => {
      requests.push({url, options});
      assert.ok(responses.length, "Unexpected network request");
      const response = responses.shift();
      const value = typeof response === "function" ? await response() : response;
      if (value instanceof Error) throw value;
      const status = value?.httpStatus ?? 200;
      return {ok: status >= 200 && status < 300, status, json: async () => value};
    }
  });
  return {node, requests, get timers() { return [...timers.values()]; }};
}

test("simulation selection and playback cannot initiate ingestion", () => {
  const ui = harness();
  assert.equal(ui.node("scenario").value, "normal");
  assert.equal(ui.node("generate").disabled, false);
  ui.node("play").click();
  ui.node("step").click();
  assert.equal(ui.requests.length, 0);
  ui.node("scenario").value = "impact";
  ui.node("scenario").dispatchEvent({type: "change"});
  assert.equal(ui.node("generate").disabled, true);
  ui.node("generate").click();
  assert.equal(ui.requests.length, 0);
});

function connectedSentinel() {
  const resource = "/subscriptions/cdc3a3af-3639-47eb-89d6-31497f8b169f/resourceGroups/rg-swutgt-u001-data/" +
    "providers/Microsoft.OperationalInsights/workspaces/law-target-full-d1fe7993eaa1c/" +
    "providers/Microsoft.SecurityInsights/incidents/22222222-2222-4222-8222-222222222222";
  const reference = {incidentResourceId: resource, packetBlob: "sentinel-iq/packets/exact-packet.json",
    packetSha256: "b".repeat(64), configurationVersion: 3, configurationSha256: "c".repeat(64)};
  return {
    scenario: "sentinel", mode: "actual-azure-monitoring", runId: "new-native-run",
    stage: "monitoring-passed", status: "monitoring-passed", monitoringVerified: true,
    uploadedEventIds: Array.from({length: 67}, (_, index) => String(index)),
    ingestion: {queryable: 67}, caseId: resource.split("/").at(-1), caseIndexVerified: true,
    nativeFindings: {incident: {resourceId: resource}},
    workerReceipt: {packetBlob: reference.packetBlob, packetSha256: reference.packetSha256},
    monitoringPreflight: {configurationVersion: 3, configurationSha256: reference.configurationSha256},
    steps: ["ingestion", "detection", "notification", "dispatch", "context", "monitoring"].map(id =>
      ({id, name: id, status: "passed"})),
    monitoring: {readOnly: true, status: "completed", task: {id: "same-worker-task",
      status: "completed", assessmentStatus: "no-concern", sentinelTrigger: reference,
      decision: {security: "reported-concern", operational: "no-concern", cyberCausation: "not-established"}}}
  };
}

test("armed Sentinel generation submits once and reconnects real receipts to the single main Monitoring step", async () => {
  const finished = connectedSentinel();
  const initial = {scenario: "sentinel", mode: "actual-azure-monitoring",
    runId: finished.runId, stage: "preflight"};
  const ui = harness([null, null, initial, finished], {sentinelGenerationEnabled: true});
  assert.equal(ui.node("scenario").value, "sentinel");
  assert.equal(ui.node("generate").disabled, false);
  assert.equal(ui.node("map").hidden, false);
  await ui.node("generate").click();
  const writes = ui.requests.filter(request => request.options.method === "POST");
  assert.equal(writes.length, 1);
  assert.deepEqual(JSON.parse(writes[0].options.body), {scenario: "sentinel", previousRunId: null});
  assert.equal(ui.node("map").hidden, false);
  assert.equal(ui.node("sentinel-map").hidden, true);
  for (const id of ["native-detection", "native-intake", "monitoring", "validation"]) {
    assert.equal(ui.node(id).classList.contains("done"), true, id);
  }
  for (const id of ["sentinel-detect", "sentinel-intake", "sentinel-monitor"]) {
    assert.equal(ui.node(`e-${id}`).classList.contains("visited"), true, id);
  }
  assert.match(ui.node("finding").textContent, /Security: reported-concern\. Plant: no-concern/);
  assert.equal(ui.node("tool-count").textContent, "Not counted");
  assert.equal(ui.node("historical").classList.contains("done"), false);
  assert.equal(ui.node("advisory").classList.contains("done"), false);
  assert.match(ui.node("actual-readable-panel").textContent, /Perception, later advisory agents/);
  assert.equal(ui.timers.length, 0);
});

test("a missing or mismatched native packet cannot paint the Monitoring return path as verified", async () => {
  for (const change of ["missing", "hash"]) {
    const finished = connectedSentinel();
    if (change === "missing") finished.monitoring.task = null;
    else finished.monitoring.task.sentinelTrigger.packetSha256 = "d".repeat(64);
    const ui = harness([finished], {sentinelGenerationEnabled: true});
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(ui.node("monitoring").classList.contains("done"), false);
    assert.equal(ui.node("e-sentinel-monitor").classList.contains("visited"), false);
    assert.match(ui.node("finding").textContent, /waiting is not simulated completion/);
  }
});

test("Sentinel readiness failures show no ingestion or Monitoring completion and never retry writes", async () => {
  const blocked = {scenario: "sentinel", mode: "actual-azure-monitoring", runId: "blocked-native-run",
    stage: "failed", status: "failed", error: {message: "Reviewed matching policy required before generating records"}};
  const ui = harness([blocked, blocked], {sentinelGenerationEnabled: true});
  await new Promise(resolve => setImmediate(resolve));
  await ui.node("show-result").click();
  assert.match(ui.node("actual-status").textContent, /Reviewed matching policy/);
  assert.match(ui.node("record-count").textContent, /0 uploaded; 0 queryable/);
  assert.equal(ui.node("monitoring").classList.contains("done"), false);
  assert.equal(ui.requests.filter(request => request.options.method === "POST").length, 0);
});

test("Sentinel preparation exposes real readiness gaps without generating or claiming an executed flow", async () => {
  const ui = harness([{
    scenario: "sentinel", status: "prepared-not-executed", runId: "planned-sentinel-run",
    readiness: {ruleEnabled: true, createsIncidents: true, automationRules: [],
      blockers: ["No enabled Sentinel automation rule."],
      requiresAcceptance: ["Authenticated private worker dispatch"]},
    steps: [{id: "detection", name: "Actual Sentinel incident", status: "not-executed"}]
  }]);
  ui.node("scenario").value = "sentinel";
  ui.node("scenario").dispatchEvent({type: "change"});
  assert.equal(ui.node("generate").disabled, true);
  assert.equal(ui.node("play").disabled, true);
  assert.equal(ui.node("step").disabled, true);
  ui.node("generate").click();
  assert.equal(ui.requests.length, 0);
  await ui.node("show-result").click();
  assert.equal(ui.requests[0].url, "/api/sentinel-preparation");
  assert.equal(ui.requests[0].options.method, undefined);
  assert.match(ui.node("actual-status").textContent, /prepared, not executed/);
  assert.match(ui.node("actual-status").textContent, /No enabled Sentinel automation/);
  assert.equal(ui.node("record-count").textContent, "0 uploaded; 67 planned");
  assert.equal(ui.node("notice-count").textContent, "0; not executed");
  assert.match(ui.node("timeline").textContent, /Actual Sentinel incident: not-executed/);
  assert.equal(ui.node("historical").classList.contains("done"), false);
  assert.equal(ui.node("map").hidden, true);
  assert.equal(ui.node("sentinel-map").hidden, false);
  assert.match(ui.node("s-playbook").label.textContent, /Not executed/);
  assert.match(ui.node(".map-note").textContent, /DESIGN SIMULATION \/ NOT LIVE AZURE VERIFICATION/);
  assert.equal(ui.timers.length, 0);
});

test("native Sentinel intake reads actual progress without generating or inventing advisory results", async () => {
  const run = {scenario: "sentinel", mode: "actual-azure-intake", runId: "native-run",
    status: "blocked-private-connectivity", uploadedEventIds: [], steps: [
      {id: "ingestion", name: "Exact Azure records", status: "pending"},
      {id: "context", name: "Native and plant IQ", status: "pending"}
    ], error: {message: "Target private DNS requires the existing VPN connection."}};
  const ui = harness([run, run], {sentinelExecutionEnabled: true});
  assert.equal(ui.node("scenario").value, "sentinel");
  assert.equal(ui.node("generate").disabled, true);
  await ui.node("show-result").click();
  assert.equal(ui.requests[0].url, "/api/sentinel-execution");
  assert.equal(ui.requests[0].options.method, undefined);
  assert.match(ui.node("actual-status").textContent, /private DNS/);
  assert.match(ui.node("record-count").textContent, /0 uploaded; 0 queryable/);
  assert.match(ui.node("actual-readable-panel").textContent, /No model calls/);
  assert.equal(ui.node("historical").classList.contains("done"), false);
  assert.equal(ui.node("s-worker").classList.contains("done"), false);
  assert.equal(ui.node("s-job").classList.contains("done"), false);
  assert.equal(ui.node("s-ack").classList.contains("done"), false);
  assert.match(ui.node("s-human").label.textContent, /Genuine review outstanding/);
  assert.equal(ui.node("no-notifications").hidden, false);
  assert.equal(ui.timers.length, 1);
});

test("coarse Sentinel receipts verify evidenced intake stages, not redesigned hosting or review", async () => {
  const run = {scenario: "sentinel", mode: "actual-azure-intake", runId: "recorded-run",
    status: "running", uploadedEventIds: ["one"], caseId: "native-incident",
    playbookRun: {name: "recorded-playbook", status: "Succeeded"},
    notification: {serviceSucceeded: false, serviceOperation: {status: "Failed"}},
    contextVerification: {plantRecords: 31, auditRecords: 5, healthRecords: 31},
    caseIndexVerified: true, steps: [
      {id: "ingestion", status: "passed"}, {id: "detection", status: "passed"},
      {id: "dispatch", status: "passed"}, {id: "notification", status: "failed"},
      {id: "context", status: "passed"}
    ]};
  const ui = harness([run, run], {sentinelExecutionEnabled: true});
  await ui.node("show-result").click();
  for (const id of ["s-detection", "s-incident", "s-worker", "s-context", "s-blob", "s-index"]) {
    assert.equal(ui.node(id).classList.contains("done"), true, id);
  }
  assert.equal(ui.node("s-notice").classList.contains("error"), true);
  for (const id of ["s-automation", "s-playbook", "s-job", "s-queue", "s-ack", "s-human"]) {
    assert.equal(ui.node(id).classList.contains("done"), false, id);
  }
  for (const id of ["s-e-start", "s-e-queue", "s-e-ack", "s-e-review"]) {
    assert.equal(ui.node(id).classList.contains("visited"), false, id);
  }
  assert.match(ui.node("s-playbook").label.textContent, /hosting unverified/);
  assert.match(ui.node("actual-readable-panel").textContent, /Replacement hosting not verified by this receipt/);
  assert.match(ui.node("actual-readable-panel").textContent, /ACS Failed/);
  assert.match(ui.node("notice-count").textContent, /Failed/);
  assert.equal(ui.node("confirm-delivery").hidden, true);
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.requests[0].options.method, undefined);
});

function sentinelDispatchRun() {
  const resource = "/subscriptions/cdc3a3af-3639-47eb-89d6-31497f8b169f/resourceGroups/rg-swutgt-sentinel-runtime/providers/";
  return {
    scenario: "sentinel", mode: "actual-azure-intake", runId: "native-run", status: "running",
    uploadedEventIds: [], steps: [{id: "dispatch", status: "passed"}, {id: "notification", status: "failed"}],
    playbookRun: {name: "085-native-run", status: "Succeeded",
      workflowResourceId: resource + "Microsoft.Logic/workflows/la-swutgt-sentinel"},
    dispatchExecution: {name: "job-swutgt-sentinel-dispatch-native-suffix", status: "Succeeded",
      jobResourceId: resource + "Microsoft.App/jobs/job-swutgt-sentinel-dispatch"},
    queueDelivery: {status: "queue-accepted", messageId: "22222222-2222-4222-8222-222222222222",
      playbookRunId: "085-native-run", dispatchExecutionName: "job-swutgt-sentinel-dispatch-native-suffix"},
    notification: {serviceSucceeded: false, serviceOperation: {status: "Failed"}}
  };
}

test("exact correlated native receipts evidence Consumption/job/queue hops independently of failed ACS", async () => {
  const run = sentinelDispatchRun();
  const ui = harness([run, run], {sentinelExecutionEnabled: true});
  await ui.node("show-result").click();
  for (const id of ["s-playbook", "s-job", "s-queue"]) {
    assert.equal(ui.node(id).classList.contains("done"), true, id);
    assert.match(ui.node(id).label.textContent, /verified/);
  }
  for (const id of ["s-e-start", "s-e-queue"]) assert.equal(ui.node(id).classList.contains("visited"), true, id);
  for (const id of ["s-automation", "s-worker", "s-ack", "s-human"]) {
    assert.equal(ui.node(id).classList.contains("done"), false, id);
  }
  for (const id of ["s-e-playbook", "s-e-ack", "s-e-review"]) {
    assert.equal(ui.node(id).classList.contains("visited"), false, id);
  }
  assert.equal(ui.node("s-notice").classList.contains("error"), true);
  assert.match(ui.node(".map-note").textContent, /CORRELATED NATIVE RECEIPTS/);
  assert.match(ui.node("actual-readable-panel").textContent, /Queue accepted message 22222222/);
  assert.match(ui.node("actual-readable-panel").textContent, /Queue acknowledgment remains unverified/);
  assert.equal(ui.requests.length, 2);
  assert.ok(ui.requests.every(request => request.options.method === undefined));
});

test("missing, malformed or mismatched native dispatch receipts cannot verify hosting or queue hops", async () => {
  const changes = [
    ["playbookRun"], ["dispatchExecution"], ["queueDelivery"],
    ...["name", "status", "workflowResourceId"].map(key => ["playbookRun", key]),
    ...["name", "status", "jobResourceId"].map(key => ["dispatchExecution", key]),
    ...["status", "messageId", "playbookRunId", "dispatchExecutionName"].map(key => ["queueDelivery", key]),
    ["playbookRun", "workflowResourceId", "/wrong/workflow"],
    ["dispatchExecution", "jobResourceId", "/wrong/job"],
    ["playbookRun", "status", "Running"], ["dispatchExecution", "status", "Failed"],
    ["queueDelivery", "status", "pending"],
    ["queueDelivery", "playbookRunId", "different-native-run"],
    ["queueDelivery", "dispatchExecutionName", "job-swutgt-sentinel-dispatch-other"],
    ["queueDelivery", "messageId", "not-a-guid"],
    ["queueDelivery", "messageId", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"],
    ["queueDelivery", "messageId", ["22222222-2222-4222-8222-222222222222"]],
    ["playbookRun", "name", ["085-native-run"]],
    ["dispatchExecution", "name", "other-job-native-suffix"],
    ["dispatchExecution", "name", "job-swutgt-sentinel-dispatch-"],
    ["steps", 0, {id: "dispatch", status: "pending"}]
  ];
  for (const [section, field, value] of changes) {
    const run = sentinelDispatchRun();
    if (field === undefined) delete run[section];
    else if (value === undefined) delete run[section][field];
    else run[section][field] = value;
    const ui = harness([run, run], {sentinelExecutionEnabled: true});
    await ui.node("show-result").click();
    const reason = `${section}.${field}: ${JSON.stringify(value)}`;
    for (const id of ["s-playbook", "s-job", "s-queue", "s-ack", "s-human"]) {
      assert.equal(ui.node(id).classList.contains("done"), false, `${id}: ${reason}`);
    }
    for (const id of ["s-e-start", "s-e-queue", "s-e-ack", "s-e-review"]) {
      assert.equal(ui.node(id).classList.contains("visited"), false, `${id}: ${reason}`);
    }
    assert.match(ui.node("actual-readable-panel").textContent, /Replacement hosting not verified by this receipt/, reason);
  }
});

test("HMI progress reads real receipts, exposes held stages and never regenerates on refresh", async () => {
  const steps = [
    ["generation", "Generate test data", "completed"],
    ["ingestion", "Verify Azure ingestion", "completed"],
    ["monitoring", "Monitoring", "completed"],
    ["cybersecurity-initial", "Initial test email", "completed"],
    ["coach", "Operator Coach", "completed"],
    ["historical", "Historical", "held"],
    ["responseCoordination", "Coordinator", "pending"],
    ["exposureAssessment", "Exposure Assessor", "pending"],
    ["utility-impact-final", "Final test email", "pending"]
  ].map(([id, name, status]) => ({id, name, status, summary: id === "historical" ? "HTTP 400; attempt held" : ""}));
  const run = {scenario: "hmi", runId: "actual-synthetic-run", caseId: "actual-case", stage: "held",
    passed: false, observedAt: "2026-12-17T18:26:00Z", readOnly: true,
    steps, plan: {records: []}, ingestion: {queryable: 5, complete: true},
    notifications: [{kind: "cybersecurity-initial", operationId: "actual-operation",
      serviceStatus: "Succeeded", attempts: 1, syntheticLabelVerified: true}], calls: []};
  const ui = harness([run, run]);
  ui.node("scenario").value = "hmi";
  await ui.node("show-result").click();
  assert.equal(ui.requests[0].url, "/api/hmi-run");
  assert.equal(ui.requests[0].options.method, undefined);
  assert.match(ui.node("historical").label.textContent, /held/);
  assert.equal(ui.node("advisory").label.textContent, "1/3 advisers completed");
  assert.match(ui.node("finding").textContent, /HTTP 400/);
  assert.match(ui.node("actual-readable-panel").textContent, /Five synthetic audit inputs/);
  assert.match(ui.node("timeline").textContent, /Historical: held\. HTTP 400/);
  assert.doesNotMatch(ui.node("timeline").textContent, /Operator Coach: completed\. Native stage is not completed/);
  assert.match(ui.node("notice-count").textContent, /1\/2; inbox unverified/);
  assert.equal(ui.node("confirm-delivery").hidden, true);
  assert.equal(ui.node("no-notifications").hidden, true);
  assert.equal(ui.node("generate").disabled, true);
  await ui.node("generate").click();
  await ui.node("show-result").click();
  assert.equal(ui.requests.length, 2);
  assert.ok(ui.requests.every(request => request.options.method === undefined));
  assert.equal(ui.timers.length, 1);
  run.plantContext = {processRecords: 31, healthRecords: 31, durationSeconds: 900};
  run.ingestion.queryable = 67;
  const plant = harness([run]);
  plant.node("scenario").value = "hmi";
  await plant.node("show-result").click();
  assert.match(plant.node("actual-readable-panel").textContent, /31 plant snapshots and 31 health records across 15 minutes/);
  assert.equal(plant.node("sources").label.textContent, "5 audit + 31 plant + 31 health");
  assert.equal(plant.node("evidence").label.textContent, "67 exact Azure rows verified");
  assert.match(plant.node("expected").textContent, /before\/during\/after process citations/);
  run.steps = run.steps.map(step => ({...step, status: "completed",
    ...(step.id === "historical" ? {outcome: "no-impact-observed-in-available-evidence"} : {})}));
  run.stage = "completed";
  run.passed = true;
  run.notifications.push({kind: "utility-impact-final", operationId: "actual-final-operation",
    serviceStatus: "Succeeded", attempts: 1, syntheticLabelVerified: true});
  const completed = harness([run]);
  completed.node("scenario").value = "hmi";
  await completed.node("show-result").click();
  assert.equal(completed.node("historical").label.textContent, "Historical result validated");
  assert.equal(completed.node("historical").classList.contains("done"), true);
  assert.equal(completed.node("finding-node").label.textContent, "No impact observed in sampled data");
  assert.equal(completed.node("advisory").label.textContent, "3/3 advisers completed");
  assert.match(completed.node("notice-count").textContent, /2\/2; inbox unverified/);
  assert.equal(completed.node("gap").classList.contains("skipped"), true);
  assert.doesNotMatch(completed.node("gap").label.textContent, /No final verdict yet/);
});

test("explicit generation submits once and renders the actual result, not a simulated case", async () => {
  const ui = harness([
    null,
    {runId: "run", stage: "preflight"},
    {runId: "run", stage: "completed", passed: true, ingestion: {queryable: 6, complete: true},
      assessment: {result: {outcome: "no-concern", summary: "Actual validated result"}}}
  ]);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 3);
  assert.equal(ui.requests[0].options.method, undefined);
  assert.equal(ui.requests[1].options.method, "POST");
  assert.equal(ui.requests[1].options.body, '{"scenario":"normal","previousRunId":null}');
  assert.equal(ui.requests[1].options.headers["X-Harness-Token"], "session-token");
  assert.equal(ui.node("finding").textContent, "Actual validated result");
  assert.equal(ui.node("iq").label.textContent, "Real IQ package returned");
  assert.equal(ui.node("case-count").textContent, "Not exercised");
  assert.equal(ui.node("play").disabled, true);
  assert.equal(ui.node("generate").disabled, false);
});

test("uncertain submission stays explicit and is never automatically repeated", async () => {
  const ui = harness([new Error("Connection interrupted")]);
  await ui.node("generate").click();
  assert.match(ui.node("actual-status").textContent, /Connection interrupted.*No automatic retry/);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.timers.length, 0);
});

test("showing an existing receipt after reload cannot generate another batch", async () => {
  const ui = harness([{
    runId: "existing-run", stage: "completed", passed: true,
    ingestion: {queryable: 6, complete: true},
    assessment: {result: {outcome: "no-concern", summary: "Persisted assessment"}}
  }]);
  await ui.node("show-result").click();
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.requests[0].options.method, undefined);
  assert.equal(ui.node("finding").textContent, "Persisted assessment");
  assert.equal(ui.node("generate").disabled, false);
});

for (const complete of [true, false]) test(`existing-case follow-up displays actual calls without inventing human approval (${complete})`, async () => {
  const stages = {historical: {result: {outcome: "insufficient-evidence", summary: "Real history is incomplete."}},
    operatorCoach: {result: {outcome: "not-applicable", summary: "Approved procedure does not fit."}}};
  const calls = ["historical", "operatorCoach", "responseCoordinator", "exposureAssessment"].map(stage => ({
    stage, verifiedInvocation: complete || stage !== "operatorCoach",
    agentName: "target-" + stage, agentVersion: "1", responseId: "actual-" + stage,
    actualModelCalls: stage === "historical" ? 2 : 1, iqReadCount: stage === "historical" ? 1 : 0}));
  const run = {runId: "existing", stage: "completed", passed: true,
    assessment: {result: {outcome: "potential-concern", summary: "Original case finding"},
      workflow: {cases: [{id: "original-case"}], notifications: [{messageId: "initial", attempts: 1}],
        recipientDelivery: "operator-confirmed", delivery: {serviceStatus: "Succeeded"}}},
    followup: {calls, allContinuationAgentsInvoked: complete,
      projection: {status: "awaiting-human-review", followUp: {stages, findingsSha256: "a".repeat(64), review: null,
        notification: {messageId: "followup", status: "submitted", attempts: 1}}}}};
  const ui = harness([run]);
  await ui.node("show-result").click();
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.requests[0].options.method, undefined);
  assert.match(ui.node("historical").label.textContent, /actually called/);
  assert.match(ui.node("reader").label.textContent, /1 actual bounded IQ read/);
  assert.match(ui.node("advisory").label.textContent, complete ? /3\/3/ : /2\/3/);
  assert.match(ui.node("human").label.textContent, /Awaiting authenticated human review/);
  assert.match(ui.node("run-status").textContent, /human review pending/);
  assert.match(ui.node("notice-count").textContent, /1 operator-reported; follow-up unverified/);
  assert.equal(ui.node("notifications").children.length, 2);
  assert.match(ui.node("finding").textContent, /Real history is incomplete/);
  assert.match(ui.node("actual-flow-status").textContent, complete ?
    /All four continuation agents actually ran/ : /Not all continuation agent calls are verified/);
});

for (const advisoryCalled of [false, true]) test(`a held trace distinguishes actual calls from validated completion (${advisoryCalled})`, async () => {
  const run = {runId: "held", stage: "completed", passed: true,
    assessment: {result: {outcome: "potential-concern", summary: "Original case"},
      workflow: {cases: [{id: "original"}], notifications: [{messageId: "initial", attempts: 1}],
        recipientDelivery: "operator-confirmed", delivery: {serviceStatus: "Succeeded"}}},
    followup: {allContinuationAgentsInvoked: false,
      calls: [{stage: "historical", agentCalled: true, verifiedInvocation: false,
        agentName: "target-plant-assessment", agentVersion: "1", actualModelCalls: 2,
        responseId: "real-final-response", iqReadCount: 1, error: "Coverage gate rejected output"},
        ...(advisoryCalled ? [{stage: "operatorCoach", agentCalled: true, verifiedInvocation: false,
          actualModelCalls: 1, iqReadCount: 0}] : [])],
      projection: {status: "held-unknown", followUp: {stages: {historical: {result: null}},
        review: null, notification: null, error: "Coverage gate rejected output"}}}};
  const ui = harness([run]);
  await ui.node("show-result").click();
  assert.match(ui.node("historical").label.textContent, /actually called; result held/);
  assert.match(ui.node("reader").label.textContent, /1 actual bounded IQ read/);
  assert.match(ui.node("advisory").label.textContent,
    advisoryCalled ? /1\/3 advisory agents actually called; 0\/3 validated/ :
      /0\/3 advisory agents actually called; 0\/3 validated/);
  assert.match(ui.node("run-status").textContent, /Continuation held/);
  assert.match(ui.node("human").label.textContent, /Held before completed assessment review/);
  assert.match(ui.node("finding").textContent, /Coverage gate rejected output/);
  assert.equal(ui.node("notifications").children.length, 1);
  assert.equal(ui.requests.length, 1);
});

test("real case/email selection remains disabled without explicit server authorization", () => {
  const ui = harness();
  ui.node("scenario").value = "concern";
  ui.node("scenario").dispatchEvent({type: "change"});
  assert.equal(ui.node("generate").disabled, true);
  ui.node("generate").click();
  assert.equal(ui.requests.length, 0);
});

test("actual case and provider success are rendered without inventing inbox delivery", async () => {
  const pending = {runId: "concern-run", scenario: "concern", stage: "awaiting-recipient-confirmation", passed: null,
    ingestion: {queryable: 6, complete: true},
    assessment: {passed: null, protectedRecordsUnchanged: true,
      before: {workflow: "old", configuration: "same"}, after: {workflow: "new", configuration: "same"},
      result: {outcome: "potential-concern", summary: "Low chlorine"},
      workflow: {taskId: "task", tickStatus: "potential-concern", emailSubmitted: true, recipientDelivery: "unverified",
        error: null, cases: [{id: "case-one", assetId: "tank-01", tag: "ClResidual", condition: "below-minimum",
          incidentStatus: "not-confirmed"}],
        notifications: [{concernId: "case-one", messageId: "message", attempts: 1, status: "submitted", serviceStatus: "Succeeded"}],
        delivery: {messageId: "message", operationId: "operation", serviceStatus: "Succeeded"}}}};
  const confirmed = JSON.parse(JSON.stringify(pending));
  confirmed.stage = "completed";
  confirmed.passed = true;
  confirmed.assessment.workflow.recipientDelivery = "operator-confirmed";
  confirmed.assessment.workflow.recipientConfirmation = {source: "operator-reported", at: "2026-12-16T22:00:00Z"};
  const ui = harness([pending, confirmed], {workflowEnabled: true});
  await ui.node("show-result").click();
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.node("case-count").textContent, "1");
  assert.equal(ui.node("notice-count").textContent, "Unconfirmed");
  assert.equal(ui.node("case").classList.contains("done"), true);
  assert.match(ui.node("notice").label.textContent, /receipt pending/);
  assert.equal(ui.node("e-case").classList.contains("visited"), true);
  assert.equal(ui.node("e-initial").classList.contains("visited"), true);
  assert.equal(ui.node("historical").classList.contains("skipped"), true);
  ui.node("packet").value = "assessment";
  ui.node("packet").dispatchEvent({type: "change"});
  assert.equal(JSON.parse(ui.node("inspector").textContent).workflow.cases[0].id, "case-one");
  assert.match(ui.node("actual-readable-panel").textContent, /pending recipient confirmation/);
  assert.doesNotMatch(ui.node("actual-readable-panel").textContent, /fingerprints differ/);
  assert.equal(ui.node("confirm-delivery").hidden, false);
  assert.equal(ui.node("generate").disabled, true);
  assert.equal(ui.node("confirm-delivery").disabled, false);
  assert.match(ui.node("confirm-delivery").textContent, /case-one/);
  await ui.node("confirm-delivery").click();
  assert.equal(ui.requests[1].url, "/api/run/recipient-confirmation");
  assert.deepEqual(JSON.parse(ui.requests[1].options.body), {
    runId: "concern-run", caseId: "case-one", received: true, messageId: "message", operationId: "operation"});
  assert.equal(ui.node("notice-count").textContent, "1 (operator report)");
  assert.equal(ui.node("confirm-delivery").hidden, true);
  assert.match(ui.node("actual-readable-panel").textContent, /Not independently verified delivery telemetry/);
  assert.equal(ui.requests.length, 2);
});

test("a rejected upload displays a stopped run, not successful ingestion or an assessment", async () => {
  const ui = harness([{
    runId: "rejected-run", stage: "failed", passed: false,
    plan: {records: []}, error: {type: "HttpResponseError", message: "No ingestion permission"}
  }]);
  await ui.node("show-result").click();
  assert.equal(ui.node("evidence").label.textContent, "Ingestion not verified; run stopped");
  assert.equal(ui.node("case").label.textContent, "Not exercised in this slice");
  assert.equal(ui.node("record-count").textContent, "0");
  assert.notEqual(ui.node("normal").label?.textContent, "Actual validated no-concern");
  assert.equal(ui.timers.length, 0);
});

test("historical readiness block explains the removed restriction without replaying it", async () => {
  const receipt = {
    runId: "blocked-run", stage: "blocked-readiness", passed: null,
    readiness: {
      message: "Earlier evidence occupies the assessment window.",
      retryAfter: "2026-12-16T19:52:16+00:00", lookbackMinutes: 15,
      sources: [{source: "health", returnedRecords: 3, truncated: false}]
    }
  };
  const ui = harness([receipt]);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-status").textContent, /Historical attempt blocked/);
  assert.match(ui.node("actual-status").textContent, /empty-window restriction has been removed/);
  assert.match(ui.node("actual-readable-panel").textContent, /not evaluated \(readiness blocked\)/);
  assert.match(ui.node("actual-readable-panel").textContent, /No upload attempted/);
  assert.match(ui.node("actual-readable-panel").textContent, /Model invocation performed: No/);
  for (const id of ["iq", "monitoring", "validation", "decision", "normal", "gap"]) {
    assert.equal(ui.node(id).label.textContent, "Not run: blocked before generation");
  }
  assert.equal(ui.node("sources").label.textContent, "Blocked: earlier evidence in lookback");
  assert.match(ui.node("finding").textContent, /Generate test data starts a fresh attempt/);
  assert.equal(ui.node("generate").disabled, false);
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.timers.length, 0);
  assert.deepEqual(JSON.parse(ui.node("actual-details").textContent), receipt);
});

test("legacy occupied-window receipts are explained without rewriting Raw JSON or disguising upload failures", async () => {
  const message = "Health assessment window already contains data; wait for it to leave the window before a new isolated run";
  const receipt = {runId: "old-blocked", stage: "failed", passed: false,
    error: {type: "RuntimeError", message}};
  const ui = harness([receipt, {...receipt, runId: "not-a-preflight-block", plan: {records: []}}]);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-readable-panel").textContent, /Original receipt used the generic failed stage/);
  assert.doesNotMatch(ui.node("actual-readable-panel").textContent, /Expectation: not met/);
  assert.equal(ui.node("monitoring").label.textContent, "Not run: blocked before generation");
  assert.deepEqual(JSON.parse(ui.node("actual-details").textContent), receipt);
  await ui.node("show-result").click();
  assert.equal(ui.node("monitoring").label.textContent, "Run failed - see receipt");
  assert.equal(ui.timers.length, 0);
});

test("Generate after a terminal run starts fresh instead of displaying the old failure", async () => {
  const ui = harness([
    {runId: "existing-run", stage: "failed", passed: false,
      error: {message: "Old permission error"}},
    {runId: "fresh-run", stage: "preflight"},
    {runId: "fresh-run", stage: "awaiting-ingestion", ingestion: {queryable: 0}}
  ]);
  await ui.node("generate").click();
  assert.deepEqual(ui.requests.map(request => request.options.method || "GET"), ["GET", "POST", "GET"]);
  assert.equal(ui.requests[1].options.body, '{"scenario":"normal","previousRunId":"existing-run"}');
  assert.match(ui.node("actual-status").textContent, /Current generated run fresh-run/);
  assert.doesNotMatch(ui.node("actual-details").textContent, /Old permission error|existing-run/);
  assert.equal(ui.node("generate").disabled, true);
  assert.equal(ui.timers.length, 1);
});

test("a concurrent-tab 409 recovers the winning run without retrying the submission", async () => {
  const ui = harness([
    null,
    {httpStatus: 409},
    {runId: "other-tab-run", stage: "awaiting-ingestion", ingestion: {queryable: 0}}
  ]);
  await ui.node("generate").click();
  assert.deepEqual(ui.requests.map(request => request.options.method || "GET"), ["GET", "POST", "GET"]);
  assert.match(ui.node("actual-status").textContent, /Current generated run other-tab-run/);
  assert.equal(ui.timers.length, 1);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 3);
});

test("an uncertain POST is not retried after the empty-session check", async () => {
  const ui = harness([null, new Error("Submission interrupted")]);
  await ui.node("generate").click();
  assert.deepEqual(ui.requests.map(request => request.options.method || "GET"), ["GET", "POST"]);
  assert.match(ui.node("actual-status").textContent, /Submission interrupted.*No automatic retry/);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.timers.length, 0);
});

test("readable and raw results have independent collapsed disclosure headings", () => {
  const ui = harness();
  const summary = ui.node("actual-readable-panel"), raw = ui.node("actual-raw-panel");
  assert.equal(summary.tag, "details");
  assert.equal(raw.tag, "details");
  assert.equal(summary.open, false);
  assert.equal(raw.open, false);
  assert.equal(summary.children[0].tag, "summary");
  assert.equal(summary.children[0].textContent, "Readable summary");
  assert.equal(raw.children[0].tag, "summary");
  assert.equal(raw.children[0].textContent, "Raw JSON");
  assert.equal(ui.node("actual-details").replacements[0], summary);
  assert.equal(ui.node("actual-details").replacements[1], raw);
  assert.equal(ui.requests.length, 0);
});

test("readable results derive counts, ordered values and limitations from the unchanged receipt", async () => {
  const receipt = {
    runId: "readable-run", scenario: "normal", stage: "completed", passed: true,
    plan: {utilityId: "utility", stream: "Custom-TargetEvidence",
      records: ["process", "hmi-health", "process", "hmi-health", "process", "hmi-health"].map(Kind => ({Kind}))},
    ingestion: {queryable: 6, expected: 6, complete: true},
    assessment: {
      result: {outcome: "no-concern", severity: "none", summary: "<img src=x onerror=alert(1)>",
        evidenceIds: ["a", "b", "c"], gaps: []},
      agentVersion: "4", securityAssessmentPerformed: false, emailSent: false,
      before: {workflow: "same"}, after: {workflow: "same"},
      evaluation: {evaluatedAt: "2026-12-16T18:33:00Z",
        windowStart: "2026-12-16T18:18:00Z", windowEnd: "2026-12-16T18:33:00Z",
        observations: [
          {tag: "TankLevelPct", assetId: "tank-01", value: 51.2, unit: "percent", observedAt: "2026-12-16T18:30:20Z",
            provenance: {recordId: "second"}},
          {tag: "TankLevelPct", assetId: "tank-01", value: 50, unit: "percent", observedAt: "2026-12-16T18:30:00Z",
            provenance: {recordId: "first"}},
          {tag: "PumpState", assetId: "pump-01", value: 1, unit: "boolean", observedAt: "2026-12-16T18:30:20Z",
            provenance: {recordId: "second"}}
        ]},
      iq: {configuration: {version: 2, activeVersionVerified: false, approvalMode: "role-authorized-self-approval",
        assets: [{id: "tank-01", limits: [{tag: "TankLevelPct", minimum: 10, maximum: 95, unit: "percent"}]}]},
        context: {version: "1.0.0"},
        coverage: [{completeHistoryVerified: false, truncated: true}],
        evidence: {process: [{replayStatus: "unknown"}]}, gaps: [],
        knowledge: [{document: {documentId: "playbook", version: "1.0.2", approvalVerified: true}}]}
    },
    events: [{stage: "completed", at: "2026-12-16T18:33:00Z"}]
  };
  const original = JSON.stringify(receipt);
  const ui = harness([receipt]);
  await ui.node("show-result").click();
  const summary = ui.node("actual-readable-panel");
  assert.match(summary.textContent, /SectionMeaningData/);
  assert.match(summary.textContent, /6 records: 3 plant snapshots; 3 HMI collection-health records/);
  assert.match(summary.textContent, /6 of 6 records queryable/);
  assert.match(summary.textContent, /3 metric readings from 2 source process snapshots/);
  assert.match(summary.textContent, /Tank level \(tank-01\): 10 to 95 percent/);
  assert.match(summary.textContent, /self-approval \(not independent review\)/);
  assert.match(summary.textContent, /Tank level \(tank-01, percent\): 50 -> 51.2/);
  assert.match(summary.textContent, /Pump .*On \(1\)/);
  assert.match(summary.textContent, /playbook; version 1.0.2; approval verified: Yes/);
  assert.match(summary.textContent, /not independently verified/);
  assert.match(summary.textContent, /do not establish complete history/);
  assert.match(summary.textContent, /results were truncated/);
  assert.match(summary.textContent, /replay status is unknown/);
  assert.match(summary.textContent, /fingerprints match/);
  assert.match(summary.textContent, /Security assessment performed: No. Email submitted to service: No/);
  assert.match(summary.textContent, /2026-12-16 18:33:00.000 UTC/);
  assert.ok(summary.textContent.includes(receipt.assessment.result.summary));
  function tags(node) { return [node.tag, ...node.children.flatMap(tags)]; }
  assert.equal(tags(summary).includes("img"), false);
  assert.deepEqual(JSON.parse(ui.node("actual-details").textContent), receipt);
  assert.equal(JSON.stringify(receipt), original);
  assert.equal(ui.requests.length, 1);
});

test("Decision receipts show the deployment and policy hash, not a fictional Foundry version", async () => {
  const receipt = {runId: "decision-run", stage: "completed", passed: true,
    assessment: {assessmentInterface: "microsoft-decision-v1", agentVersion: null,
      modelDeployment: "target-monitoring-decision-1-1", policySha256: "a".repeat(64),
      modelInvocationPerformed: true,
      result: {outcome: "potential-concern", severity: "medium", summary: "Application-rendered Decision summary",
        evidenceIds: [], gaps: []}}};
  const ui = harness([receipt]);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-readable-panel").textContent, /Decision deployment: target-monitoring-decision-1-1/);
  assert.ok(ui.node("actual-readable-panel").textContent.includes("a".repeat(64)));
  assert.doesNotMatch(ui.node("actual-readable-panel").textContent, /Agent version:/);
  assert.deepEqual(JSON.parse(ui.node("actual-details").textContent), receipt);
  assert.equal(ui.requests.length, 1);
});

test("pending and failed receipts stay truthful and preserve independently expanded views", async () => {
  const pending = {runId: "run", scenario: "normal", stage: "awaiting-ingestion", passed: false,
    ingestion: {expected: 6, queryable: 0, complete: false}};
  const failed = {runId: "run", scenario: "normal", stage: "failed", passed: false,
    error: {type: "HttpResponseError", message: "Ingestion denied"}};
  const ui = harness([pending, failed]);
  ui.node("actual-raw-panel").open = true;
  await ui.node("show-result").click();
  assert.match(ui.node("actual-readable-panel").textContent, /Expectation: pending/);
  assert.match(ui.node("actual-readable-panel").textContent, /0 of 6 records queryable/);
  assert.match(ui.node("actual-readable-panel").textContent, /No assessment result returned/);
  assert.equal(ui.node("actual-raw-panel").open, true);
  assert.equal(ui.node("actual-readable-panel").open, false);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-readable-panel").textContent, /Expectation: not met/);
  assert.match(ui.node("actual-readable-panel").textContent, /HttpResponseError: Ingestion denied/);
  assert.equal(ui.node("actual-raw-panel").open, true);
  assert.equal(ui.node("actual-readable-panel").open, false);
  assert.equal(ui.node("actual-readable-panel").children[0].textContent, "Readable summary");
  assert.equal(ui.node("actual-raw-panel").children[0].textContent, "Raw JSON");
  assert.equal(ui.requests.every(request => !request.options.method), true);
});

test("changed or missing fingerprints are not described as an unchanged workflow", async () => {
  const ui = harness([{
    runId: "changed", stage: "failed-expectation", passed: false,
    assessment: {result: {outcome: "insufficient-evidence", summary: "Insufficient evidence",
      gaps: [{message: "Missing process readings"}]},
    before: {workflow: "before", configuration: "present"}, after: {workflow: "after"}}
  }]);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-readable-panel").textContent, /fingerprints differ or a comparison is missing/);
  assert.match(ui.node("actual-readable-panel").textContent, /Missing process readings/);
  assert.doesNotMatch(ui.node("actual-readable-panel").textContent, /fingerprints match/);
});

test("a fresh generation clears the old result and Show follows that new run without submitting again", async () => {
  const old = {runId: "old", stage: "completed", passed: true,
    assessment: {result: {outcome: "no-concern", summary: "Old assessment"}}};
  const active = {runId: "new", stage: "awaiting-ingestion", passed: false,
    ingestion: {expected: 6, queryable: 0, complete: false}};
  const complete = {...active, stage: "completed", passed: true,
    ingestion: {expected: 6, queryable: 6, complete: true},
    assessment: {result: {outcome: "no-concern", summary: "New assessment"}}};
  const responses = [old, old, {runId: "new", stage: "preflight"}, active, complete];
  const ui = harness(responses);
  await ui.node("show-result").click();
  assert.equal(ui.node("finding").textContent, "Old assessment");
  const generating = ui.node("generate").click();
  assert.equal(ui.node("actual-details").textContent, "");
  assert.doesNotMatch(ui.node("actual-readable-panel").textContent, /Old assessment/);
  assert.doesNotMatch(ui.node("finding").textContent, /Old assessment/);
  assert.equal(ui.node("show-result").disabled, true);
  await ui.node("generate").click();
  await ui.node("show-result").click();
  await generating;
  assert.equal(ui.node("normal").label.textContent, "Awaiting current run assessment");
  assert.equal(JSON.parse(ui.node("actual-details").textContent).runId, "new");
  assert.doesNotMatch(ui.node("actual-readable-panel").textContent, /Old assessment/);
  await ui.node("show-result").click();
  assert.equal(ui.node("finding").textContent, "New assessment");
  assert.equal(ui.node("generate").disabled, false);
  assert.equal(ui.requests.filter(request => request.options.method === "POST").length, 1);
  assert.equal(ui.timers.length, 0);
  responses.push(complete, {runId: "third", stage: "preflight"}, {runId: "third", stage: "preflight"});
  await ui.node("generate").click();
  const submissions = ui.requests.filter(request => request.options.method === "POST");
  assert.equal(submissions.length, 2);
  assert.equal(JSON.parse(submissions[1].options.body).previousRunId, "new");
  assert.equal(JSON.parse(ui.node("actual-details").textContent).runId, "third");
});

test("an older in-flight Show response cannot overwrite a newly generated run", async () => {
  let releaseOld;
  const delayed = new Promise(resolve => { releaseOld = resolve; });
  const ui = harness([
    () => delayed, null, {runId: "fresh", stage: "preflight"},
    {runId: "fresh", stage: "completed", passed: true,
      assessment: {result: {outcome: "no-concern", summary: "Fresh assessment"}}}
  ]);
  const oldRead = ui.node("show-result").click();
  await ui.node("generate").click();
  releaseOld({runId: "stale", stage: "completed", passed: true,
    assessment: {result: {outcome: "no-concern", summary: "Stale assessment"}}});
  await oldRead;
  assert.equal(ui.node("finding").textContent, "Fresh assessment");
  assert.equal(JSON.parse(ui.node("actual-details").textContent).runId, "fresh");
});

test("an uncertain fresh submission cannot display the previous result as its outcome", async () => {
  const old = {runId: "old", stage: "completed", passed: true,
    assessment: {result: {outcome: "no-concern", summary: "Old assessment"}}};
  const ui = harness([old, new Error("POST interrupted"), old,
    {runId: "new", stage: "completed", passed: true,
      assessment: {result: {outcome: "no-concern", summary: "Current assessment"}}}]);
  await ui.node("generate").click();
  await ui.node("show-result").click();
  assert.match(ui.node("actual-status").textContent, /new run is not confirmed.*previous run's result is not shown/);
  assert.equal(ui.node("actual-details").textContent, "");
  assert.equal(ui.node("generate").disabled, true);
  await ui.node("show-result").click();
  assert.equal(ui.node("finding").textContent, "Current assessment");
  assert.equal(ui.node("generate").disabled, false);
  assert.equal(ui.requests.filter(request => request.options.method === "POST").length, 1);
});

test("Generate cannot overlap an active run and repeated Show reads keep one polling timer", async () => {
  const active = {runId: "current", stage: "assessment-submitted", passed: false};
  const ui = harness([active, active, active]);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.requests[0].options.method, undefined);
  assert.equal(ui.node("generate").disabled, true);
  await ui.node("show-result").click();
  await ui.node("show-result").click();
  assert.equal(ui.timers.length, 1);
  assert.equal(ui.requests.every(request => !request.options.method), true);
});

test("Show with no generated run is read-only and an interrupted run cannot be regenerated", async () => {
  const ui = harness([null, {runId: "interrupted", stage: "upload-submitted", interrupted: true}]);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-status").textContent, /No generated run yet/);
  assert.equal(ui.timers.length, 0);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-status").textContent, /Interrupted run; outcome unconfirmed/);
  assert.equal(ui.node("generate").disabled, true);
  assert.equal(ui.timers.length, 0);
  assert.equal(ui.requests.every(request => !request.options.method), true);
});

test("gap scenario submits health-only selection and shows an evidence gate, never a healthy or model verdict", async () => {
  const missing = {code: "reading-missing", assetId: "tank-01", tag: "TankLevelPct"};
  const ui = harness([null, {runId: "gap-run", scenario: "gap", stage: "preflight"}, {
    runId: "gap-run", scenario: "gap", stage: "completed", passed: true,
    events: [{stage: "preflight", at: "2026-12-16T21:30:00Z"}, {stage: "completed", at: "2026-12-16T21:33:40Z"}],
    plan: {records: [{Kind: "hmi-health"}, {Kind: "hmi-health"}, {Kind: "hmi-health"}]},
    ingestion: {expected: 3, queryable: 3, complete: true},
    assessment: {
      modelInvocationPerformed: false,
      result: {outcome: "insufficient-evidence", severity: "none", summary: "Plant readings are required.",
        evidenceIds: [], gaps: [missing]},
      iq: {status: "partial", gaps: [{source: "process", code: "no-records-in-window"}], evidence: {process: [], health: []}},
      evaluation: {observations: []}
    }
  }]);
  ui.node("scenario").value = "gap";
  ui.node("scenario").dispatchEvent({type: "change"});
  assert.equal(ui.node("generate").disabled, false);
  await ui.node("generate").click();
  assert.equal(ui.requests[1].options.body, '{"scenario":"gap","previousRunId":null}');
  assert.match(ui.node("actual-readable-panel").textContent, /Missing Tank level reading for tank-01/);
  assert.match(ui.node("actual-readable-panel").textContent, /No plant process records in the assessment window/);
  assert.match(ui.node("actual-readable-panel").textContent, /production evidence gate.*without calling the model/);
  assert.match(ui.node("actual-readable-panel").textContent, /Model invocation performed: No/);
  assert.equal(ui.node("gap").label.textContent, "Selected: insufficient evidence");
  assert.equal(ui.node("gap").classList.contains("evidence-gap"), true);
  assert.equal(ui.node("gap").classList.contains("waiting"), false);
  assert.equal(ui.node("monitoring").classList.contains("waiting"), false);
  assert.equal(ui.node("iq").classList.contains("partial"), true);
  for (const id of ["case", "historical", "reader", "notice", "finding-node", "saved", "advisory", "human", "normal"]) {
    assert.equal(ui.node(id).classList.contains("skipped"), true, id);
    assert.equal(ui.node(id).classList.contains("waiting"), false, id);
  }
  for (const id of ["ingest", "context", "monitor", "validate", "decide", "gap"]) {
    assert.equal(ui.node(`e-${id}`).classList.contains("visited"), true, id);
  }
  for (const id of ["case", "historical", "normal", "initial"]) {
    assert.equal(ui.node(`e-${id}`).classList.contains("visited"), false, id);
  }
  assert.match(ui.node("actual-flow-status").textContent, /Assessment complete: insufficient evidence.*Not a healthy verdict.*without a model call/);
  assert.equal(ui.node("actual-flow-status").attributes["data-outcome"], "insufficient-evidence");
  assert.equal(ui.node("run-status").textContent, "Assessment complete: insufficient evidence");
  assert.equal(ui.node("progress").value, 1);
  assert.equal(ui.node("clock").textContent, "03:40");
  assert.equal(ui.timers.length, 0);
  assert.equal(ui.node("normal").label.textContent, "Not selected by actual assessment");
  assert.equal(ui.node("scenario").disabled, false);
  ui.node("scenario").value = "normal";
  ui.node("scenario").dispatchEvent({type: "change"});
  assert.equal(ui.requests.length, 3);
  assert.equal(ui.node("finding").textContent, "Plant readings are required.");
});

test("read-only restoration clears the prior terminal branch while following another run to completion", async () => {
  const ui = harness([{
    runId: "gap", scenario: "gap", stage: "completed", passed: true,
    assessment: {modelInvocationPerformed: false, iq: {status: "partial"},
      result: {outcome: "insufficient-evidence", summary: "Plant readings missing."}}
  }, {
    runId: "next", scenario: "normal", stage: "assessment-submitted"
  }, {
    runId: "next", scenario: "normal", stage: "completed", passed: true,
    assessment: {result: {outcome: "no-concern", summary: "No concern in the assessed window."}}
  }]);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-flow-status").textContent, /Record evidence gap selected/);
  assert.equal(ui.node("e-gap").classList.contains("visited"), true);
  await ui.node("show-result").click();
  assert.equal(ui.node("e-gap").classList.contains("visited"), false);
  assert.equal(ui.node("gap").classList.contains("evidence-gap"), false);
  assert.equal(ui.node("gap").classList.contains("waiting"), true);
  assert.equal(ui.node("progress").value, 0);
  assert.doesNotMatch(ui.node("actual-flow-status").textContent, /Record evidence gap selected/);
  await ui.node("show-result").click();
  assert.equal(ui.node("gap").classList.contains("skipped"), true);
  assert.equal(ui.node("gap").classList.contains("waiting"), false);
  assert.equal(ui.node("normal").classList.contains("done"), true);
  assert.equal(ui.node("e-normal").classList.contains("visited"), true);
  assert.equal(ui.node("e-gap").classList.contains("visited"), false);
  assert.equal(ui.node("run-status").textContent, "Assessment complete: no concern");
  assert.equal(ui.node("progress").value, 1);
  assert.equal(ui.timers.length, 0);
  assert.equal(ui.requests.length, 3);
  assert.ok(ui.requests.every(request => !request.options.method));
});

test("health-only runs show existing plant context and the actual decision rather than forcing insufficient evidence", async () => {
  const ui = harness([{
    runId: "context-run", scenario: "gap", stage: "completed", passed: null,
    plan: {records: [{Kind: "hmi-health"}, {Kind: "hmi-health"}, {Kind: "hmi-health"}]},
    assessment: {
      modelInvocationPerformed: true,
      expectation: {status: "context-dependent", reason: "Existing plant readings are present."},
      evidenceContext: {generatedProcessRecords: 0, generatedHealthRecords: 3, existingProcessRecords: 3,
        existingHealthRecords: 6, assessedProcessRecords: 3, assessedHealthRecords: 9},
      result: {outcome: "no-concern", summary: "Existing plant readings support this result.", gaps: [], evidenceIds: []},
      iq: {status: "available", evidence: {health: [
        ...Array.from({length: 3}, () => ({freshness: "fresh"})),
        ...Array.from({length: 6}, () => ({freshness: "stale"}))
      ]}}
    }
  }]);
  await ui.node("show-result").click();
  const summary = ui.node("actual-readable-panel").textContent;
  assert.match(summary, /context-dependent \(existing plant readings present\)/);
  assert.match(summary, /New batch: 0 plant and 3 health/);
  assert.match(summary, /Existing returned context: 3 plant and 6 health/);
  assert.match(summary, /Health freshness: 3 fresh; 6 stale/);
  assert.match(summary, /Model invocation performed: Yes/);
  assert.doesNotMatch(summary, /Expectation: passed|Expectation: not met/);
  assert.equal(ui.node("normal").label.textContent, "Actual validated no-concern");
  assert.equal(ui.node("gap").label.textContent, "Not selected by actual assessment");
  assert.equal(ui.node("generate").disabled, false);
  assert.equal(ui.requests.length, 1);
});
