const test = require("node:test");
const assert = require("node:assert/strict");
const {create} = require("../site/target/static/simulation_data.js");
const vm = require("node:vm"), fs = require("node:fs"), path = require("node:path");
global.SyntheticData = require("../site/target/static/synthetic_data.js");
const utilityId = "utility-demo-001";
const first = "11111111-2222-4333-8444-555555555555", second = "22222222-2222-4333-8444-555555555555";
const run = (runId, scenario = "normal", status = "upload-accepted") => ({runId, scenario, status});
const saved = (entry = null, runs = entry ? [entry] : []) => ({
  utilityId, run: entry, runs, latestRunId: runs.at(-1)?.runId || null});
const receipt = value => value.node("receipt").children.map(item => item.textContent).join(" ");
test("full real diagram uses saved model/tool/draft/human receipts and clears all on run change", async () => {
  const taskId = "33333333-2222-4333-8444-555555555555", caseId = "44444444-2222-4333-8444-555555555555";
  const value = ui([{...saved({...run(second, "concern"), configurationVersion: 3},
    [{...run(first, "gap"), configurationVersion: 3}, {...run(second, "concern"), configurationVersion: 3}]),
    executionAuthority: true, ingestion: {expected: 6, queryable: 6, complete: true},
    execution: {taskId, runId: second, configurationVersion: 3, status: "completed", terminal: true,
      cases: [{id: caseId, creation: "new"}], assessmentStatus: "potential-concern", notifications: [],
      followup: {status: "awaiting-human-review", stages: {
        historical: {status: "completed", agentVersion: "3", toolTrace: [{status: "completed"}],
          result: {outcome: "potential-concern"}},
        operatorCoach: {status: "completed"}, responseCoordinator: {status: "completed"},
        exposureAssessment: {status: "completed"}},
        case: {followUp: {draft: {reviewRequired: true}}}},
      humanReview: {status: "pending", reason: "Actual independent human review required"}}}], {diagram: true});
  value.panel.configureWorkflow({syntheticWorkflowEnabled: true});
  await value.panel.connect(true, ["view", "test-generate"]);
  value.node("mode").value = "real";
  await value.node("mode").events.change();
  assert.equal(value.diagram("historical-status").textContent, "completed");
  assert.match(value.diagram("reader-status").textContent, /1 actual scoped IQ/);
  assert.match(value.diagram("saved-status").textContent, /Immutable advisory draft saved/);
  assert.match(value.diagram("advisory-status").textContent, /exposureAssessment: completed/);
  assert.equal(value.diagram("human-status").textContent, "pending");
  value.node("run").value = first;
  value.node("run").events.change();
  for (const id of ["historical", "reader", "finding-node", "saved", "advisory", "human"])
    assert.doesNotMatch(value.diagram(id + "-status").textContent, /completed|draft saved|^pending$/);
  assert.equal(value.diagram("notice-count").textContent, "Not read");
  assert.equal(value.calls.length, 1);
});
test("interrupted execution never re-enables Start from an expired observation", async () => {
  const value = ui([{...saved({...run(first), configurationVersion: 3}), executionAuthority: true,
    execution: {taskId: "33333333-2222-4333-8444-555555555555", runId: first, configurationVersion: 3,
      status: "waiting-ingestion", terminal: true, interrupted: true, cases: [], notifications: []}}]);
  value.panel.configureWorkflow({syntheticWorkflowEnabled: true});
  await value.panel.connect(true, ["view", "test-generate"]);
  value.node("mode").value = "real";
  await value.node("mode").events.change();
  value.node("recipient").value = "preview-approved@example.test";
  value.confirm();
  assert.equal(value.node("generate").disabled, true);
  assert.match(value.node("generate-reason").textContent, /interrupted/);
  assert.equal(value.calls.length, 1);
});
test("unchecked authorization is explained and the exact saved receipt is readable without submitting", async () => {
  const entry = {...run(first), submittedAt: "2026-12-29T21:11:15Z"};
  const value = ui([{...saved(entry), ingestion: {expected: 6, queryable: 0, complete: false},
    assessment: {status: "blocked", reason: "Monitoring scheduling is disabled."},
    notifications: {status: "blocked", reason: "Monitoring notifications are disabled."}}]);
  await value.panel.connect(true, ["view", "test-generate"]);
  assert.equal(value.node("generate").disabled, true);
  assert.match(value.node("generate-reason").textContent, /authorization box/);
  assert.match(receipt(value), /0 of 6 exact records queryable/);
  assert.match(receipt(value), /Assessment Blocked: Monitoring scheduling is disabled/);
  assert.match(receipt(value), /Notifications Blocked: Monitoring notifications are disabled/);
  assert.match(receipt(value), new RegExp(first));
  value.confirm();
  assert.equal(value.node("generate").disabled, false);
  assert.match(value.node("generate-reason").textContent, /Ready/);
  assert.equal(value.calls.length, 1);
  assert.ok(value.calls.every(call => !call.body));
});
test("Sync simulation evidence and Signals links both reach the supported same-run workspace", async () => {
  const value = ui([{...saved(run(first)), utilityId:"utility-sync"}]);
  await value.panel.connect(true, ["view"], "utility-sync");
  for (const name of ["evidence", "signals"])
    assert.equal(value.node(name).href, `/utilities/utility-sync/?runId=${first}#signals`);
  assert.ok(value.calls.every(call => !call.body));
});
function ui(responses, {diagram = false} = {}) {
  const nodes = new Map(), calls = [];
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {value: "", disabled: false, checked: false, hidden: false,
      textContent: "", children: [], events: {},
      classList: {add() {}, remove() {}},
      querySelector() { return node(id + "-status"); },
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; },
      addEventListener(name, fn) { this.events[name] = fn; }});
    return nodes.get(id);
  }
  node("scenario").value = "normal";
  const panel = create({getElementById: node,
    querySelectorAll: selector => diagram && selector === ".node"
      ? ["sources", "evidence", "monitoring", "validation", "case", "notice", "historical",
        "reader", "finding-node", "saved", "advisory", "human"].map(node) : [],
    createElement: () => ({textContent: "", children: [], append(...values) {
      this.children.push(...values);
      this.textContent += values.map(value => typeof value === "string" ? value : value.textContent).join("");
    }})}, async (path, body) => {
    calls.push({path, body});
    const result = responses.shift();
    if (result instanceof Error) throw result;
    return typeof result === "function" ? result(path, body) : result;
  }, "/administration");
  return {panel, calls, node: name => node("utility-" + name), diagram: node,
    select(value) { node("scenario").value = value; node("scenario").events.change(); },
    confirm() { node("utility-confirm").checked = true; node("utility-confirm").events.change(); }};
}
test("real mode is default-off and never submits through the old ingestion action", async () => {
    const value = ui([]);
    value.panel.configureWorkflow({syntheticWorkflowEnabled: false});
    await value.panel.connect(true, ["view", "test-generate"]);
    value.node("mode").value = "real";
    await value.node("mode").events.change();
    value.confirm();
    assert.equal(value.node("generate").disabled, true);
    assert.match(value.node("generate-reason").textContent, /not configured/);
    assert.equal(value.calls.length, 0);
  });
test("one real start uses fresh recipient consent and renders exact task and service receipts", async t => {
    let submitted;
    const taskId = "33333333-2222-4333-8444-555555555555";
    const value = ui([
      {...saved(), execution: null, executionAuthority: true},
      (_path, body) => {
        submitted = {...body};
        return {utilityId, run: {...run(body.runId), configurationVersion: 3},
          execution: {taskId, runId: body.runId, configurationVersion: 3,
            status: "waiting-ingestion", assessmentStatus: "waiting-ingestion", terminal: false,
            cases: [], notifications: []}};
      },
      () => ({...saved({...run(submitted.runId), configurationVersion: 3}),
        executionAuthority: true, ingestion: {expected: 6, queryable: 6, complete: true},
        execution: {taskId, runId: submitted.runId, configurationVersion: 3, status: "completed",
          assessmentStatus: "potential-concern", terminal: true,
          cases: [{id: first, creation: "new"}],
          notifications: [{messageId: second, status: "submitted", serviceStatus: "Succeeded",
            reason: "Recipient delivery remains unverified"}],
          followup: {status: "blocked", reason: "Original-case continuation requires separate authority"},
          humanReview: {status: "not-recorded", reason: "Actual person required"}}}),
      () => ({utilityId, syntheticRunId: submitted.runId, records: []}),
      () => ({utilityId, syntheticRunId: submitted.runId, concerns: []}),
    ]);
    t.after(() => value.panel.pause());
    value.panel.configureWorkflow({syntheticWorkflowEnabled: true});
    await value.panel.connect(true, ["view", "test-generate"]);
    value.node("mode").value = "real";
    await value.node("mode").events.change();
    value.node("recipient").value = "explicit-fixture@example.test";
    value.node("recipient").events.input();
    value.confirm();
    assert.equal(value.node("generate").disabled, false);
    await value.node("generate").events.click();
    value.panel.pause();
    assert.equal(value.calls.filter(call => call.body).length, 1);
    assert.match(value.calls[1].path, /synthetic-workflow$/);
    assert.equal(submitted.recipient, "explicit-fixture@example.test");
    assert.equal(value.node("confirm").checked, false);
    assert.equal(value.node("generate").disabled, true);
    await value.node("read").events.click();
    assert.match(receipt(value), new RegExp(taskId));
    assert.match(receipt(value), /submitted \/ service Succeeded/);
    assert.match(receipt(value), /delivery remains unverified/);
    assert.match(receipt(value), /Historical\/advisory blocked/);
    assert.match(receipt(value), /Human review not-recorded/);
    const links = value.node("receipt").children.flatMap(row => row.children || [])
      .filter(row => row?.href);
    assert.equal(links[0].href, `/cases/?utilityId=${utilityId}&source=monitoring&caseId=${first}`);
    assert.equal(value.calls.filter(call => call.body).length, 1);
    value.panel.pause();
  });
test("changing real run clears every diagram receipt and counter before the next read", async () => {
  const entries = [run(first, "gap"), {...run(second, "concern"), configurationVersion: 3}];
  const value = ui([{...saved(entries[1], entries), executionAuthority: true,
    ingestion: {expected: 6, queryable: 6, complete: true},
    execution: {taskId: "33333333-2222-4333-8444-555555555555", runId: second,
      configurationVersion: 3, status: "completed", terminal: true,
      assessmentStatus: "potential-concern", cases: [{id: first, creation: "new"}],
      notifications: [{messageId: second, status: "submitted", serviceStatus: "Succeeded"}]}}],
    {diagram: true});
  value.panel.configureWorkflow({syntheticWorkflowEnabled: true});
  await value.panel.connect(true, ["view", "test-generate"]);
  value.node("mode").value = "real";
  await value.node("mode").events.change();
  assert.equal(value.diagram("record-count").textContent, 6);
  assert.equal(value.diagram("case-count").textContent, 1);
  assert.match(value.diagram("validation-status").textContent, /Saved outcome applied/);
  value.node("run").value = first;
  value.node("run").events.change();
  assert.equal(value.node("receipt").children.length, 0);
  for (const id of ["record-count", "case-count", "notice-count"])
    assert.equal(value.diagram(id).textContent, "Not read");
  assert.equal(value.node("generate").disabled, true);
  assert.equal(value.calls.length, 1);
});
async function selectedPage(search, utilities, options = {}) {
  const nodes = new Map(), calls = [], events = {};
  let signins = 0;
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {value: id === "scenario" ? "normal" : "", disabled: id.startsWith("utility-"), checked: false,
      textContent: "", children: [], events: {}, addEventListener(name, callback) { this.events[name] = callback; },
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; }});
    return nodes.get(id);
  }
  const responses = [
    {authMode: "server-session", syntheticDataEnabled: true, syntheticUtilities: [utilityId, "utility-sync"]},
    {utilities: utilities.map(utilityId => ({utilityId, permissions: ["view", "test-generate"]}))},
    {utilityId: "utility-sync", run: null, runs: [], latestRunId: null},
  ];
  await vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../site/target/static/simulation_data.js"), "utf8"), {
    module: {exports: {}}, SyntheticData, URLSearchParams, AbortSignal, setTimeout, clearTimeout,
    document: {getElementById: node, createElement: () => ({})},
    window: {location: {pathname: "/administration/simulation", search},
      addEventListener(name, callback) { events[name] = callback; }},
    WaterGuardSession: {options: value => value, connect: async () => {
      if (options.failAt === "session") throw new Error("Session discovery unavailable.");
      return options.authenticated === false ? null : {csrfToken: "fixture"};
    }, signIn() { signins++; }},
    fetch: async (url, request) => {
      calls.push({url, options: request});
      if (options.failAt === "configuration") throw new Error("Configuration discovery unavailable.");
      return {ok: true, json: async () => responses.shift()};
    },
  });
  return {calls, node, events, get signins() { return signins; }};
}
test("configuration or session discovery failure leaves sign-in usable without enabling real-data controls", async () => {
  for (const failAt of ["configuration", "session"]) {
    const value = await selectedPage("", [utilityId], {failAt});
    assert.equal(value.node("utility-signin").disabled, false);
    assert.match(value.node("utility-status").textContent, /discovery unavailable.*No upload started or retried/);
    for (const name of ["generate", "read", "confirm", "run", "selection"])
      assert.equal(value.node("utility-" + name).disabled, true);
    for (const name of ["play", "step", "reset", "scenario", "speed"])
      assert.equal(value.node(name).disabled, false);
    value.node("utility-signin").events.click();
    assert.equal(value.signins, 1);
    assert.ok(value.calls.every(call => call.options.method === "GET"));
  }
});
test("session failure after connection restores sign-in but clears all real-data authority", async () => {
  const value = await selectedPage("?utilityId=utility-sync", [utilityId, "utility-sync"]);
  assert.equal(value.node("utility-signin").disabled, true);
  assert.equal(value.node("utility-read").disabled, false);
  value.events["waterguard-session-unavailable"]();
  assert.equal(value.node("utility-signin").disabled, false);
  assert.match(value.node("utility-status").textContent, /Session service unavailable/);
  for (const name of ["generate", "read", "confirm", "run"])
    assert.equal(value.node("utility-" + name).disabled, true);
  assert.equal(value.node("utility-confirm").checked, false);
  assert.equal(value.node("utility-result").textContent, "");
  assert.ok(value.calls.every(call => call.options.method === "GET"));
});
test("explicit unavailable or ambiguous utility selection fails closed rather than defaulting to demo", async () => {
  for (const search of ["?utilityId=utility-sync", "?utilityId=utility-other",
    "?utilityId=utility-demo-001&utilityId=utility-sync", "?utilityId="]) {
    const value = await selectedPage(search, [utilityId]);
    assert.equal(value.calls.length, 2);
    assert.ok(value.calls.every(call => call.options.method === "GET"));
    assert.equal(value.node("utility-selection").disabled, true);
    assert.equal(value.node("utility-generate").disabled, true);
    assert.match(value.node("utility-status").textContent, /No other utility was selected/);
  }
});
test("explicit Utility-Sync selection in demo mode makes no generator reads", async () => {
  const value = await selectedPage("?utilityId=utility-sync", [utilityId, "utility-sync"]);
  assert.equal(value.node("utility-selection").value, "utility-sync");
  assert.equal(value.calls.length, 2);
  assert.ok(value.calls.every(call => call.options.method === "GET"));
  assert.equal(value.node("utility-confirm").checked, false);
});
test("disabled feature, missing utility and view-only access never gain generation authority", async () => {
  const value = ui([saved()]);
  await value.panel.connect(false, ["view", "test-generate"]);
  assert.match(value.node("generate-reason").textContent, /ingestion is disabled/);
  await value.panel.connect(true, []);
  assert.match(value.node("generate-reason").textContent, /No assigned lab utility view permission/);
  assert.equal(value.calls.length, 0);
  await value.panel.connect(true, ["view"]);
  value.confirm();
  assert.equal(value.node("generate").disabled, true);
  assert.equal(value.node("read").disabled, false);
  assert.match(value.node("generate-reason").textContent, /test-generate permission/);
  assert.equal(value.calls.length, 1);
  assert.ok(value.calls.every(call => !call.body));
});
test("selected real scenario requires fresh confirmation; unsupported security demo never uploads", async () => {
  const value = ui([saved(), (path, body) => saved(run(body.runId, body.scenario))]);
  await value.panel.connect(true, ["view", "test-generate"]);
  value.confirm();
  assert.equal(value.node("generate").disabled, false);
  value.select("sentinel-design"); value.confirm();
  assert.equal(value.node("generate").disabled, true);
  assert.match(value.node("generate-reason").textContent, /animation-only/);
  value.select("concern");
  assert.equal(value.node("generate").disabled, true);
  value.confirm();
  await value.node("generate").events.click();
  assert.equal(value.calls[1].body.scenario, "concern");
  assert.equal(value.calls[1].body.previousRunId, null);
  assert.match(value.node("status").textContent, /Ingestion is not yet verified/);
  assert.ok(!value.node("result").textContent.includes("delivered"));
});
test("historical run selection reads that run while admission remains tied to latest run", async () => {
  const one = run(first, "gap"), two = run(second, "concern");
  const value = ui([saved(two, [one, two]), saved(one, [one, two]),
    {utilityId, syntheticRunId: first, records: []}, {utilityId, syntheticRunId: first, concerns: [], visibility: {status: "paused"}},
    (path, body) => saved(run(body.runId, body.scenario))]);
  await value.panel.connect(true, ["view", "test-generate"]);
  value.node("run").value = first; value.node("run").events.change();
  assert.equal(value.node("result").textContent, "");
  assert.equal(receipt(value), "");
  await value.node("read").events.click();
  assert.match(value.calls[1].path, new RegExp("runId=" + first));
  assert.match(value.calls[2].path, /\/evidence\?windowMinutes=60&runId=/);
  assert.match(value.calls[3].path, /\/signals\?windowMinutes=60&runId=/);
  assert.match(value.node("result").textContent, /"status": "paused"/);
  assert.match(receipt(value), new RegExp("Selected run " + first));
  assert.match(value.node("selection-state").textContent, new RegExp("older saved run.*" + second));
  assert.equal(value.node("evidence").href, `/?runId=${first}#process`);
  value.confirm(); await value.node("generate").events.click();
  assert.equal(value.calls[4].body.previousRunId, second);
});
test("uncertain POST and duplicate click never replay; Reset/demo cannot clear the durable run", async () => {
  const value = ui([saved(), new Error("transport timeout"),
    path => saved(run(path.split("runId=")[1], "normal", "upload-outcome-unknown")),
    new Error("Evidence.Reader missing"), new Error("Evidence utility access denied")]);
  await value.panel.connect(true, ["view", "test-generate"]);
  value.confirm();
  await Promise.all([value.node("generate").events.click(), value.node("generate").events.click()]);
  assert.equal(value.calls.filter(call => call.body).length, 1);
  const id = value.calls[1].body.runId;
  value.select("normal"); value.confirm();
  assert.equal(value.node("generate").disabled, true);
  assert.match(value.node("generate-reason").textContent, /Latest submission outcome is unknown/);
  await value.node("read").events.click();
  assert.match(value.calls[2].path, new RegExp(id));
  assert.match(value.node("result").textContent, /Evidence.Reader missing/);
  assert.match(receipt(value), /Process evidence Unavailable: Evidence.Reader missing/);
  assert.equal(value.node("generate").disabled, true);
});
test("read failures and late responses cannot fabricate data or revive signed-out controls", async () => {
  const failure = ui([new Error("Cosmos unavailable")]);
  await failure.panel.connect(true, ["view", "test-generate"]);
  assert.equal(failure.node("generate").disabled, true);
  assert.equal(failure.node("result").textContent, "");
  assert.equal(receipt(failure), "");
  assert.match(failure.node("generate-reason").textContent, /Saved-run read failed: Cosmos unavailable/);
  let resolve;
  const value = ui([() => new Promise(done => { resolve = done; })]);
  const pending = value.panel.connect(true, ["view", "test-generate"]);
  value.panel.clear(); resolve(saved(run(first))); await pending;
  assert.equal(value.node("generate").disabled, true);
  assert.equal(value.node("result").textContent, "");
  assert.equal(receipt(value), "");
});
test("pending read and submission show actual activity next to the button, not animation progress", async () => {
  let readDone, postDone;
  const value = ui([() => new Promise(resolve => { readDone = resolve; }),
    (_, body) => new Promise(resolve => { postDone = () => resolve(saved(run(body.runId))); })]);
  const connecting = value.panel.connect(true, ["view", "test-generate"]);
  assert.match(value.node("generate-reason").textContent, /Reading the saved run/);
  readDone(saved()); await connecting; value.confirm();
  const submitting = value.node("generate").events.click();
  assert.match(value.node("generate-reason").textContent, /Submitting one real synthetic batch/);
  assert.match(value.node("selection-state").textContent, /New run .*awaiting/);
  assert.equal(value.node("generate").disabled, true);
  assert.equal(receipt(value), "");
  postDone(); await submitting;
  assert.equal(value.calls.filter(call => call.body).length, 1);
});
test("server capacity errors remain explicit uncertain holds without another POST", async () => {
  const value = ui([saved(), new Error("Synthetic run capacity reached; nothing was evicted")]);
  await value.panel.connect(true, ["view", "test-generate"]); value.confirm();
  await value.node("generate").events.click(); value.confirm();
  assert.match(value.node("generate-reason").textContent, /outcome is unknown.*capacity reached/);
  assert.match(receipt(value), /Submission outcome unknown/);
  assert.match(receipt(value), /Ingestion Unavailable/);
  assert.equal(value.node("generate").disabled, true);
  assert.equal(value.calls.filter(call => call.body).length, 1);
});
test("missing receipts do not imply assessments or notification delivery; actual outcomes remain saved", async () => {
  const value = ui([saved(run(first))]);
  await value.panel.connect(true, ["view"]);
  assert.match(receipt(value), /Assessment Unavailable: no status receipt/);
  assert.match(receipt(value), /Notifications Unavailable: no status receipt/);
  assert.doesNotMatch(receipt(value), /delivered|finding|healthy/);
  const evaluated = ui([{...saved(run(first)), ingestion: {expected: 6, queryable: 6, complete: true},
    assessment: {status: "evaluated", reason: "Saved worker results cite selected EventIds.",
      evaluations: [{outcome: "potential-concern", completedAt: "2027-01-02T01:55:39Z"}]},
    notifications: {status: "not-evaluated", reason: "No delivery receipt has been correlated."}}]);
  await evaluated.panel.connect(true, ["view"]);
  assert.match(receipt(evaluated), /6 of 6 exact records queryable/);
  assert.match(receipt(evaluated), /Potential concern/);
  assert.match(receipt(evaluated), /not a plant-safety or delivery confirmation/);
  assert.match(receipt(evaluated), /Notifications Not evaluated: No delivery receipt/);
});
test("foreign selected-run results are not displayed as actual telemetry or Signals", async () => {
  const value = ui([saved(run(first)), saved(run(first)),
    {utilityId, syntheticRunId: second, records: [{fake: true}]},
    {utilityId: "utility-foreign", syntheticRunId: first, concerns: [{fake: true}]}]);
  await value.panel.connect(true, ["view"]);
  await value.node("read").events.click();
  const shown = JSON.parse(value.node("result").textContent);
  assert.equal(shown.portalEvidence.status, "unavailable");
  assert.equal(shown.portalSignals.status, "unavailable");
  assert.ok(!value.node("result").textContent.includes('"fake"'));
});
