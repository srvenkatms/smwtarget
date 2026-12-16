const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const {readFileSync} = require("node:fs");
const source = readFileSync(require("node:path").join(__dirname, "../tools/accelerator_test/harness.js"), "utf8");

function harness(responses = []) {
  const nodes = new Map(), requests = [], timers = [];
  function createNode(tag = "div") {
    let id, text = "";
    const classes = new Set();
    return {
      tag, children: [], attributes: {}, hidden: false,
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
      value.value = id === "harness-token" ? "session-token" : "";
    }
    return nodes.get(id);
  }
  const document = {getElementById: node, querySelector: node, createElement: createNode};
  vm.runInNewContext(source, {
    document, window: {addEventListener() {}}, Event: class {constructor(type) {this.type = type;}},
    setTimeout: callback => timers.push(callback),
    fetch: async (url, options) => {
      requests.push({url, options});
      assert.ok(responses.length, "Unexpected network request");
      const value = responses.shift();
      if (value instanceof Error) throw value;
      const status = value?.httpStatus ?? 200;
      return {ok: status >= 200 && status < 300, status, json: async () => value};
    }
  });
  return {node, requests, timers};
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
  assert.equal(ui.requests[1].options.body, '{"scenario":"normal"}');
  assert.equal(ui.requests[1].options.headers["X-Harness-Token"], "session-token");
  assert.equal(ui.node("finding").textContent, "Actual validated result");
  assert.equal(ui.node("iq").label.textContent, "Real IQ package returned");
  assert.equal(ui.node("case-count").textContent, "Not exercised");
  assert.equal(ui.node("play").disabled, true);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 3);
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
  assert.equal(ui.node("generate").disabled, true);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 1);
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

test("Generate after a reload recovers the existing failure without submitting records", async () => {
  const ui = harness([{
    runId: "existing-run", stage: "failed", passed: false,
    error: {message: "Operator lacks DCR ingestion permission"}
  }]);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.requests[0].options.method, undefined);
  assert.match(ui.node("actual-status").textContent, /Existing run recovered; no new records submitted/);
  assert.match(ui.node("actual-status").textContent, /Operator lacks DCR ingestion permission/);
  assert.equal(ui.node("generate").disabled, true);
  assert.equal(ui.timers.length, 0);
});

test("a concurrent-tab 409 recovers the winning run without retrying the submission", async () => {
  const ui = harness([
    null,
    {httpStatus: 409},
    {runId: "other-tab-run", stage: "awaiting-ingestion", ingestion: {queryable: 0}}
  ]);
  await ui.node("generate").click();
  assert.deepEqual(ui.requests.map(request => request.options.method || "GET"), ["GET", "POST", "GET"]);
  assert.match(ui.node("actual-status").textContent, /Existing run recovered.*other-tab-run/);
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

test("readable and raw tabs are keyboard accessible and never initiate requests", () => {
  const ui = harness();
  const summary = ui.node("actual-readable-panel"), raw = ui.node("actual-raw-panel");
  const summaryTab = ui.node("actual-readable-tab"), rawTab = ui.node("actual-raw-tab");
  assert.equal(summary.hidden, false);
  assert.equal(raw.hidden, true);
  assert.equal(summaryTab.attributes["aria-selected"], "true");
  assert.equal(rawTab.attributes["aria-controls"], raw.id);
  assert.equal(raw.attributes["aria-labelledby"], rawTab.id);
  assert.equal(rawTab.tabIndex, -1);
  let prevented = false;
  summaryTab.dispatchEvent({type: "keydown", key: "ArrowRight", preventDefault() { prevented = true; }});
  assert.equal(prevented, true);
  assert.equal(raw.hidden, false);
  assert.equal(summary.hidden, true);
  assert.equal(rawTab.focused, true);
  assert.equal(rawTab.classList.contains("primary"), true);
  rawTab.dispatchEvent({type: "keydown", key: "Home", preventDefault() {}});
  assert.equal(summary.hidden, false);
  rawTab.click();
  assert.equal(raw.hidden, false);
  summaryTab.click();
  assert.equal(raw.hidden, true);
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
  assert.match(summary.textContent, /Security assessment performed: No. Email sent: No/);
  assert.match(summary.textContent, /2026-12-16 18:33:00.000 UTC/);
  assert.ok(summary.textContent.includes(receipt.assessment.result.summary));
  function tags(node) { return [node.tag, ...node.children.flatMap(tags)]; }
  assert.equal(tags(summary).includes("img"), false);
  assert.deepEqual(JSON.parse(ui.node("actual-details").textContent), receipt);
  assert.equal(JSON.stringify(receipt), original);
  assert.equal(ui.requests.length, 1);
});

test("pending and failed receipts never become successful summaries and preserve the selected tab", async () => {
  const pending = {runId: "run", scenario: "normal", stage: "awaiting-ingestion", passed: false,
    ingestion: {expected: 6, queryable: 0, complete: false}};
  const failed = {runId: "run", scenario: "normal", stage: "failed", passed: false,
    error: {type: "HttpResponseError", message: "Ingestion denied"}};
  const ui = harness([pending, failed]);
  ui.node("actual-raw-tab").click();
  await ui.node("show-result").click();
  assert.match(ui.node("actual-readable-panel").textContent, /Expectation: pending/);
  assert.match(ui.node("actual-readable-panel").textContent, /0 of 6 records queryable/);
  assert.match(ui.node("actual-readable-panel").textContent, /No assessment result returned/);
  assert.equal(ui.node("actual-raw-panel").hidden, false);
  await ui.node("show-result").click();
  assert.match(ui.node("actual-readable-panel").textContent, /Expectation: not met/);
  assert.match(ui.node("actual-readable-panel").textContent, /HttpResponseError: Ingestion denied/);
  assert.equal(ui.node("actual-raw-panel").hidden, false);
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
