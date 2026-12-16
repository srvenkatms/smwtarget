const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const {readFileSync} = require("node:fs");
const source = readFileSync(require("node:path").join(__dirname, "../tools/accelerator_test/harness.js"), "utf8");

function harness(responses = []) {
  const nodes = new Map(), requests = [], timers = [];
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {
      value: id === "harness-token" ? "session-token" : "",
      textContent: "", disabled: false, events: {}, clicks: 0,
      classList: {remove() {}, add() {}},
      querySelector() { return this.label ||= {textContent: ""}; },
      querySelectorAll() { return this.descriptions ||= [{}, {}, {}]; },
      addEventListener(name, callback) { this.events[name] = callback; },
      dispatchEvent(event) { this.events[event.type]?.(event); },
      click() { this.clicks++; return this.events.click?.(); }
    });
    return nodes.get(id);
  }
  const document = {getElementById: node, querySelector: node};
  vm.runInNewContext(source, {
    document, window: {addEventListener() {}}, Event: class {constructor(type) {this.type = type;}},
    setTimeout: callback => timers.push(callback),
    fetch: async (url, options) => {
      requests.push({url, options});
      const value = responses.shift();
      if (value instanceof Error) throw value;
      assert.ok(value, "Unexpected network request");
      return {ok: true, json: async () => value};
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
    {runId: "run", stage: "preflight"},
    {runId: "run", stage: "completed", passed: true, ingestion: {queryable: 6, complete: true},
      assessment: {result: {outcome: "no-concern", summary: "Actual validated result"}}}
  ]);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.requests[0].options.method, "POST");
  assert.equal(ui.requests[0].options.body, '{"scenario":"normal"}');
  assert.equal(ui.requests[0].options.headers["X-Harness-Token"], "session-token");
  assert.equal(ui.node("finding").textContent, "Actual validated result");
  assert.equal(ui.node("iq").label.textContent, "Real IQ package returned");
  assert.equal(ui.node("case-count").textContent, "Not exercised");
  assert.equal(ui.node("play").disabled, true);
  await ui.node("generate").click();
  assert.equal(ui.requests.length, 2);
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
  assert.equal(ui.node("record-count").textContent, 0);
  assert.notEqual(ui.node("normal").label?.textContent, "Actual validated no-concern");
  assert.equal(ui.timers.length, 0);
});
