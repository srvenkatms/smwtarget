const test = require("node:test");
const assert = require("node:assert/strict");
const {create, validate} = require("../site/target/static/synthetic_data.js");
const utility = "utility-demo-001", runId = "11111111-2222-4333-8444-555555555555";
function ui(responses) {
  const nodes = new Map(), calls = [];
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {disabled: false, hidden: false, checked: false,
      value: "normal", textContent: "", events: {}, addEventListener(name, fn) { this.events[name] = fn; }});
    return nodes.get(id);
  }
  const panel = create({getElementById: node}, async (path, body) => {
    calls.push({path, body});
    const response = responses.shift();
    if (response instanceof Error) throw response;
    return typeof response === "function" ? response() : response;
  }, "/administration");
  return {panel, node: name => node("synthetic-" + name), calls};
}
test("page/connect/refresh never generate; explicit authority and confirmation required", async () => {
  const value = ui([{utilityId: utility, run: null}, {utilityId: utility, run: null}]);
  assert.equal(value.calls.length, 0);
  assert.equal(value.node("generate").disabled, true);
  await value.panel.connect(utility, ["view", "edit"]);
  assert.equal(value.calls.length, 1);
  await value.panel.connect(utility, ["view", "test-generate"]);
  assert.equal(value.calls.length, 2);
  assert.equal(value.calls[0].body, undefined);
  assert.equal(value.node("generate").disabled, true);
  value.node("confirm").checked = true; value.node("confirm").events.change();
  assert.equal(value.node("generate").disabled, false);
  value.panel.clear();
  assert.equal(value.node("generate").disabled, true);
});
test("uncertain POST is never retried, including double clicks; read-only recovery", async () => {
  const value = ui([{utilityId: utility, run: null}, new Error("Timeout"),
    {utilityId: utility, run: {runId, scenario: "normal", status: "upload-outcome-unknown"}}]);
  await value.panel.connect(utility, ["test-generate"]);
  value.node("confirm").checked = true; value.node("confirm").events.change();
  await Promise.all([value.node("generate").events.click(), value.node("generate").events.click()]);
  assert.equal(value.calls.filter(call => call.body).length, 1);
  assert.equal(value.node("generate").disabled, true);
  assert.equal(value.calls[1].body.confirmed, true);
  assert.match(value.calls[1].body.runId, /^[a-f0-9-]{36}$/);
  await value.node("read").events.click();
  assert.equal(value.calls.at(-1).body, undefined);
  assert.equal(value.node("generate").disabled, true);
  assert.match(value.node("status").textContent, /Held/);
});
test("late response after sign-out cannot restore generation authority", async () => {
  let resolve;
  const value = ui([() => new Promise(done => { resolve = done; })]);
  const connecting = value.panel.connect(utility, ["test-generate"]);
  value.panel.clear();
  resolve({utilityId: utility, run: null});
  await connecting;
  assert.equal(value.node("generate").disabled, true);
  assert.equal(value.node("result").textContent, "");
});
test("synthetic ingestion result is never accepted as a fabricated assessment", () => {
  assert.throws(() => validate({utilityId: "other", run: null}));
  assert.throws(() => validate({utilityId: utility, run: {runId, status: "completed", scenario: "normal"}}));
  assert.throws(() => validate({utilityId: utility, run: {runId, status: "upload-accepted", scenario: "normal"},
    ingestion: {expected: 6, queryable: 0, complete: true}}));
});
test("utility switch clears prior run and fences its late response; Sync requests use only its namespace", async () => {
  let resolve;
  const value = ui([() => new Promise(done => { resolve = done; }), {utilityId: "utility-sync", run: null}]);
  const previous = value.panel.connect(utility, ["view", "test-generate"]);
  await value.panel.connect("utility-sync", ["view", "test-generate"]);
  resolve({utilityId: utility, run: {runId, scenario: "normal", status: "upload-accepted"}});
  await previous;
  assert.match(value.calls[1].path, /\/utilities\/utility-sync\/synthetic-data$/);
  assert.match(value.node("result").textContent, /"utilityId": "utility-sync"/);
  assert.ok(!value.node("result").textContent.includes(runId));
  assert.equal(value.node("confirm").checked, false);
  assert.ok(value.calls.every(call => !call.body));
});
