const test = require("node:test");
const assert = require("node:assert/strict");
const {create, target, validate} = require("../site/target/static/monitoring_followup.js");
const utility = "utility-demo-001", caseId = "e9b29284-9750-5e46-8af0-ae1f841fc9d9";
const source = "a".repeat(64), findings = "b".repeat(64);
function response() {
  return {utilityId: utility, caseId, workflowRevision: 7, sourceSha256: source,
    status: "awaiting-human-review", case: {id: caseId, utilityId: utility},
    followUp: {findingsSha256: findings, review: null,
      stages: {historical: {status: "completed", assessmentMethod: "historical-evidence-gate-no-model",
        result: {summary: "Historical evidence is incomplete."}},
        operatorCoach: {status: "not-eligible", reason: "insufficient-assessment-evidence"}},
      notification: {status: "pending", attempts: 0}},
    capabilities: {canRun: false, canNotify: true, canReview: true}, limitations: ["Not current plant state."]};
}
function fixture(permissions = ["view", "edit", "approve"]) {
  const nodes = new Map(), calls = [];
  function node() {
    return {value: "", textContent: "", checked: false, disabled: false, hidden: false,
      children: [], events: {}, append(child) { this.children.push(child); },
      replaceChildren(...children) { this.children = children; },
      addEventListener(name, callback) { this.events[name] = callback; }};
  }
  const el = key => {
    const name = "followup-" + key;
    if (!nodes.has(name)) nodes.set(name, node());
    return nodes.get(name);
  };
  const document = {getElementById: name => el(name.slice("followup-".length)), createElement: node};
  let value = response(), failure = null, pending = null;
  const api = async (path, body) => {
    calls.push({path, body});
    if (failure) throw failure;
    return pending ? await pending : structuredClone(value);
  };
  const panel = create(document, api);
  panel.connect(utility, permissions, caseId);
  return {panel, el, calls, set: next => { value = next; },
    fail: error => { failure = error; }, pending: promise => { pending = promise; }};
}
test("a fresh exact case uses the new full-workflow review route without weakening original routing", async () => {
  const original = fixture();
  await original.panel.load();
  assert.match(original.calls[0].path, new RegExp(`/monitoring-followup/${caseId}$`));
  const nextId = "11111111-2222-4333-8444-555555555555", f = fixture();
  f.panel.connect(utility, ["view", "approve"], nextId);
  f.set({...response(), caseId: nextId, case: {id: nextId, utilityId: utility},
    capabilities: {canRun: false, canNotify: false, canReview: true}});
  await f.panel.load();
  assert.match(f.calls[0].path, new RegExp(`/monitoring-case-workflow/${nextId}$`));
  assert.equal(f.el("run").disabled, true);
  assert.equal(f.el("notify").disabled, true);
  f.el("confirmed").checked = true;
  f.el("note").value = "Reviewed exact full-pipeline draft";
  await f.el("approve").events.click();
  assert.match(f.calls[1].path, new RegExp(`/monitoring-case-workflow/${nextId}/review$`));
  assert.equal(f.calls[1].body.findingsSha256, findings);
});
test("review links accept only the owned utility and a canonical case UUID", () => {
  assert.deepEqual(target(`#monitoring-followup/${utility}/${caseId}`), {utility, caseId});
  assert.equal(target(`#monitoring-followup/utility-other/${caseId}`), null);
  assert.equal(target(`#monitoring-followup/${utility}/${caseId}/run`), null);
  assert.equal(target("#monitoring-followup/<script>"), null);
});
test("cross-case, wrong utility, malformed capabilities and unbound findings fail closed", () => {
  const value = response();
  assert.equal(validate(value, utility, caseId), value);
  for (const changed of [
    {...value, caseId: "11111111-2222-4333-8444-555555555555"},
    {...value, utilityId: "utility-other"},
    {...value, capabilities: {canRun: false, canNotify: "yes", canReview: true}},
    {...value, followUp: {...value.followUp, findingsSha256: null}},
    {...value, workflowRevision: -1},
  ]) assert.throws(() => validate(changed, utility, caseId));
});
test("loading is GET-only; step-10 notice is available before step-11 human review", async () => {
  const f = fixture();
  await f.el("load").events.click();
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].body, undefined);
  assert.equal(f.el("notify").disabled, false);
  assert.equal(f.el("approve").disabled, true);
  assert.equal(f.el("review-controls").hidden, false);
  assert.equal(f.el("review-controls").disabled, false);
  assert.match(f.el("review").textContent, /no human decision recorded/i);
  assert.match(f.el("stages").children[0].textContent, /Plant assessment: Completed/);
  assert.match(f.el("stages").children[1].textContent, /Procedure guidance: Not eligible/);
  assert.match(f.el("record").textContent, /historical-evidence-gate-no-model/);
});
test("restricted selection hides review but a later authorized exact saved case restores its guarded controls", async () => {
  const f = fixture();
  f.panel.connect(utility, ["view", "edit", "approve"], "11111111-2222-4333-8444-555555555555");
  f.fail(new Error("Monitoring follow-up is restricted to the configured original process case"));
  await f.panel.load();
  assert.equal(f.el("review-controls").hidden, true);
  assert.equal(f.el("confirmed").disabled, true);
  f.fail(null);
  f.panel.connect(utility, ["view", "edit", "approve"], caseId);
  await f.panel.load();
  assert.equal(f.el("review-controls").hidden, false);
  assert.equal(f.el("review-controls").disabled, false);
  assert.equal(f.el("confirmed").disabled, false);
  assert.equal(f.el("confirmed").checked, false);
  assert.equal(f.el("approve").disabled, true);
  assert.ok(f.calls.every(call => call.body === undefined));
});
test("service success never supplies human approval or claimed recipient delivery", async () => {
  const f = fixture(), value = response();
  value.followUp.notification = {status: "submitted", attempts: 1, serviceStatus: "Succeeded"};
  value.capabilities.canNotify = false; f.set(value);
  await f.el("load").events.click();
  assert.match(f.el("notification").textContent, /arrival is not independently verified/);
  assert.match(f.el("review").textContent, /no human decision/i);
  assert.equal(f.el("approve").disabled, true);
});
test("recovery keeps the rejected attempt visible without supplying findings approval", async () => {
  const f = fixture(), value = response();
  value.followUp.recovery = {originalAttempt: {status: "held-unknown"}};
  f.set(value);
  await f.el("load").events.click();
  assert.match(f.el("summary").textContent, /rejected prior attempt is retained/);
  assert.match(f.el("summary").textContent, /not approval of findings/);
  assert.match(f.el("review").textContent, /no human decision/i);
  assert.equal(f.el("approve").disabled, true);
});
test("a real attempted but rejected agent reply stays held, with returned responses and IQ reads visible", async () => {
  const f = fixture(), value = response();
  value.status = "held-unknown";
  value.capabilities = {canRun: false, canNotify: false, canReview: false};
  value.followUp = {stages: {historical: {status: "held-unknown", agentName: "target-plant-assessment",
    agentVersion: "1", result: null, error: "Coverage validation rejected the reply",
    modelCallTrace: [{status: "returned", responseId: "actual-first"},
      {status: "returned", responseId: "actual-second"}], toolTrace: [{callId: "actual-read"}]}},
    review: null, notification: null};
  f.set(value);
  await f.el("load").events.click();
  assert.match(f.el("stages").children[0].textContent, /Held: outcome requires inspection/);
  assert.equal(JSON.parse(f.el("record").textContent).followUp.stages.historical.modelCallTrace.length, 2);
  assert.match(f.el("summary").textContent, /Held: outcome requires inspection/);
  assert.equal(f.el("run").disabled, true);
  assert.equal(f.el("notify").disabled, true);
  assert.equal(f.el("approve").disabled, true);
});
test("review sends exact saved bindings and literal confirmation without a supplied actor", async () => {
  const f = fixture();
  await f.el("load").events.click();
  await f.el("approve").events.click();
  assert.equal(f.calls.length, 1);
  f.el("confirmed").checked = true; f.el("confirmed").events.change();
  assert.equal(f.el("approve").disabled, true);
  f.el("note").value = "Reviewed the historical evidence gaps; obtain additional measurements.";
  f.el("note").events.input();
  assert.equal(f.el("approve").disabled, false);
  await f.el("approve").events.click();
  assert.match(f.calls[1].path, /\/review$/);
  assert.deepEqual(f.calls[1].body, {expectedRevision: 7, sourceSha256: source, findingsSha256: findings,
    decision: "approve", contentReviewed: true, note: f.calls[1].body.note});
  assert.equal(f.el("confirmed").checked, false);
});
test("notification sends only the saved assessment-ready binding, never another generation", async () => {
  const f = fixture();
  await f.el("load").events.click();
  await f.el("notify").events.click();
  assert.match(f.calls[1].path, /\/notify$/);
  assert.deepEqual(f.calls[1].body, {expectedRevision: 7, sourceSha256: source, findingsSha256: findings});
  assert.equal(f.calls.some(call => /generate/.test(call.path)), false);
});
test("uncertain mutation blocks further writes without automatic replay", async () => {
  const f = fixture();
  await f.el("load").events.click();
  f.fail(new Error("Transport interrupted"));
  await f.el("notify").events.click();
  assert.equal(f.el("notify").disabled, true);
  assert.equal(f.el("load").disabled, false);
  await f.el("notify").events.click();
  assert.equal(f.calls.length, 2);
  assert.match(f.el("status").textContent, /load the exact saved case/i);
});
test("an unreadable procedure reply cannot replace displayed findings or leave actions enabled", async () => {
  const f = fixture();
  await f.el("load").events.click();
  const summary = f.el("summary").textContent, record = f.el("record").textContent;
  const changed = response();
  changed.status = "recovery-authorized";
  changed.followUp.stages.operatorCoach = {status: "completed", result: {outcome: "guidance", checklist: []}};
  f.set(changed);
  await f.el("notify").events.click();
  assert.equal(f.el("summary").textContent, summary);
  assert.equal(f.el("record").textContent, record);
  assert.match(f.el("status").textContent, /outcome\/checklist.*Outcome is not assumed/);
  for (const action of ["run", "notify", "approve", "reject", "request-changes"])
    assert.equal(f.el(action).disabled, true);
  assert.equal(f.calls.length, 2);
  await f.el("load").events.click();
  assert.equal(f.el("record").textContent, "");
  assert.equal(f.el("readable").children.length, 0);
  assert.equal(f.el("confirmed").disabled, true);
});
test("a utility change discards an in-flight response and review confirmation", async () => {
  const f = fixture();
  let resolve;
  f.pending(new Promise(accept => { resolve = accept; }));
  const loading = f.el("load").events.click();
  f.panel.connect("utility-other", ["view", "approve"]);
  resolve(response()); await loading;
  assert.equal(f.el("panel").hidden, true);
  assert.equal(f.el("record").textContent, "");
  assert.equal(f.el("approve").disabled, true);
});
test("view-only access cannot run, notify or review even if state capabilities allow it", async () => {
  const f = fixture(["view"]);
  await f.el("load").events.click();
  for (const name of ["run", "notify", "approve", "reject", "request-changes"])
    assert.equal(f.el(name).disabled, true);
  await f.el("notify").events.click();
  assert.equal(f.calls.length, 1);
});
