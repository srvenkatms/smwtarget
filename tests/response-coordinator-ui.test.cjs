const test = require("node:test");
const assert = require("node:assert/strict");
const {create, validate} = require("../site/target/static/response_coordinator.js");
const id = "a0000000-0000-4000-8000-000000000001", actor = "b0000000-0000-4000-8000-000000000001";
const utility = "utility-demo-001", hash = "a".repeat(64);
function snapshot() {
  return {schemaVersion: "1", utilityId: utility, caseId: id, sourceSha256: hash,
    sourceCurrent: true, source: {utilityId: utility, caseId: id, assessmentGaps: ["Missing plant evidence."]},
    record: {id, utilityId: utility, revision: 1, owner: actor, sourceSha256: hash,
      stage: "investigating", acknowledgements: {[actor]: {}}, drafts: [], audit: [], aiProposal: null},
    activeDraft: null, agentEnabled: true, agentProposal: null, deadlineStatus: "none",
    limitations: [], externalEscalation: "not-authorized-not-sent"};
}
function browser(permissions = ["coordinate-view", "coordinate", "coordinate-agent"]) {
  const nodes = new Map(), calls = [];
  const el = name => {
    if (!nodes.has(name)) nodes.set(name, {value: "", checked: false, hidden: false, disabled: false,
      textContent: "", events: {}, addEventListener(event, callback) {this.events[event] = callback;},
      set innerHTML(_) {throw Error("Unsafe HTML");}});
    return nodes.get(name);
  };
  let reply = async () => snapshot();
  const panel = create({getElementById: name => el(name.slice(12))}, async (path, body) => {
    calls.push({path, body}); return reply(path, body);
  });
  panel.connect({coordinatorEnabled: true, utilityId: utility, actorId: actor, permissions});
  el("action").value = "generate-proposal";
  return {panel, el, calls, setReply: fn => {reply = fn;}};
}
test("AI is separately authorized, and copying advice never sends a mutation", async () => {
  const b = browser(); await b.panel.select(id);
  assert.equal(b.panel.can("generate-proposal"), true);
  const state = snapshot();
  state.record.aiProposal = {operationId: id};
  state.agentProposal = {operationId: id, status: "completed", agentName: "target-response-coordinator",
    result: {summary: "<script>Fixture advice, not instructions.</script>"}};
  b.setReply(async () => state); await b.panel.select(id);
  assert.equal(b.panel.can("generate-proposal"), false);
  const count = b.calls.length;
  b.el("copy-proposal").events.click();
  assert.equal(b.el("content").value, state.agentProposal.result.summary);
  assert.equal(b.calls.length, count);
  assert.match(b.el("proposal").textContent, /<script>/);
});
test("ordinary coordination permission does not authorize a paid model call", async () => {
  const b = browser(["coordinate-view", "coordinate"]); await b.panel.select(id);
  assert.equal(b.panel.can("generate-proposal"), false);
});
test("failed reload disables old action controls until successful fresh read", async () => {
  const b = browser(); await b.panel.select(id);
  b.setReply(async () => {throw Error("Fixture source outage");});
  await b.el("load").events.click();
  assert.equal(b.panel.can("generate-proposal"), false);
  b.setReply(async () => snapshot()); await b.el("load").events.click();
  assert.equal(b.panel.can("generate-proposal"), true);
});
test("case switching and logout invalidate in-flight responses and clear editable drafts", async () => {
  const b = browser(); let release;
  b.setReply(() => new Promise(resolve => {release = resolve;}));
  const pending = b.panel.select(id);
  b.el("content").value = "Private fixture text.";
  b.el("case-id").events.input();
  assert.equal(b.el("content").value, "");
  b.panel.clear(); release(snapshot()); await pending;
  assert.equal(b.el("panel").hidden, true);
  assert.equal(b.el("record").textContent, "");
});
test("uncertain model mutation is not retried and requires explicit reload", async () => {
  const b = browser(); await b.panel.select(id);
  b.el("note").value = "Explicit human model request.";
  b.setReply(async () => {throw Error("Unknown fixture outcome");});
  await b.el("submit").events.click();
  assert.equal(b.panel.can("generate-proposal"), false);
  assert.equal(b.calls.filter(call => call.body).length, 1);
  assert.match(b.el("status").textContent, /no automatic retry/);
});
test("stale model proposal cannot be represented as current advice", () => {
  const state = snapshot(); state.sourceCurrent = false;
  state.record.sourceSha256 = "b".repeat(64);
  state.agentProposal = {status: "completed", agentName: "target-response-coordinator", result: {summary: "Stale"}};
  assert.throws(() => validate(state, id), /not current/);
});
