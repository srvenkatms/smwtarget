const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const {validate} = require("../site/target/static/utility_sync.js");
const retainedHistory = require("./fixtures/monitoring-history.json");
const utility = "utility-sync", demo = "utility-demo-001";
const caseId = "11111111-2222-4333-8444-555555555555";
const evidence = () => ({utilityId: utility, schemaVersion: "1", windowMinutes: 15, records: [], sourceErrors: []});
const signals = () => ({utilityId: utility, schemaVersion: "1", windowMinutes: 15,
  visibility: {summary: "Persisted fixture state, not a health guarantee."},
  concerns: [{id: caseId, utilityId: utility, followup: {status: "awaiting-human-review", review: null}}]});
const saved = () => ({utilityId: utility, caseId, revision: 3, followup: {
  status: "awaiting-human-review", findingsSha256: "a".repeat(64), review: null,
  draft: {utilityId: utility, caseId, reviewRequired: true, limitations: ["Evidence gaps; no equipment authority."]}}});
async function page(responses, fixtureOptions = {}) {
  const nodes = new Map(), events = {}, calls = [];
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {value: "", textContent: "", checked: false, disabled: true, hidden: false,
      events: {}, children: [], style:{}, addEventListener(name, callback) { this.events[name] = callback; },
      append(...children) { this.children.push(...children); },
      setAttribute(name, value) { this[name] = value; },
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; }});
    return nodes.get(id);
  }
  node("sync-window").value = "15";
  node("sync-status").textContent = "Checking sign-in...";
  node("operations-window").value = "24";
  const source = ["utility_navigation", "monitoring_history", "operations_dashboard", "synthetic_data", "utility_sync"].map(name =>
    fs.readFileSync(path.join(__dirname, `../site/target/static/${name}.js`), "utf8")).join("\n");
  const navigations = [];
  const location = {search:fixtureOptions.search || "", hash:fixtureOptions.hash || "", assign: path => navigations.push(path)};
  await vm.runInNewContext(source, {
    URLSearchParams, AbortSignal, setInterval() {},
    document: {getElementById: node, createElement: () => node(Symbol())},
    window: {location, addEventListener(name, callback) { events[name] = callback; }},
    WaterGuardSession: {options: value => value, connect: async () => ({csrfToken: "fixture", expiresAt:Date.now()+3600000}),
      signIn() {}, signOut: async () => {}},
    fetch: async (url, options) => {
      calls.push({url, options});
      if (url.endsWith("/monitoring-cases")) return {
        ok:true, json:async () => ({...structuredClone(retainedHistory), utilityId:utility, cases:[retainedHistory.latestCase]})};
      if (url.endsWith("/evidence?windowMinutes=60")) return {ok:true, json:async () => ({
        ...evidence(), windowMinutes:60, generatedAt:retainedHistory.generatedAt, health:[], coverage:[], process:null})};
      const value = responses.shift();
      if (value instanceof Error) throw value;
      const body = typeof value === "function" ? await value() : value;
      return {ok: true, json: async () => body};
    },
  });
  return {node: name => node("sync-" + name), allNode:node, events, calls, navigations, location};
}
const grants = () => ({utilities: [{utilityId: utility, displayName: "Utility-Sync"}]});
test("dashboard sign-in status keeps authorization errors rather than clearing them", async () => {
  const value = await page([new Error("Utility grant service unavailable")], {hash:"#dashboard"});
  assert.equal(value.node("status").textContent, "Utility grant service unavailable");
  assert.equal(value.node("signin").disabled, false);
  assert.equal(value.node("signout").hidden, true);
});
test("unsupported Sync security and unknown hashes show an unavailable workspace without reading demo or plant data", async () => {
  for (const hash of ["#investigations", "#process", "#unknown"]) {
    const value = await page([grants()], {hash});
    assert.equal(value.node("view-title").textContent, "Workspace unavailable");
    assert.equal(value.node("unavailable-panel").hidden, false);
    assert.equal(value.node("dashboard-panel").hidden, true);
    assert.equal(value.node("evidence-panel").hidden, true);
    assert.equal(value.node("status").textContent, "");
    assert.equal(value.calls.length, 1);
    assert.equal(value.calls[0].url, "/api/utilities");
  }
});
test("Sync Dashboard reload is separate from same-utility evidence details, with back navigation and scope-preserving selection", async () => {
  const value = await page([{utilities:[{utilityId:utility, displayName:"Utility-Sync"},
    {utilityId:demo, displayName:demo}]}, evidence(), signals()], {hash:"#dashboard"});
  assert.equal(value.node("view-title").textContent, "Dashboard");
  assert.equal(value.node("dashboard-panel").hidden, false);
  assert.equal(value.node("evidence-panel").hidden, true);
  assert.equal(value.calls.some(c => /\/signals\?/.test(c.url)), false);
  assert.ok(value.calls.some(c => c.url.endsWith("/evidence?windowMinutes=60")));
  value.location.hash = "#signals"; value.events.hashchange();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(value.node("view-title").textContent, "Evidence & Signals");
  assert.equal(value.node("evidence-panel").hidden, false);
  assert.equal(value.node("dashboard-panel").hidden, true);
  value.location.hash = "#dashboard"; value.events.hashchange();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(value.node("dashboard-panel").hidden, false);
  value.node("utility").value = demo; value.node("utility").events.change();
  assert.deepEqual(value.navigations, ["/#dashboard"]);
  assert.equal(value.allNode("operations-concerns").textContent, "Unavailable");
});
test("late Sync detail results cannot restore a previous view or human-review selection on Dashboard", async () => {
  let releaseEvidence, releaseSignals;
  const value = await page([grants(), evidence(), signals(),
    () => new Promise(resolve => { releaseEvidence = resolve; }),
    () => new Promise(resolve => { releaseSignals = resolve; })]);
  const loading = value.node("refresh").events.click();
  value.location.hash = "#dashboard"; value.events.hashchange();
  releaseEvidence(evidence()); releaseSignals({...signals(), visibility:{summary:"OLD VIEW RESULT"}});
  await loading;
  assert.equal(value.node("dashboard-panel").hidden, false);
  assert.equal(value.node("evidence-panel").hidden, true);
  assert.doesNotMatch(value.node("visibility").textContent, /OLD VIEW RESULT/);
  assert.equal(value.node("review-case").value, "");
  assert.equal(value.node("review-case").disabled, true);
  assert.equal(value.node("reviewed").disabled, true);
});
test("foreign utility, unlabelled source and wrong selected run never render as Sync evidence", () => {
  assert.throws(() => validate({...evidence(), utilityId: demo}, "evidence", 15, ""));
  assert.throws(() => validate({...evidence(), records: [{utilityId: utility, kind: "process", payload: {}}]},
    "evidence", 15, ""));
  assert.throws(() => validate({...evidence(), synthetic: true, syntheticRunId: "foreign"}, "evidence", 15, caseId));
  assert.throws(() => validate({...signals(), concerns: [{utilityId: demo}]}, "signals", 15, ""));
});
test("page is read-only until exact saved draft and human attestation; duplicate click never replays review", async () => {
  const value = await page([grants(), evidence(), signals(), saved(),
    {...saved(), revision: 4, followup: {...saved().followup, review: {actorId: "fixture-human"}}}]);
  assert.ok(value.calls.every(call => !call.options.method));
  assert.equal(value.node("review").disabled, true);
  value.node("review-case").value = caseId;
  await value.node("review-case").events.change();
  assert.match(value.node("review-draft").textContent, /Evidence gaps/);
  value.node("reviewed").checked = true; value.node("reviewed").events.change();
  assert.equal(value.node("review").disabled, false);
  await Promise.all([value.node("review").events.click(), value.node("review").events.click()]);
  const posts = value.calls.filter(call => call.options.method === "POST");
  assert.equal(posts.length, 1);
  assert.deepEqual(JSON.parse(posts[0].options.body), {
    expectedRevision: 3, findingsSha256: "a".repeat(64), contentReviewed: true});
  assert.match(posts[0].url, /\/utilities\/utility-sync\/advisory-followup\//);
  assert.match(value.node("review-status").textContent, /No adoption, equipment action/);
});
test("late review read after shared sign-out cannot restore another utility's draft or action", async () => {
  let resolve;
  const value = await page([grants(), evidence(), signals(), () => new Promise(done => { resolve = done; })]);
  value.node("review-case").value = caseId;
  const loading = value.node("review-case").events.change();
  value.events["waterguard-signed-out"]();
  resolve(saved()); await loading;
  assert.equal(value.node("review-draft").textContent, "");
  assert.equal(value.node("review").disabled, true);
  assert.equal(value.node("reviewed").disabled, true);
});
for (const attempt of [2, 3]) test(`recovery ${attempt} displays original hold and every rejected predecessor without authorizing new work`, async () => {
  const history = [
    {id: "original-held", status: "held-unknown", recordSha256: "b".repeat(64)},
    {id: "predecessor", status: "rejected", recordSha256: "c".repeat(64)},
    ...(attempt === 3 ? [{id: "second-recovery", status: "rejected", recordSha256: "e".repeat(64)}] : []),
    {id: "selected-recovery", status: "awaiting-human-review", recordSha256: "d".repeat(64)}];
  const value = await page([grants(), evidence(), signals(), {...saved(), attemptHistory: history}]);
  value.node("review-case").value = caseId;
  await value.node("review-case").events.change();
  const displayed = JSON.parse(value.node("review-draft").textContent);
  assert.deepEqual(displayed.attemptHistory, history);
  assert.deepEqual(displayed.draft, saved().followup.draft);
  assert.equal(value.node("review").disabled, true);
  assert.ok(value.calls.every(call => !call.options.method));
});
test("unknown review submission is never retried or presented as a recorded decision", async () => {
  const value = await page([grants(), evidence(), signals(), saved(), new Error("Fixture ambiguous transport")]);
  value.node("review-case").value = caseId; await value.node("review-case").events.change();
  value.node("reviewed").checked = true; value.node("reviewed").events.change();
  await value.node("review").events.click(); await value.node("review").events.click();
  assert.equal(value.calls.filter(call => call.options.method === "POST").length, 1);
  assert.match(value.node("review-status").textContent, /no automatic retry/);
});
test("Sync reload selects its exact granted ID and switching to demo clears review and never carries the synthetic run", async () => {
  const run = "22222222-2222-4333-8444-555555555555";
  const value = await page([{utilities:[{utilityId:utility, displayName:"Utility-Sync"},
    {utilityId:demo, displayName:demo}]},
  {...evidence(), synthetic:true, syntheticRunId:run}, {...signals(), synthetic:true, syntheticRunId:run}],
  {search:"?runId="+run});
  assert.equal(value.node("utility").value, utility);
  assert.equal(value.node("utility").disabled, false);
  value.node("reviewed").checked = true;
  value.node("utility").value = demo; value.node("utility").events.change();
  assert.deepEqual(value.navigations, ["/#signals"]);
  assert.equal(value.node("reviewed").checked, false);
  assert.equal(value.node("review-draft").textContent, "");
  assert.equal(value.allNode("operations-concerns").textContent, "Unavailable");
  assert.equal(value.calls.some(call => call.options.method), false);
});

const journal = () => ({utilityId:utility, run:{runId:caseId, scenario:"concern", status:"upload-accepted"},
  ingestion:{expected:6, queryable:6, complete:true},
  assessment:{status:"evaluated", reason:"Saved worker result cites this exact run.",
    evaluations:[{outcome:"potential-concern", completedAt:"2026-12-30T12:00:00Z"}]},
  notifications:{status:"not-evaluated", reason:"Gate is not a delivery receipt."}});
const scoped = value => ({...value, synthetic:true, syntheticRunId:caseId});
test("selected Sync run shows authoritative ingestion, assessment, advisory omissions and review without starting work", async () => {
  const value = await page([grants(), scoped(evidence()), scoped({...signals(), concerns:[{
    id:caseId, utilityId:utility, summary:"Saved low chlorine concern", followup:{
      utilityId:utility, concernId:caseId, status:"awaiting-human-review", review:null,
      stages:{historical:{status:"completed"}, operatorCoach:{status:"skipped", reason:"No eligible advice."},
        responseCoordinator:{status:"rejected"}},
      notification:{serviceStatus:"Succeeded"}}}]}), journal()], {search:"?runId="+caseId});
  assert.match(value.node("ingestion-state").textContent, /6 \/ 6.*verified/);
  assert.match(value.node("assessment-state").textContent, /evaluated.*potential-concern/);
  const lines = value.node("advisory-stages").children.map(node => node.textContent).join("\n");
  assert.match(lines, /awaiting-human-review/);
  assert.match(lines, /Operator advice: skipped - No eligible advice/);
  assert.match(lines, /Response coordination: rejected/);
  assert.match(lines, /recipient delivery is not established/);
  assert.match(lines, /Human review not recorded/);
  assert.equal(value.calls.length, 4);
  assert.ok(value.calls.every(call => !call.options.method));
});
test("incomplete or unknown upload and missing-window concern never become a successful assessment or healthy result", async () => {
  const receipt = journal();
  receipt.run.status = "upload-outcome-unknown";
  receipt.ingestion = {expected:6, queryable:2, complete:false};
  receipt.assessment = {status:"blocked", reason:"Scheduling disabled."};
  const value = await page([grants(), scoped(evidence()), scoped({...signals(), concerns:[]}), receipt],
    {search:"?runId="+caseId});
  assert.match(value.node("upload-state").textContent, /upload-outcome-unknown/);
  assert.match(value.node("ingestion-state").textContent, /2 \/ 6.*not yet verified/);
  assert.match(value.node("assessment-state").textContent, /blocked/);
  assert.match(value.node("advisory-stages").children[0].textContent, /15-minute window.*Older concerns/);
});
test("denied or foreign selected journal is unavailable while independent scoped evidence remains readable", async () => {
  for (const receipt of [new Error("403 configuration view denied"), {...journal(), utilityId:demo},
    {...journal(), run:{...journal().run, runId:"22222222-2222-4333-8444-555555555555"}}]) {
    const value = await page([grants(), scoped(evidence()), scoped({...signals(), concerns:[]}), receipt],
      {search:"?runId="+caseId});
    assert.match(value.node("run-progress-status").textContent, /unavailable.*separate/);
    assert.equal(value.node("upload-state").textContent, "Not available");
    assert.doesNotMatch(value.node("readings").textContent, /Unavailable/);
    assert.ok(value.calls.every(call => !call.options.method));
  }
});
test("late selected-run receipt after a view or utility change cannot restore processing results", async () => {
  for (const change of ["sign-out", "view", "utility"]) {
    let release;
    const value = await page([{utilities:[{utilityId:utility, displayName:"Utility-Sync"},
      {utilityId:demo, displayName:demo}]}, scoped(evidence()), scoped(signals()), journal(),
      scoped(evidence()), scoped(signals()), () => new Promise(resolve => { release = resolve; })],
      {search:"?runId="+caseId});
    const reading = value.node("refresh").events.click();
    if (change === "sign-out") value.events["waterguard-signed-out"]();
    else if (change === "view") { value.location.hash = "#dashboard"; value.events.hashchange(); }
    else { value.node("utility").value = demo; value.node("utility").events.change(); }
    release(journal()); await reading;
    assert.equal(value.node("upload-state").textContent, "Not available");
    assert.equal(value.node("advisory-stages").children.length, 0);
    assert.ok(value.calls.every(call => !call.options.method));
  }
});
