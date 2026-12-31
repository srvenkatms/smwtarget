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
      events: {}, children: [], addEventListener(name, callback) { this.events[name] = callback; },
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; }});
    return nodes.get(id);
  }
  node("sync-window").value = "15";
  const source = ["utility_navigation", "monitoring_history", "utility_sync"].map(name =>
    fs.readFileSync(path.join(__dirname, `../site/target/static/${name}.js`), "utf8")).join("\n");
  const navigations = [];
  const location = {search:fixtureOptions.search || "", hash:fixtureOptions.hash || "", assign: path => navigations.push(path)};
  await vm.runInNewContext(source, {
    module: {exports: {}}, URLSearchParams, AbortSignal,
    document: {getElementById: node, createElement: () => ({})},
    window: {location, addEventListener(name, callback) { events[name] = callback; }},
    WaterGuardSession: {options: value => value, connect: async () => ({csrfToken: "fixture", expiresAt:Date.now()+3600000}),
      signIn() {}, signOut: async () => {}},
    fetch: async (url, options) => {
      calls.push({url, options});
      if (url.endsWith("/monitoring-history")) return {
        ok:true, json:async () => ({...structuredClone(retainedHistory), utilityId:utility})};
      const value = responses.shift();
      if (value instanceof Error) throw value;
      const body = typeof value === "function" ? await value() : value;
      return {ok: true, json: async () => body};
    },
  });
  return {node: name => node("sync-" + name), allNode:node, events, calls, navigations, location};
}
const grants = () => ({utilities: [{utilityId: utility, displayName: "Utility-Sync"}]});
test("unsupported Sync security and unknown hashes show an unavailable workspace without reading demo or plant data", async () => {
  for (const hash of ["#investigations", "#process", "#unknown"]) {
    const value = await page([grants()], {hash});
    assert.equal(value.node("view-title").textContent, "Workspace unavailable");
    assert.equal(value.node("unavailable-panel").hidden, false);
    assert.equal(value.node("dashboard-panel").hidden, true);
    assert.equal(value.node("evidence-panel").hidden, true);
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
  assert.equal(value.calls.some(c => /\/(?:signals|evidence)\?/.test(c.url)), false);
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
  assert.equal(value.allNode("history-latest").textContent, "Not available");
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
  assert.equal(value.allNode("history-latest").textContent, "Not available");
  assert.equal(value.calls.some(call => call.options.method), false);
});
