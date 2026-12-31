const test = require("node:test");
const assert = require("node:assert/strict");
const {readFileSync} = require("node:fs");
const vm = require("node:vm");
const {create, validate, filtered} = require("../site/target/static/investigations.js");
const utility = "utility-demo-001", id = "a0000000-0000-4000-8000-000000000001";
const second = "a0000000-0000-4000-8000-000000000002";
const at = "2026-12-13T20:00:00+00:00";
const settle = () => new Promise(resolve => setImmediate(resolve));
function fixture() {
  const entry = {id, utilityId: utility, sourceKind: "hmi-failed-signins", title: "Repeated failed HMI sign-ins",
    assetIds: ["hmi-01"], severity: "medium", state: "awaiting-human", active: true,
    createdAt: at, updatedAt: at, activityStart: at, activityEnd: at, reportVersion: null,
    stages: [{key: "coach", label: "Operator Coach", status: "completed", configured: true,
      summary: "<script>fixture advice, not a command</script>", outcome: "guidance", startedAt: at, completedAt: at}],
    waitingOn: ["Operator procedure review"], notifications: [{kind: "cybersecurity-initial", status: "submitted", serviceStatus: "Succeeded"}],
    timeline: [{at, label: "Audit-derived case admitted", detail: "Fixture only; not a native incident."},
      {at: null, label: "Coach completed", detail: "No recorded event time."}], incidentResolution: "not-established"};
  return {schemaVersion: "1", utilityId: utility, generatedAt: at,
    runtime: {enabled: false, notificationsEnabled: false, visibility: null}, limitations: [],
    cases: [entry, {...structuredClone(entry), id: second, sourceKind: "native-report", title: "Imported native security report",
      assetIds: ["tank-01"], severity: "not-assessed", state: "analysis-completed", active: false, waitingOn: []}]};
}
function dom() {
  const nodes = new Map(), details = {open: false};
  function node(tag = "div", id = "") {
    return {tag, id, textContent: "", children: [], events: {}, attributes: {}, dataset: {},
      value: "", hidden: false, disabled: false, checked: false, files: [],
      set innerHTML(_) { throw new Error("Untrusted HTML must never be rendered."); },
      setAttribute(name, value) { this.attributes[name] = value; },
      append(...items) { this.children.push(...items); },
      replaceChildren(...items) { this.children = items; },
      addEventListener(name, callback) { this.events[name] = callback; },
      closest(selector) { assert.equal(selector, "details"); return details; },
      click() { this.events.click?.({preventDefault() {}}); }};
  }
  const get = id => {
    if (!nodes.has(id)) nodes.set(id, node("div", id));
    return nodes.get(id);
  };
  return {get, e: name => get("investigation-" + name), document: {getElementById: get, createElement: node}, details};
}
async function browser() {
  const d = dom(), state = {value: fixture(), calls: [], intercept: null, native: null, audit: 0};
  async function api(path, body) {
    state.calls.push({path, body});
    if (state.intercept) return state.intercept(path, body);
    return structuredClone(state.value);
  }
  const panel = create(d.document, api, {openNative: value => { state.native = value; },
    openAudit: () => { state.audit += 1; }});
  await panel.connect();
  const fire = async (name, event = "click") => {
    await d.e(name).events[event]({preventDefault() {}});
    await settle();
  };
  const text = root => [root.textContent, ...root.children.map(text)].join("\n");
  return {...d, state, panel, fire, text};
}
test("active/history show recorded processing, literal findings and a selected timeline without writes", async () => {
  const b = await browser();
  assert.equal(b.e("rows").children.length, 1);
  assert.doesNotMatch(b.text(b.e("rows")), new RegExp(id));
  assert.equal(b.e("detail").hidden, true, "No case is chosen automatically");
  assert.match(b.e("health").textContent, /processing: paused/);
  assert.match(b.e("counts").textContent, /1 active \/ 2 stored/);
  b.e("rows").children[0].children[0].children[0].click();
  assert.equal(b.e("detail").hidden, false);
  assert.match(b.text(b.e("detail")), /<script>fixture advice/);
  assert.match(b.text(b.e("detail")), /Timestamp not recorded/);
  assert.match(b.text(b.e("detail")), /not proof of inbox receipt/);
  b.e("detail").children.at(-1).click();
  assert.equal(b.state.audit, 1);
  await b.fire("history");
  assert.equal(b.e("rows").children.length, 2);
  b.e("rows").children[1].children[0].children[0].click();
  b.e("detail").children.at(-1).click();
  assert.equal(b.state.native, second);
  assert.match(b.text(b.e("detail")), /Incident resolution.*not established/);
  assert.ok(b.state.calls.every(call => call.body === undefined && call.path.endsWith("/investigations")));
});
test("active is the default for zero, one or multiple cases without inventing closed incidents or choosing a case", async () => {
  for (const count of [0, 1, 3]) {
    const b = await browser(), entry = fixture().cases[0];
    b.state.value.cases = [fixture().cases[1], ...Array.from({length:count}, (_, index) =>
      ({...structuredClone(entry), id:`b0000000-0000-4000-8000-${String(index).padStart(12, "0")}`}))];
    await b.fire("refresh");
    assert.equal(b.e("active").attributes["aria-pressed"], "true");
    assert.equal(b.e("rows").children.length, count);
    assert.equal(b.e("detail").hidden, true);
    if (!count) assert.match(b.e("empty").textContent, /No active cases.*History.*resolution remains unknown/);
    await b.fire("history"); assert.equal(b.e("rows").children.length, count + 1);
  }
});
test("stale case controls cannot open a different snapshot, and loading/error are not a zero result", async () => {
  const b = await browser();
  const staleRow = b.e("rows").children[0].children[0].children[0];
  staleRow.click(); const staleAction = b.e("detail").children.at(-1);
  let release; b.state.intercept = () => new Promise(resolve => { release = resolve; });
  const loading = b.fire("refresh"); await settle();
  assert.match(b.e("empty").textContent, /Loading/);
  staleRow.click(); staleAction.click(); assert.equal(b.state.audit, 0);
  release(fixture()); await loading;
  staleAction.click(); assert.equal(b.state.audit, 0);
  b.state.intercept = async () => { throw new Error("Investigation permission denied"); };
  await b.fire("refresh");
  assert.match(b.e("empty").textContent, /unavailable.*No zero-case/);
  assert.match(b.e("status").textContent, /permission denied/);
  assert.equal(b.e("detail").hidden, true);
});
test("search, source, status and inclusive UTC admission dates filter history", async () => {
  const b = await browser();
  await b.fire("history");
  b.e("search").value = "tank-01"; await b.fire("search", "input");
  assert.equal(b.e("rows").children.length, 1);
  b.e("search").value = ""; b.e("source").value = "hmi-failed-signins"; await b.fire("source", "change");
  assert.equal(b.e("rows").children.length, 1);
  b.e("source").value = ""; b.e("state").value = "analysis-completed"; await b.fire("state", "change");
  assert.equal(b.e("rows").children.length, 1);
  b.e("state").value = ""; b.e("since").value = b.e("until").value = "2026-12-13";
  await b.fire("since", "input"); assert.equal(b.e("rows").children.length, 2);
  b.e("since").value = "2026-12-14"; await b.fire("since", "input");
  assert.equal(b.e("rows").children.length, 0); assert.match(b.e("empty").textContent, /must not follow/);
  assert.equal(filtered(fixture().cases, {tab: "active", search: "HMI"}).length, 1);
});
test("failed refresh clears prior rows and selected advice; empty history never claims no incidents", async () => {
  const b = await browser();
  b.e("rows").children[0].children[0].children[0].click();
  b.state.intercept = async () => { throw new Error("Fixture storage unavailable"); };
  await b.fire("refresh");
  assert.equal(b.e("rows").children.length, 0); assert.equal(b.e("detail").hidden, true);
  assert.match(b.e("health").textContent, /unavailable/);
  assert.match(b.e("status").textContent, /Fixture storage unavailable/);
  b.state.intercept = null; b.state.value.cases = []; await b.fire("refresh");
  assert.match(b.e("empty").textContent, /not proof of no suspicious activity/);
});
test("completed Coach reference guidance is not misrepresented as a missing finding", async () => {
  const b = await browser();
  b.state.value.cases[0].stages[0].summary = ""; await b.fire("refresh");
  b.e("rows").children[0].children[0].children[0].click();
  assert.match(b.text(b.e("detail")), /Validated outcome: guidance/);
  assert.doesNotMatch(b.text(b.e("detail")), /No current validated finding/);
});
test("logout invalidates pending reads and clears filters, counts and case details", async () => {
  const b = await browser();
  let resolve;
  b.state.intercept = () => new Promise(done => { resolve = done; });
  const request = b.fire("refresh"); await settle();
  b.e("search").value = "private"; b.panel.clear();
  resolve(fixture()); await request;
  assert.equal(b.e("rows").children.length, 0);
  assert.equal(b.e("detail").hidden, true); assert.equal(b.e("search").value, "");
  assert.equal(b.e("counts").textContent, ""); assert.equal(b.e("refresh").disabled, true);
});
test("validation rejects foreign scope, duplicates, fabricated resolution and malformed timelines", () => {
  assert.equal(validate(fixture()).cases.length, 2);
  for (const change of [
    value => { value.utilityId = "foreign"; },
    value => { value.cases[0].utilityId = "foreign"; },
    value => { value.cases.push(value.cases[0]); },
    value => { value.cases[0].incidentResolution = "resolved-by-agent"; },
    value => { value.cases[0].active = false; },
    value => { value.cases[0].timeline[0].at = "invalid"; },
    value => { value.cases[0].stages.push(value.cases[0].stages[0]); },
  ]) {
    const value = fixture(); change(value); assert.throws(() => validate(value));
  }
});
test("the actual cyber controller composes the new dashboard under existing delegated view access", async () => {
  const d = dom(), calls = [];
  let auditMissing = false;
  const context = vm.createContext({document: d.document, TextEncoder, console, module: {exports: {}},
    require: require("node:module").createRequire(require.resolve("../site/target/static/cyber_review.js"))});
  vm.runInContext(readFileSync("site/target/static/investigations.js", "utf8"), context);
  vm.runInContext(readFileSync("site/target/static/cyber_review.js", "utf8"), context);
  const panel = context.module.exports.create(d.document, async (path, body) => {
    calls.push({path, body});
    if (path.endsWith("/api/access")) return {actorId: second, utilityId: utility, permissions: ["view"]};
    if (path.endsWith("/investigations")) return fixture();
    if (path.endsWith("/failed-signins")) return {utilityId: utility, sourceKind: "hmi-failed-signins",
      enabled: false, notificationsEnabled: false, cases: auditMissing ? [] : [
        {id, utilityId:utility, sourceKind:"hmi-failed-signins", sourceEvidenceSha256:"a".repeat(64)},
        {id:second, utilityId:utility, sourceKind:"hmi-failed-signins", sourceEvidenceSha256:"b".repeat(64)}]};
    if (path.endsWith("/cases/" + second)) return {id: second, utilityId: utility, revision: 1,
      review: null, handoff: null, audit: [], versions: [{version: 1, packetSha256: "a".repeat(64),
        submittedBy: id, submittedAt: at, packet: {sentinelIncidentId: second,
          reportMarkdown: "Saved fixture, not a live report.", reportSha256: "b".repeat(64),
          configurationVersion: 1, assetIds: ["tank-01"], binding: {workspaceId: id,
            configurationVersion: 1, configurationSha256: "c".repeat(64), contextSha256: "d".repeat(64)}}}]};
    throw new Error("Unexpected request " + path);
  }, {signIn() {}, signOut() {}, confirmDiscard: () => false});
  await panel.connect(); await settle();
  assert.equal(d.e("rows").children.length, 1);
  assert.equal(calls.length, 2); assert.ok(calls.every(call => call.body === undefined));
  d.e("rows").children[0].children[0].children[0].click();
  d.e("detail").children.at(-1).click(); await settle();
  assert.equal(d.details.open, false, "Routine case review must not open technical/import fields");
  assert.equal(d.get("cyber-audit-workspace").hidden, false);
  assert.equal(d.get("cyber-case-id").value, "", "An audit case ID is not a Sentinel lookup ID");
  assert.doesNotMatch([...d.get("cyber-failed-signins").children].map(x =>
    [x.textContent, ...x.children.map(y => y.textContent)].join(" ")).join(" "), new RegExp(second));
  assert.ok(calls.at(-1).path.endsWith("/failed-signins"));
  auditMissing = true;
  d.e("detail").children.at(-1).click(); await settle();
  assert.equal(d.get("cyber-audit-workspace").hidden, true);
  assert.match(d.get("cyber-status").textContent, /Selected sign-in case is not present.*no other case/);
  auditMissing = false;
  d.e("history").click();
  d.e("rows").children[1].children[0].children[0].click();
  d.e("detail").children.at(-1).click(); await settle();
  assert.equal(d.get("cyber-case-id").value, second);
  assert.equal(d.get("cyber-case-workspace").hidden, false);
  assert.equal(d.get("cyber-review-form").hidden, true, "View-only permission does not advertise a decision");
  assert.equal(d.details.open, false);
  assert.equal(d.get("cyber-report").textContent, "Saved fixture, not a live report.");
  assert.match(d.get("cyber-status").textContent, /No decision or dispatch/);
  d.get("cyber-markdown").events.input();
  const reads = calls.length;
  d.e("detail").children.at(-1).click(); await settle();
  assert.equal(calls.length, reads, "Cancelled discard cannot read or replace the unsaved report.");
  assert.ok(calls.every(call => call.body === undefined));
  panel.clear(); assert.equal(d.e("rows").children.length, 0);
});
