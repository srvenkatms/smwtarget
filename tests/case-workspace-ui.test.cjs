const test = require("node:test");
const assert = require("node:assert/strict");
const {create, target, plant} = require("../site/target/static/cases.js");
const Setup = require("../site/target/static/utility_setup.js");
const Advisory = require("../site/target/static/advisory_review.js");
const Followup = require("../site/target/static/monitoring_followup.js");
global.InvestigationsPanel = require("../site/target/static/investigations.js");
const demo = "utility-demo-001", sync = "utility-sync", id = "11111111-2222-4333-8444-555555555555";
const now = "2026-12-30T12:00:00Z";
const settle = () => new Promise(resolve => setImmediate(resolve));
function dom() {
  const nodes = new Map();
  const node = (tag = "div") => ({tag, value: "", textContent: "", children: [], events: {}, attrs: {}, hidden: false,
    disabled: false, checked: false, addEventListener(name, callback) { this.events[name] = callback; },
    replaceChildren(...children) { this.children = children; }, append(...children) { this.children.push(...children); },
    setAttribute(name, value) { this.attrs[name] = value; }, getAttribute(name) { return this.attrs[name]; },
    focus() { this.focused = true; }});
  const document = {getElementById(name) {
    if (!nodes.has(name)) nodes.set(name, node()); return nodes.get(name);
  }, createElement: node, querySelectorAll: () => []};
  return {document, el: name => document.getElementById(name)};
}
function history(utility = demo) {
  return {schemaVersion: "1", utilityId: utility, revision: 3, caseCount: 1,
    coverage: {completeForRetainedDocument: true, truncated: false},
    cases: [{id, issueType: "ClResidual / below-minimum", severity: "medium",
      firstObservedAt: now, lastObservedAt: now, followupStatus: "awaiting-human-review",
      humanReview: "not-recorded", incidentResolution: "not-established"}]};
}
function security() {
  return {schemaVersion: "1", utilityId: demo, generatedAt: now,
    runtime: {enabled: false, notificationsEnabled: false}, limitations: [], cases: [{
      id, utilityId: demo, sourceKind: "native-report", title: "Saved report", state: "awaiting-human",
      active: true, incidentResolution: "not-established", severity: "medium", createdAt: now, updatedAt: now,
      activityStart: now, activityEnd: now, assetIds: [], waitingOn: ["Human review"],
      stages: [], notifications: [], timeline: [],
    }]};
}
function fixture(api = async path => path.includes("monitoring-cases") ? history() : security()) {
  const {document, el} = dom(), calls = [], routes = [];
  function panel(name) {
    return {clear() { calls.push([name, "clear"]); }, isBusy: () => false, hasUnsavedChanges: () => false,
      prepareSelection: () => true, connect: (...args) => { calls.push([name, "connect", ...args]); },
      load: (...args) => { calls.push([name, "load", ...args]); },
      openCase: (...args) => { calls.push([name, "open", ...args]); return true; }};
  }
  const panels = {native: panel("native"), followup: panel("followup"), advisory: panel("advisory")};
  const controller = create(document, api, panels, {confirmDiscard: () => true, navigate: item => routes.push(item)});
  const connect = requested => controller.connect([demo, sync], {utilityId: demo, permissions: ["view"]},
    [demo, sync].map(utilityId => ({utilityId, permissions: ["view"]})), requested || {utility: demo});
  return {controller, connect, panels, calls, routes, document, get: el, el: name => el("cases-" + name)};
}
test("Setup shows exactly one section, preserves unsaved fields and routes canonical legacy cases", () => {
  const {document, el} = dom(), events = {}, window = {location: {hash: ""}, addEventListener(name, fn) { events[name] = fn; }};
  Setup.create(document, window);
  assert.equal(el("about").hidden, false);
  assert.equal(el("publication").hidden, true);
  el("display-name").value = "UNSAVED";
  window.location.hash = "#equipment"; events.hashchange();
  assert.equal(el("about").hidden, true); assert.equal(el("equipment").hidden, false);
  window.location.hash = "#publication"; events.hashchange();
  assert.equal(el("configuration").hidden, true); assert.equal(el("publication").focused, true);
  assert.equal(el("display-name").value, "UNSAVED");
  el("recipients").closest = () => ({id: "notifications"});
  el("configuration").events.invalid({target: el("recipients")});
  assert.equal(window.location.hash, "#notifications");
  assert.equal(el("notifications").hidden, false);
  assert.equal(el("recipients").focused, true);
  assert.equal(Setup.destination(`#monitoring-followup/${demo}/${id}`),
    `/cases/?utilityId=${demo}&source=monitoring&caseId=${id}`);
  assert.equal(Setup.destination(`#monitoring-followup/${sync}/${id}`), null);
  assert.equal(Setup.destination("#monitoring-followup/utility-demo-001/------------------------------------"), null);
});
test("case route rejects foreign, duplicate, malformed and cross-utility source selections", () => {
  assert.deepEqual(target(""), {utility: "", source: "", id: ""});
  assert.equal(target(`?utilityId=${sync}&source=monitoring&caseId=${id}`).id, id);
  for (const search of [`?utilityId=${demo}&utilityId=${sync}`, "?utilityId=foreign",
    `?utilityId=${demo}&source=monitoring`, `?utilityId=${sync}&source=native-report&caseId=${id}`,
    `?utilityId=${demo}&source=monitoring&caseId=bad`, `?utilityId=${demo}&next=https://example.com`])
    assert.throws(() => target(search));
  assert.throws(() => target("", "#case"));
  assert.throws(() => plant(history(demo), sync));
});
test("one list retains namespaced same-UUID records and reads only the explicitly selected original case", async () => {
  const f = fixture();
  await f.connect();
  assert.equal(f.el("list").children.length, 2);
  assert.equal(f.calls.some(call => call[1] === "load" || call[1] === "open"), false);
  f.el("list").children[0].events.click(); await settle();
  assert.deepEqual(f.routes.at(-1), {utility: demo, source: "monitoring", id});
  assert.equal(f.calls.filter(call => call[0] === "followup" && call[1] === "load").length, 1);
  f.el("list").children[1].events.click(); await settle();
  assert.deepEqual(f.calls.find(call => call[1] === "open"), ["native", "open", "native-report", id]);
  assert.equal(f.el("detail").focused, true);
  f.el("filter").value = "both"; f.el("filter").events.change();
  assert.match(f.el("count").textContent, /classification unavailable/);
  assert.doesNotMatch(f.el("count").textContent, /^0/);
  assert.equal(f.el("list").children.length, 0);
});
test("an exact source deep link selects that original record even when another source has the same UUID", async () => {
  const f = fixture();
  await f.connect({utility: demo, source: "native-report", id});
  assert.deepEqual(f.calls.find(call => call[1] === "open"), ["native", "open", "native-report", id]);
  assert.equal(f.calls.some(call => call[0] === "followup" && call[1] === "load"), false);
});
test("source denial is not zero cases and does not hide independently authorized inventory", async () => {
  const f = fixture(async path => {
    if (path.includes("monitoring-cases")) throw new Error("Reader denied");
    return security();
  });
  await f.connect({utility: demo, source: "monitoring", id});
  const allText = node => [node.textContent, ...node.children.map(allText)].join(" ");
  assert.match(allText(f.el("detail")), /Selected reference only; authorized inventory evidence is unavailable/);
  assert.doesNotMatch(allText(f.el("detail")), /Authorized selected source inventory only/);
  assert.equal(f.el("list").children.length, 1);
  assert.match(f.el("plant-status").textContent, /Reader denied/);
  f.el("filter").value = "plant"; f.el("filter").events.change();
  assert.match(f.el("count").textContent, /No case count established/);
  f.el("filter").value = "security"; f.el("filter").events.change();
  assert.equal(f.el("list").children.length, 1);
});
test("utility switch clears names immediately; late old-scope inventory never returns", async () => {
  let release;
  const f = fixture(path => path.includes(demo)
    ? new Promise(resolve => { if (path.includes("monitoring-cases")) release = () => resolve(history()); else resolve(security()); })
    : Promise.resolve(history(sync)));
  const pending = f.connect();
  f.el("utility").value = sync; f.el("utility").events.change(); await settle();
  assert.equal(f.el("list").children.length, 1);
  assert.match(f.el("security-status").textContent, /not available for this utility/);
  release(); await pending;
  assert.equal(f.el("list").children.length, 1);
  f.el("list").children[0].events.click(); await settle();
  assert.deepEqual(f.calls.find(call => call[0] === "advisory" && call[1] === "load").slice(0, 4),
    ["advisory", "load", id, ["view"]]);
  assert.equal(f.calls.some(call => call[0] === "native" && call[1] === "open"), false);
});
test("unavailable selected Demo workflow keeps its inventory briefing, clears other case findings and never expands action scope", async () => {
  const other = "22222222-3333-4444-8555-666666666666", calls = [];
  let failure = false;
  const api = async (path, body) => {
    calls.push({path, body});
    if (path.includes("monitoring-cases")) {
      const value = history(path.includes(sync) ? sync : demo);
      if (value.utilityId === demo) {
        value.cases[0].followupStatus = "pending-mon07";
        value.cases.push({...value.cases[0], id: other, issueType: "FICTIONAL other concern"});
        value.caseCount++;
      }
      return value;
    }
    if (path.includes("monitoring-case-workflow")) {
      if (path.endsWith(id)) throw new Error("Targeted case workflow is not enabled");
      if (failure) throw new Error("FICTIONAL source unavailable");
      return {utilityId: demo, caseId: other, workflowRevision: 1, sourceSha256: "a".repeat(64),
        case: {id: other, utilityId: demo}, status: "pending-mon07", followUp: null, limitations: [],
        capabilities: {canRun: false, canNotify: false, canReview: false}};
    }
    return security();
  };
  const f = fixture(api);
  f.panels.followup = Followup.create(f.document, api, "/administration",
    (...args) => f.controller.briefingAvailable(...args));
  const text = node => node.hidden ? "" : [node.textContent,
    ...(node.tag === "details" && !node.open ? node.children.slice(0, 1) : node.children).map(text)].join(" ");
  const all = node => [node, ...node.children.flatMap(all)];
  await f.connect({utility: demo, source: "monitoring", id});
  let fallback = f.el("detail").children[1];
  assert.equal(fallback.hidden, false);
  assert.equal(all(fallback).filter(node => node.tag === "th" && node.scope === "row").length, 7);
  assert.match(text(fallback), /Waiting for investigation/);
  assert.match(text(fallback), /First observed: 30 Dec 2026, 12:00:00 UTC/);
  assert.match(text(fallback), /Historical observations are not included/);
  assert.match(f.get("followup-status").textContent, /Targeted case workflow is not enabled/);
  assert.equal(calls.some(call => call.path.endsWith(`/monitoring-case-workflow/${id}`)), true);
  assert.equal(calls.some(call => call.path.includes("/monitoring-followup/")), false);
  assert.equal(f.get("followup-review-controls").hidden, true);
  assert.equal(f.get("followup-supporting").hidden, true);
  f.controller.briefingAvailable(sync, "monitoring", id, true);
  f.controller.briefingAvailable(demo, "native-report", id, true);
  f.controller.briefingAvailable(demo, "monitoring", other, true);
  assert.equal(fallback.hidden, false);
  f.el("list").children[1].events.click(); await settle();
  fallback = f.el("detail").children[1];
  assert.equal(fallback.hidden, true);
  assert.match(text(f.get("followup-readable")), /FICTIONAL other concern/);
  assert.match(text(f.get("followup-readable")), /First observed: 30 Dec 2026/);
  failure = true;
  await f.get("followup-load").events.click();
  assert.equal(fallback.hidden, false);
  assert.equal(f.get("followup-readable").children.length, 0);
  assert.match(f.get("followup-status").textContent, /FICTIONAL source unavailable/);
  f.el("list").children[0].events.click(); await settle();
  assert.doesNotMatch(text(f.el("detail")), /FICTIONAL other concern/);
  assert.equal(f.get("followup-note").value, "");
  assert.equal(f.get("followup-approve").disabled, true);
  f.el("utility").value = sync; f.el("utility").events.change(); await settle();
  assert.equal(f.el("detail").hidden, true);
  f.controller.briefingAvailable(demo, "monitoring", id, true);
  assert.equal(f.el("detail").children.length, 0);
  assert.ok(calls.every(call => call.body === undefined));
});
test("logout invalidates pending inventories, detached links and selected details", async () => {
  let release;
  const f = fixture(async path => {
    if (path.includes("monitoring-cases")) await new Promise(resolve => { release = resolve; });
    return path.includes("monitoring-cases") ? history() : security();
  });
  test("in-flight case work prevents a scope/filter change without relabelling the displayed source", async () => {
    const f = fixture();
    await f.connect();
    f.panels.native.isBusy = () => true;
    f.el("utility").value = sync; f.el("utility").events.change();
    assert.equal(f.el("utility").value, demo);
    f.el("filter").value = "both"; f.el("filter").events.change();
    assert.equal(f.el("filter").value, "all");
    assert.equal(f.el("list").children.length, 2);
    assert.match(f.el("status").textContent, /Wait for the selected case request/);
  });
  const pending = f.connect(); f.controller.clear(); release(); await pending;
  assert.equal(f.el("list").children.length, 0);
  assert.equal(f.el("detail").hidden, true);
});
test("advisory review binds the explicit saved case and never retries an uncertain submission", async () => {
  const {document, el} = dom(), calls = [];
  const value = {utilityId: sync, caseId: id, revision: 7, followup: {status: "awaiting-human-review",
    findingsSha256: "a".repeat(64), review: null, draft: {utilityId: sync, caseId: id}}};
  const controller = Advisory.create(document, async (path, body) => {
    calls.push({path, body}); if (body) throw new Error("Uncertain write"); return structuredClone(value);
  });
  await controller.load(id, ["view"]);
  assert.equal(el("advisory-confirmed").disabled, true);
  await controller.load(id, ["view", "approve"]);
  assert.equal(el("advisory-review").disabled, true);
  el("advisory-confirmed").checked = true; el("advisory-confirmed").events.change();
  await el("advisory-review").events.click();
  assert.deepEqual(calls.at(-1).body, {expectedRevision: 7, findingsSha256: "a".repeat(64), contentReviewed: true});
  await el("advisory-review").events.click();
  assert.equal(calls.filter(call => call.body).length, 1);
  assert.equal(el("advisory-review").disabled, true);
  assert.match(el("advisory-status").textContent, /no automatic retry/);
});
test("only an exact confirmed advisory review is shown as recorded, and stale reads clear on logout", async () => {
  const {document, el} = dom();
  const value = {utilityId: sync, caseId: id, revision: 7, followup: {status: "awaiting-human-review",
    findingsSha256: "a".repeat(64), review: null, draft: {utilityId: sync, caseId: id}}};
  let release, pending = false;
  const controller = Advisory.create(document, async (_, body) => {
    if (pending) return new Promise(resolve => { release = resolve; });
    const result = structuredClone(value);
    if (body) {
      result.revision++;
      result.followup.review = {actorId: id, reviewedAt: now, findingsSha256: body.findingsSha256,
        decision: "reviewed-requires-operator-decision", equipmentActionAuthorized: false, closureAuthorized: false};
    }
    return result;
  });
  await controller.load(id, ["view", "approve"]);
  el("advisory-confirmed").checked = true; el("advisory-confirmed").events.change();
  await el("advisory-review").events.click();
  assert.match(el("advisory-status").textContent, /Human review recorded/);
  assert.equal(el("advisory-review").disabled, true);
  pending = true;
  const loading = controller.load(id, ["view", "approve"]); controller.clear();
  release(value); await loading;
  assert.equal(el("advisory-record").textContent, "");
  assert.equal(el("advisory-review").disabled, true);
});
