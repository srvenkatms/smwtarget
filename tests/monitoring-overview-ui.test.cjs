const test = require("node:test");
const assert = require("node:assert/strict");
const history = require("../site/target/static/monitoring_history.js");
const utilities = require("../site/target/static/utility_navigation.js");
const fixture = require("./fixtures/monitoring-history.json");
const demo = "utility-demo-001", sync = "utility-sync";
test("monitoring hashes render distinct summary/details for exact utilities and preserve view when switching", () => {
  for (const utility of [demo, sync]) {
    assert.equal(utilities.monitoringView("#dashboard", utility), "dashboard");
    assert.equal(utilities.monitoringView("#signals", utility), "signals");
    assert.equal(utilities.monitoringView("", utility), utility === demo ? "dashboard" : "signals");
    const d = document(), select = d.element("select");
    let active = "dashboard";
    const routes = [], target = utility === demo ? sync : demo;
    const picker = utilities.create(d, select, d.element("status"), utility, () => {}, path => routes.push(path), () => active);
    picker.set({utilities:[{utilityId:demo, displayName:demo}, {utilityId:sync, displayName:"Utility-Sync"}]});
    for (const view of ["dashboard", "signals"]) {
      active = view; utilities.renderMonitoring(d, utility, view);
      assert.equal(d.element(utility === sync ? "sync-dashboard-panel" : "dashboard-panel").hidden, view !== "dashboard");
      assert.equal(d.element(utility === sync ? "sync-evidence-panel" : "signals-panel").hidden, view !== "signals");
      select.value = target; select.events.change();
      assert.equal(routes.at(-1), (target === sync ? "/utilities/utility-sync/" : "/") + "#" + view);
    }
  }
  assert.throws(() => utilities.monitoringView("#dashboard", "utility-01"));
});
test("the shared production/preview router renders actual investigation sections, never plant details for a security hash", () => {
  const d = document(), views = utilities.evidenceViews(true);
  for (const hash of ["#dashboard", "#signals", "#investigations", "#signals", "#security-review", "#dashboard"]) {
    const view = utilities.evidenceView(hash, views);
    utilities.renderEvidence(d, views, view);
    assert.equal(d.element("view-title").textContent, views[view][0]);
    assert.equal(d.element("dashboard-panel").hidden, view !== "dashboard");
    assert.equal(d.element("signals-panel").hidden, view !== "signals");
    assert.equal(d.element("process-panel").hidden, view !== "signals");
    assert.equal(d.element("investigations-panel").hidden, view !== "investigations");
    assert.equal(d.element("evidence-toolbar").hidden, view !== "signals");
    assert.equal(d.element("evidence-navigation").hidden, view !== "signals");
  }
  assert.equal(utilities.evidenceView("#investigations", utilities.evidenceViews()), null);
  assert.equal(utilities.evidenceView("#unknown", views), null);
  assert.throws(() => utilities.renderEvidence(d, views, "unknown"));
  for (const hash of ["#investigations", "#unknown"]) {
    const view = utilities.monitoringView(hash, sync);
    utilities.renderMonitoring(d, sync, view);
    assert.equal(view, "unavailable");
    assert.equal(d.element("sync-view-title").textContent, "Workspace unavailable");
    assert.equal(d.element("sync-unavailable-panel").hidden, false);
    assert.equal(d.element("sync-dashboard-panel").hidden, true);
    assert.equal(d.element("sync-evidence-panel").hidden, true);
  }
});
test("only unique evidence views bind contextual controls; More tools stays visible for its current view", () => {
  const d = document(), routes = [];
  d.getElementById = id => {
    assert.ok(!["dashboard-tab", "investigations-tab"].includes(id), "Primary destinations have no duplicate controls");
    return d.element(id);
  };
  utilities.bindEvidenceNavigation(d, view => routes.push(view));
  const views = utilities.evidenceViews(true);
  for (const view of ["signals", "process", "security", "iq", "knowledge", "case"]) {
    d.element(view + "-tab").events.click();
    assert.equal(routes.at(-1), view);
    utilities.renderEvidence(d, views, view);
    assert.equal(d.element("evidence-navigation").hidden, false);
    assert.equal(d.element("evidence-tools").open, ["iq", "knowledge", "case"].includes(view));
    assert.equal(d.element(view + "-tab")["aria-current"], "location");
  }
  for (const view of ["dashboard", "investigations"]) {
    utilities.renderEvidence(d, views, view);
    assert.equal(d.element("evidence-navigation").hidden, true);
    assert.equal(d.element("evidence-tools").open, false);
  }
  d.activeElement = d.element("case-tab");
  d.element("evidence-navigation").contains = item => item === d.activeElement;
  d.element("evidence-tools").contains = item => item === d.activeElement;
  let focused = null;
  d.element("signals-tab").focus = () => { focused = "signals"; };
  d.element("main-content").focus = () => { focused = "main"; };
  utilities.renderEvidence(d, views, "signals");
  assert.equal(focused, "signals", "Returning from a tool must not strand focus inside its closed menu");
  utilities.renderEvidence(d, views, "dashboard");
  assert.equal(focused, "main", "Hiding contextual navigation keeps the skip-link/main focus target usable");
});
function document() {
  const nodes = new Map();
  const element = id => {
    if (!nodes.has(id)) nodes.set(id, {textContent:"", value:"", disabled:false, children:[], events:{},
      setAttribute(name, value) { this[name] = value; },
      addEventListener(name, callback) { this.events[name] = callback; },
      replaceChildren(...children) { this.children = children; }});
    return nodes.get(id);
  };
  return {getElementById:id => {
    assert.notEqual(id, "history-coverage", "Removed technical disclosure has no DOM target");
    return element(id);
  }, createElement:() => element(Symbol()), element};
}
test("retained history renders actual aged case and pending review without claiming incident closure", async () => {
  const d = document(), calls = [];
  const panel = history.create(d, demo, async path => { calls.push(path); return structuredClone(fixture); }, () => true);
  await panel.load();
  assert.deepEqual(calls, [`/api/utilities/${demo}/monitoring-history`]);
  assert.equal(d.element("history-latest").textContent, "Low chlorine residual");
  assert.match(d.element("history-latest-reference").textContent, /ClResidual \/ below-minimum/);
  assert.match(d.element("history-latest-detail").textContent, /Nov 25, 2026, 12:01:00 AM UTC/);
  assert.match(d.element("history-pending").textContent, /1 awaiting human review/);
  assert.match(d.element("history-pending-detail").textContent, /resolution/);
  assert.equal(d.element("history-range").textContent, "Records from Nov 25, 2026, 12:00:00 AM UTC to Nov 25, 2026, 12:01:00 AM UTC.");
  assert.equal(d.element("history-range").hidden, false);
  assert.equal(d.element("history-status").textContent, "History checked Nov 27, 2026, 1:00:00 AM UTC.");
});
test("history loading, outage and genuinely empty retained document remain distinct", async () => {
  const d = document();
  let release, result = fixture;
  const panel = history.create(d, demo, () => new Promise(resolve => { release = resolve; }), () => true);
  const loading = panel.load();
  assert.equal(d.element("history-latest").textContent, "Not available");
  assert.match(d.element("history-status").textContent, /Reading/);
  release(result); await loading;
  const failing = history.create(d, demo, async () => { throw new Error("storage offline"); }, () => true);
  await failing.load();
  assert.equal(d.element("history-types").textContent, "Not available");
  assert.match(d.element("history-status").textContent, /storage offline/);
  assert.equal(d.element("history-range").hidden, true);
  assert.equal(d.element("history-range").textContent, "");
  const empty = {...structuredClone(fixture), caseCount:0, latestCase:null, pending:{humanReview:0, investigation:0},
    resolutionUnknownCount:0, issueTypes:[],
    coverage:{...fixture.coverage, firstObservedAt:null, lastObservedAt:null}};
  const none = history.create(d, demo, async () => empty, () => true);
  await none.load();
  assert.equal(d.element("history-latest").textContent, "No retained Monitoring cases");
  assert.equal(d.element("history-types").textContent, "0 retained concern cases");
  assert.equal(d.element("history-latest-source").hidden, true);
  assert.equal(d.element("history-range").hidden, true);
});
test("recorded human review does not remain labelled awaiting review or imply incident closure", async () => {
  const d = document(), reviewed = structuredClone(fixture);
  reviewed.latestCase.humanReview = "recorded"; reviewed.pending.humanReview = 0;
  const panel = history.create(d, demo, async () => reviewed, () => true);
  await panel.load();
  assert.match(d.element("history-latest-detail").textContent, /Human review recorded/);
  assert.doesNotMatch(d.element("history-latest-detail").textContent, /Awaiting human review/);
  assert.match(d.element("history-latest-detail").textContent, /Incident resolution unknown/);
});
test("foreign, truncated, invented totals or closed-incident claims cannot populate historical cards", () => {
  for (const change of [
    p => {p.utilityId = sync;}, p => {p.coverage.truncated = true;},
    p => {p.issueTypes[0].count = 2;}, p => {p.latestCase.incidentResolution = "closed";},
    p => {p.pending.humanReview = 2;},
  ]) {
    const body = structuredClone(fixture); change(body);
    assert.throws(() => history.validate(body, demo));
  }
});
test("operator history times use explicit UTC, seconds and readable dates without fractional seconds", () => {
  for (const [value, expected] of [
    ["2026-12-30T04:59:25.123456+00:00", "Dec 30, 2026, 4:59:25 AM UTC"],
    ["2026-12-30T00:01:02+02:00", "Dec 29, 2026, 10:01:02 PM UTC"],
    ["2026-12-30T23:01:02-02:00", "Dec 31, 2026, 1:01:02 AM UTC"],
    ["2024-02-29T12:00:00Z", "Feb 29, 2024, 12:00:00 PM UTC"],
  ]) assert.equal(history.formatTime(value), expected);
  for (const value of [null, undefined, "", "invalid", "2026-12-30", "2026-12-30T04:59:25",
    "2026-02-30T04:59:25Z", "2026-12-30T24:00:00Z", "2026-12-30T04:59:60Z"]) {
    assert.equal(history.formatTime(value), null);
    const body = structuredClone(fixture); body.generatedAt = value;
    assert.throws(() => history.validate(body, demo));
  }
});
test("late history cannot restore after a scope clear, sign-out or session expiry", async () => {
  const d = document();
  let release, current = true;
  const panel = history.create(d, sync, () => new Promise(resolve => { release = resolve; }), () => current);
  const loading = panel.load();
  current = false; panel.clear("Utility changed; prior history cleared.");
  release({...structuredClone(fixture), utilityId:sync}); await loading;
  assert.equal(d.element("history-latest").textContent, "Not available");
  assert.match(d.element("history-status").textContent, /Utility changed/);
  assert.equal(d.element("history-range").hidden, true);
  assert.equal(d.element("history-range").textContent, "");
});
test("a late history response cannot re-enable controls after reader access is denied", async () => {
  const d = document();
  let release;
  const panel = history.create(d, demo, () => new Promise(resolve => { release = resolve; }), () => true);
  const loading = panel.load();
  panel.clear("Reader access denied.");
  release(structuredClone(fixture)); await loading;
  assert.equal(d.element("history-refresh").disabled, true);
  assert.match(d.element("history-status").textContent, /Reader access denied/);
});
test("only actual granted IDs populate the picker and a switch clears before route navigation without run/case state", () => {
  const d = document(), select = d.element("select"), status = d.element("status"), calls = [];
  const picker = utilities.create(d, select, status, demo, () => calls.push("clear"), path => calls.push(path));
  picker.set({utilities:[{utilityId:demo, displayName:demo}, {utilityId:sync, displayName:"Utility-Sync"}]});
  assert.equal(select.value, demo);
  assert.deepEqual(select.children.slice(1).map(item => item.value), [demo, sync]);
  assert.match(select.children[2].textContent, /Utility-Sync.*utility-sync/);
  select.value = sync; select.events.change();
  assert.deepEqual(calls, ["clear", "/utilities/utility-sync/#signals"]);
  const back = utilities.create(d, select, status, sync, () => calls.push("clear-sync"), path => calls.push(path));
  back.set({utilities:[{utilityId:demo, displayName:demo}, {utilityId:sync, displayName:"Utility-Sync"}]});
  select.value = demo; select.events.change();
  assert.deepEqual(calls.slice(-2), ["clear-sync", "/#signals"]);
});
test("unassigned and unsupported utility IDs never alias demo; unavailable selection and cancelled edits preserve scope", () => {
  const d = document(), select = d.element("select"), status = d.element("status"), calls = [];
  const picker = utilities.create(d, select, status, demo, () => false, path => calls.push(path));
  assert.equal(picker.set({utilities:[{utilityId:sync, displayName:"Utility-Sync"}]}), false);
  assert.equal(select.value, "");
  picker.set({utilities:[{utilityId:demo, displayName:demo}, {utilityId:sync, displayName:"Utility-Sync"},
    {utilityId:"utility-01", displayName:"Separately configured utility"}]});
  assert.equal(select.children[3].disabled, true);
  select.value = "utility-01"; select.events.change();
  assert.equal(select.value, demo); assert.deepEqual(calls, []);
  select.value = sync; select.events.change();
  assert.equal(select.value, demo); assert.deepEqual(calls, []);
  assert.throws(() => utilities.validate({utilities:[{utilityId:demo, displayName:""}, {utilityId:demo, displayName:"X"}]}));
  picker.clear(); assert.equal(select.disabled, true); assert.equal(select.children.length, 0);
});
test("missing and nonstring utility IDs cannot be coerced into granted identities", () => {
  for (const utilityId of [undefined, null, 1, {}, ["utility-sync"]]) {
    assert.throws(() => utilities.validate({utilities:[{utilityId, displayName:"Untrusted identity"}]}));
  }
});
