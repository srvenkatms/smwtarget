const test = require("node:test");
const assert = require("node:assert/strict");
const dashboard = require("../site/target/static/operations_dashboard.js");
const retained = require("./fixtures/monitoring-history.json");
const utility = "utility-demo-001";
function fixture() {
  const value = structuredClone(retained);
  value.generatedAt = "2026-11-27T01:00:00Z";
  value.cases = [value.latestCase];
  return value;
}
function evidence() {
  return {schemaVersion:"1", utilityId:utility, windowMinutes:60, generatedAt:"2026-11-27T01:00:00Z",
    records:[], process:null, health:[{kind:"process", assetId:"plc-01", status:"no-records-in-window", lastObservedAt:null}],
    sourceErrors:[], coverage:[]};
}
function document() {
  const nodes = new Map();
  function node() {
    return {textContent:"", value:"24", disabled:false, style:{}, children:[], events:{},
      append(...children) { this.children.push(...children); },
      replaceChildren(...children) { this.children = children; },
      setAttribute(name, value) { this[name] = value; },
      addEventListener(name, handler) { this.events[name] = handler; }};
  }
  return {createElement:node, getElementById(id) {
    if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id);
  }};
}
const el = (d, name) => d.getElementById("operations-" + name);
const flatten = item => item.textContent + item.children.map(flatten).join(" ");
test("bounded retained case windows use actual observation time, inclusive edges and UTC trend", () => {
  const value = dashboard.inventory(fixture(), utility);
  assert.equal(dashboard.bounded(value, 24).length, 0);
  assert.equal(dashboard.bounded(value, 168).length, 1);
  assert.equal(dashboard.bounded(value, 720).length, 1);
  value.cases[0].lastObservedAt = "2026-11-26T01:00:00Z";
  assert.equal(dashboard.bounded(value, 24).length, 1);
  value.cases[0].lastObservedAt = "2026-11-26T00:59:59Z";
  assert.equal(dashboard.bounded(value, 24).length, 0);
  assert.equal(dashboard.trend(value).reduce((sum, day) => sum + day.count, 0), 1);
  assert.throws(() => dashboard.bounded(value, 48));
});
test("loaded controller uses scoped existing reads, real case deep link and truthful unsupported filters", async () => {
  const d = document(), calls = [];
  const panel = dashboard.create(d, utility, async path => {
    calls.push(path); return path.includes("monitoring-cases") ? fixture() : evidence();
  }, () => true);
  await panel.load();
  assert.deepEqual(calls, [`/api/utilities/${utility}/monitoring-cases`, `/api/utilities/${utility}/evidence?windowMinutes=60`]);
  assert.equal(el(d, "concerns").textContent, "0");
  assert.equal(el(d, "cases-status").textContent, "No concerns in window");
  assert.match(el(d, "coverage").textContent, /not a health verdict/);
  el(d, "window").value = "168"; el(d, "window").events.change();
  assert.equal(el(d, "concerns").textContent, "1");
  assert.equal(el(d, "review").textContent, "1");
  assert.equal(el(d, "cases").children[0].children[0].children[0].href,
    "/cases/?" + new URLSearchParams({utilityId:utility, source:"monitoring", caseId:fixture().cases[0].id}));
  el(d, "security").events.click();
  assert.equal(el(d, "cases").children.length, 0);
  assert.equal(el(d, "cases-status").textContent, "Open Cases for security cases");
  el(d, "combined").events.click();
  assert.equal(el(d, "cases-status").textContent, "No verified cyber-physical classification");
  assert.equal(el(d, "fresh").textContent, "0 / 1");
  assert.match(flatten(el(d, "feeds")), /no records in window/);
});
test("foreign/malformed inventory and contradictory evidence fail explicitly without invented zero", async () => {
  for (const change of [
    v => { v.utilityId = "utility-sync"; }, v => { v.cases = []; },
    v => { v.cases[0].severity = "safe"; }, v => { v.cases[0].incidentResolution = "closed"; },
  ]) {
    const value = fixture(); change(value); assert.throws(() => dashboard.inventory(value, utility));
  }
  assert.throws(() => dashboard.evidence({...evidence(), utilityId:"utility-sync"}, utility));
  assert.throws(() => dashboard.evidence({...evidence(), process:{utilityId:utility, payload:{TankLevelPct:50}}}, utility));
  const d = document(), panel = dashboard.create(d, utility, async () => { throw new Error("HTTP 403 utility denied"); }, () => true);
  await panel.load();
  assert.equal(el(d, "concerns").textContent, "--");
  assert.equal(el(d, "cases-status").textContent, "Cases unavailable");
  assert.match(el(d, "coverage").textContent, /403 utility denied/);
  assert.equal(el(d, "status").textContent, "Partial data");
  assert.equal(el(d, "refresh").disabled, false);
});
test("empty retained document, partial feed outage and recorded review do not imply resolution", async () => {
  const d = document(), value = fixture();
  value.latestCase.humanReview = "recorded"; value.pending.humanReview = 0;
  const panel = dashboard.create(d, utility, async path => path.includes("monitoring-cases") ? value
    : {...evidence(), sourceErrors:["process"], health:[{kind:"process", assetId:"plc-01", status:"unavailable", lastObservedAt:null}]}, () => true);
  el(d, "window").value = "168"; await panel.load();
  assert.equal(el(d, "review").textContent, "0");
  assert.equal(el(d, "fresh").textContent, "--");
  assert.match(el(d, "evidence-status").textContent, /Partial/);
  assert.match(flatten(el(d, "cases")), /human review recorded/);
  const empty = {...fixture(), cases:[], caseCount:0, latestCase:null, issueTypes:[],
    pending:{investigation:0, humanReview:0}, resolutionUnknownCount:0,
    coverage:{...fixture().coverage, firstObservedAt:null, lastObservedAt:null}};
  const none = dashboard.create(d, utility, async path => path.includes("monitoring-cases") ? empty : evidence(), () => true);
  await none.load();
  assert.equal(el(d, "concerns").textContent, "0");
  assert.equal(el(d, "cases-status").textContent, "No concerns in window");
  assert.match(el(d, "coverage").textContent, /not a health verdict/);
});
test("loading, sign-out, utility-switch and expired-session races cannot restore retained data", async () => {
  const d = document(); let current = true, release;
  const panel = dashboard.create(d, utility, path => path.includes("monitoring-cases")
    ? new Promise(resolve => { release = resolve; }) : Promise.resolve(evidence()), () => current);
  const loading = panel.load();
  assert.equal(el(d, "concerns").textContent, "--");
  assert.equal(el(d, "status").textContent, "Loading...");
  panel.clear("Utility changed."); current = false; release(fixture()); await loading;
  assert.equal(el(d, "concerns").textContent, "--");
  assert.equal(el(d, "cases").children.length, 0);
  assert.equal(el(d, "status").textContent, "Utility changed.");
  el(d, "window").events.change();
  assert.equal(el(d, "refresh").disabled, true);
});
function alerts(hours = 24) {
  const end = "2026-11-27T01:00:00.000Z";
  return {schemaVersion:"1", utilityId:utility, windowHours:hours, generatedAt:end, windowEnd:end,
    windowStart:new Date(Date.parse(end) - hours * 3600000).toISOString(), status:"queried",
    total:2, observedTotal:2, crossSourceDuplicatesRemoved:1,
    sources:["sentinel", "defender"].map((source, index) => ({source, status:"records-returned",
      count:index + 1, observedCount:index + 1, truncated:false, timeBasis:"native recorded time",
      scannedRecords:index + 1, excludedRecords:0,
      provenance:{service:"Native fixture", collection:"SecurityAlert", scope:"Explicit owned fixture scope"}})),
    coverage:{status:"bounded-source-inventory", perSourceLimit:250,
      limitations:["Actual alert IDs only; no raw logs or incident counts.", "Bounded source inventory, not proof of feed health."]}};
}
test("security controller queries a separate authorized window and renders real source counts, provenance and deduplicated KPI", async () => {
  const d = document(), calls = [];
  const panel = dashboard.create(d, utility, async path => path.includes("monitoring-cases") ? fixture() : evidence(),
    () => true, async path => { calls.push(path); return alerts(Number(new URL("https://fixture" + path).searchParams.get("windowHours"))); });
  await panel.load();
  assert.deepEqual(calls, [`/cyber-review/api/utilities/${utility}/security-alerts?windowHours=24`]);
  assert.equal(el(d, "security-count").textContent, "2");
  assert.equal(el(d, "security-sources").children.length, 2);
  assert.match(flatten(el(d, "security-sources")), /Sentinel-linked.*Defender for Cloud/);
  assert.match(flatten(el(d, "security-coverage")), /Explicit owned fixture scope/);
  assert.match(flatten(el(d, "security-coverage")), /1 exact cross-source duplicate/);
  assert.equal(el(d, "security-status").textContent, "Last 24 h | 2 alerts");
  for (const hours of [168, 720]) {
    el(d, "window").value = String(hours); el(d, "window").events.change();
    assert.equal(el(d, "security-count").textContent, "--");
    await new Promise(setImmediate);
    assert.equal(el(d, "security-count").textContent, "2");
    assert.equal(calls.at(-1), `/cyber-review/api/utilities/${utility}/security-alerts?windowHours=${hours}`);
  }
});
test("queried zero, partial denial, truncation and absent sources are distinguishable from request failure", async () => {
  for (const state of ["zero", "partial", "truncated", "not-configured", "denied"]) {
    const d = document(), value = alerts();
    if (state === "zero") {
      value.total = value.observedTotal = value.crossSourceDuplicatesRemoved = 0;
      for (const source of value.sources) Object.assign(source, {count:0, observedCount:0, status:"no-alerts-in-query"});
    } else if (state !== "denied") {
      value.total = null; value.status = "partial"; value.observedTotal = 1; value.crossSourceDuplicatesRemoved = 0;
      Object.assign(value.sources[1], {count:null, observedCount:state === "truncated" ? 0 : null,
        status:state === "partial" ? "unauthorized" : state, truncated:state === "truncated"});
    }
    const panel = dashboard.create(d, utility, async path => path.includes("monitoring-cases") ? fixture() : evidence(),
      () => true, async () => {
        if (state === "denied") throw Object.assign(new Error("Separate security view permission required"), {status:403});
        return value;
      });
    await panel.load();
    assert.equal(el(d, "security-count").textContent, state === "zero" ? "0" : "--");
    if (state === "denied") {
      assert.equal(el(d, "security-status").textContent, "Access denied");
      assert.match(flatten(el(d, "security-coverage")), /Separate security view/);
      assert.equal(el(d, "security-sources").children.length, 0);
    } else if (state !== "zero") {
      assert.equal(el(d, "security-status").textContent, "Last 24 h | Partial");
      assert.match(flatten(el(d, "security-sources")), new RegExp(state === "partial" ? "Access denied"
        : state === "truncated" ? "0\\+" : "Not configured"));
      assert.match(el(d, "security-count-note").textContent, /incomplete sources/);
    } else assert.equal(el(d, "security-status").textContent, "Last 24 h | 0 alerts");
    assert.equal(el(d, "concerns").textContent, "0");
  }
});
test("security schema rejects foreign utility, wrong bounds, fake totals and failed-source zero", () => {
  for (const damage of [
    value => { value.utilityId = "utility-sync"; },
    value => { value.windowHours = 168; },
    value => { value.windowStart = value.windowEnd; },
    value => { value.total = 100; },
    value => { value.sources[0].status = "unauthorized"; },
    value => { value.sources[0].source = "windows-logs"; },
    value => { value.crossSourceDuplicatesRemoved = 0; },
    value => { value.sources[0].count = 251; },
  ]) {
    const value = alerts(); damage(value);
    assert.throws(() => dashboard.security(value, utility, 24));
  }
});
test("late security window, utility switch and sign-out results cannot restore prior counts", async () => {
  const d = document(), requests = []; let active = true;
  const panel = dashboard.create(d, utility, async path => path.includes("monitoring-cases") ? fixture() : evidence(),
    () => active, path => new Promise(resolve => { requests.push({path, resolve}); }));
  await panel.load();
  el(d, "window").value = "168"; el(d, "window").events.change();
  requests[0].resolve(alerts()); await new Promise(setImmediate);
  assert.equal(el(d, "security-count").textContent, "--");
  requests[1].resolve(alerts(168)); await new Promise(setImmediate);
  assert.equal(el(d, "security-count").textContent, "2");
  el(d, "window").value = "720"; el(d, "window").events.change();
  panel.clear("Utility switched."); active = false;
  requests[2].resolve(alerts(720)); await new Promise(setImmediate);
  assert.equal(el(d, "security-count").textContent, "--");
  assert.equal(el(d, "security-sources").children.length, 0);
  assert.equal(el(d, "security-status").textContent, "Utility switched.");
  el(d, "window").events.change();
  assert.equal(requests.length, 3);
});
test("compact process cards show readings or dashes, with diagnostic prose confined to details", async () => {
  const d = document(), value = evidence();
  const panel = dashboard.create(d, utility, async path => path.includes("monitoring-cases") ? fixture() : value, () => true);
  await panel.load();
  assert.equal(el(d, "process-status").textContent, "Waiting for data | Last 60 min");
  for (const name of ["tank", "chlorine", "pump"]) assert.equal(el(d, name).textContent, "--");
  assert.match(el(d, "process-coverage").textContent, /coverage gap, not a healthy result/);
  value.records = [{eventId:"fixture-process", kind:"process", utilityId:utility}];
  value.process = {eventId:"fixture-process", utilityId:utility, observedAt:value.generatedAt,
    freshness:"fresh", delivery:"timely", payload:{TankLevelPct:72, ClResidual:0.18, PumpState:1}};
  await panel.load();
  assert.equal(el(d, "tank").textContent, "72 %");
  assert.equal(el(d, "chlorine").textContent, "0.18 mg/L");
  assert.equal(el(d, "pump").textContent, "1");
  assert.equal(el(d, "process-status").textContent, "01:00 UTC | fresh");
  assert.match(el(d, "tank-note").textContent, /Lab water process is simulated/);
  assert.equal(el(d, "evidence-status").textContent, "Last 60 min | 01:00 UTC");
  assert.match(el(d, "evidence-coverage").textContent, /Independent of retained case window/);
  value.process.observedAt = "2026-11-27T00:50:00Z"; value.process.freshness = "stale";
  await panel.load();
  assert.equal(el(d, "tank").textContent, "72 %");
  assert.equal(el(d, "process-status").textContent, "00:50 UTC | stale");
  panel.clear();
  assert.equal(el(d, "tank").textContent, "--");
  assert.equal(el(d, "process-status").textContent, "Not queried");
});
