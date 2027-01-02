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
  assert.match(el(d, "cases-status").textContent, /Not proof of health/);
  el(d, "window").value = "168"; el(d, "window").events.change();
  assert.equal(el(d, "concerns").textContent, "1");
  assert.equal(el(d, "review").textContent, "1");
  assert.equal(el(d, "cases").children[0].children[0].children[0].href,
    "/cases/?" + new URLSearchParams({utilityId:utility, source:"monitoring", caseId:fixture().cases[0].id}));
  el(d, "security").events.click();
  assert.equal(el(d, "cases").children.length, 0);
  assert.match(el(d, "cases-status").textContent, /Security inventory unavailable/);
  el(d, "combined").events.click();
  assert.match(el(d, "cases-status").textContent, /does not establish cyber causation/);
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
  assert.equal(el(d, "concerns").textContent, "Unavailable");
  assert.match(el(d, "cases-status").textContent, /403 utility denied/);
  assert.match(el(d, "status").textContent, /partially unavailable/);
  assert.equal(el(d, "refresh").disabled, false);
});
test("empty retained document, partial feed outage and recorded review do not imply resolution", async () => {
  const d = document(), value = fixture();
  value.latestCase.humanReview = "recorded"; value.pending.humanReview = 0;
  const panel = dashboard.create(d, utility, async path => path.includes("monitoring-cases") ? value
    : {...evidence(), sourceErrors:["process"], health:[{kind:"process", assetId:"plc-01", status:"unavailable", lastObservedAt:null}]}, () => true);
  el(d, "window").value = "168"; await panel.load();
  assert.equal(el(d, "review").textContent, "0");
  assert.equal(el(d, "fresh").textContent, "Unavailable");
  assert.match(el(d, "evidence-status").textContent, /Partial/);
  assert.match(flatten(el(d, "cases")), /human review recorded/);
  const empty = {...fixture(), cases:[], caseCount:0, latestCase:null, issueTypes:[],
    pending:{investigation:0, humanReview:0}, resolutionUnknownCount:0,
    coverage:{...fixture().coverage, firstObservedAt:null, lastObservedAt:null}};
  const none = dashboard.create(d, utility, async path => path.includes("monitoring-cases") ? empty : evidence(), () => true);
  await none.load();
  assert.equal(el(d, "concerns").textContent, "0");
  assert.match(el(d, "cases-status").textContent, /Not proof of health/);
});
test("loading, sign-out, utility-switch and expired-session races cannot restore retained data", async () => {
  const d = document(); let current = true, release;
  const panel = dashboard.create(d, utility, path => path.includes("monitoring-cases")
    ? new Promise(resolve => { release = resolve; }) : Promise.resolve(evidence()), () => current);
  const loading = panel.load();
  assert.equal(el(d, "concerns").textContent, "Unavailable");
  assert.match(el(d, "status").textContent, /Reading/);
  panel.clear("Utility changed."); current = false; release(fixture()); await loading;
  assert.equal(el(d, "concerns").textContent, "Unavailable");
  assert.equal(el(d, "cases").children.length, 0);
  assert.equal(el(d, "status").textContent, "Utility changed.");
  el(d, "window").events.change();
  assert.equal(el(d, "refresh").disabled, true);
});
