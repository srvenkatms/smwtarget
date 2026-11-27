const {test} = require("node:test");
const assert = require("node:assert/strict");
const view = require("../site/target/static/evidence.js");
const {readFileSync} = require("node:fs");
const vm = require("node:vm");
const now = Date.parse("2026-11-27T01:00:00Z");
const snapshot = (secondsAgo, delivery = "timely", status = "fresh") => ({
  process: {observedAt: new Date(now - secondsAgo * 1000).toISOString(),
            delivery, payload: {PumpState: 1}}, health: [{kind: "process", status}]
});
test("animation follows only fresh timely evidence, then stops as the clock advances", () => {
  const body = snapshot(10);
  assert.equal(view.processState(body, now).animate, true);
  assert.equal(view.processState(body, now + 301000).state, "stale");
  assert.equal(view.processState(body, now + 301000).animate, false);
  assert.equal(view.processState(snapshot(10, "delayed"), now).animate, false);
  assert.equal(view.processState(snapshot(10, "timely", "collection-error"), now).animate, false);
  assert.equal(view.processState(snapshot(-120), now).animate, false);
  assert.equal(view.processState(null, now).animate, false);
});
test("cross-utility and oversized results cannot be presented as scoped evidence", () => {
  const valid = {schemaVersion:"1", utilityId:"utility-demo-001", records:[], health:[], coverage:[], sourceErrors:[]};
  assert.equal(view.validate(valid), valid);
  assert.throws(() => view.validate({...valid, utilityId:"other"}));
  assert.throws(() => view.validate({...valid, records:Array(1001)}));
});
test("feed freshness expires without another successful query", () => {
  const feed = {kind:"process", status:"fresh", lastObservedAt:new Date(now - 10000).toISOString()};
  assert.equal(view.healthState(feed, now), "fresh");
  assert.equal(view.healthState(feed, now + 300000), "stale");
  assert.equal(view.healthState({...feed, status:"collection-error"}, now), "collection-error");
  assert.equal(view.healthState({...feed, kind:"heartbeat"}, now + 300000), "fresh");
});

const settle = () => new Promise(resolve => setImmediate(resolve));
async function browser() {
  const nodes = new Map(), intervals = new Map();
  function element(id) {
    if (!nodes.has(id)) {
      const classes = new Set();
      nodes.set(id, {textContent:"", hidden:false, disabled:false, value:"15", children:[], events:{}, attributes:{},
        classList:{toggle:(name, active) => active ? classes.add(name) : classes.delete(name),
          contains:name => classes.has(name)},
        replaceChildren(...children) { this.children = children; },
        append(...children) { this.children.push(...children); },
        setAttribute(name, value) { this.attributes[name] = value; },
        addEventListener(name, callback) { this.events[name] = callback; }});
    }
    return nodes.get(id);
  }
  const body = {
    schemaVersion:"1", utilityId:"utility-demo-001", generatedAt:new Date(now).toISOString(),
    windowMinutes:15, sourceErrors:[], records:[], coverage:[], health:[],
    process: {...snapshot(10).process, payload:{TankLevelPct:62.4, ClResidual:1.22, PumpState:1, DoseRate:1.2}}
  };
  const state = {pending:false, resolve:null, clock:now, calls:[]};
  const config = {tenantId:"bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf",
    clientId:"fixture-client", origin:"https://portal.platform.swutgt.internal", scope:"fixture-scope"};
  const response = data => ({ok:true, status:200, json:async () => data});
  const context = vm.createContext({
    document:{getElementById:element, createElement:tag => element(Symbol(tag)), body:element("body")},
    window:{location:{search:"?code=fixture&state=fixture-state", pathname:"/", origin:config.origin}},
    history:{replaceState(){}}, URLSearchParams, AbortSignal,
    sessionStorage:{getItem:() => JSON.stringify({verifier:"fixture-verifier", state:"fixture-state", createdAt:now}),
      removeItem(){}},
    Date:class extends Date { static now() { return state.clock; } },
    setInterval:(callback, delay) => intervals.set(delay, callback),
    fetch:async (path, options) => {
      state.calls.push({path, options});
      if (path === "/portal-config") return response(config);
      if (path === `https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/token`)
        return response({access_token:"fixture-not-a-real-access-token", token_type:"Bearer", expires_in:3600});
      assert.match(path, /^\/api\/utilities\/utility-demo-001\/evidence\?windowMinutes=(15|30|60)$/);
      if (state.pending) return new Promise(resolve => { state.resolve = () => resolve(response(body)); });
      return response(body);
    }
  });
  vm.runInContext(readFileSync(require.resolve("../site/target/static/evidence.js"), "utf8"), context);
  await settle(); await settle();
  return {element, state, intervals, body};
}

test("real dashboard initialization reads only cloud API and sign-out prevents stale request revival", async () => {
  const b = await browser();
  assert.equal(b.element("tank-value").textContent, "62.40 %");
  assert.equal(b.element("diagram").classList.contains("running"), true);
  b.state.pending = true;
  const pending = b.element("refresh").events.click();
  await settle();
  b.element("sign-out").events.click();
  b.state.resolve();
  await pending;
  assert.equal(b.element("tank-value").textContent, "--");
  assert.equal(b.element("diagram").classList.contains("running"), false);
  assert.equal(b.element("activity-rows").children.length, 0);
  assert.equal(b.element("sign-in").hidden, false);
  assert.equal(b.state.calls.filter(c => /\/token$/.test(c.path)).length, 1);
  assert.equal(b.state.calls.some(c => /^\/(setpoint|values|login)(?:\/|$)/.test(c.path)), false);
});

test("in-flight query cannot populate data after reader session expires", async () => {
  const b = await browser();
  b.state.pending = true;
  const pending = b.element("refresh").events.click();
  await settle();
  b.state.clock += 3601000; b.state.resolve();
  await pending;
  assert.equal(b.element("tank-value").textContent, "--");
  assert.match(b.element("notice").textContent, /expired/);
});

test("host activity is rendered as text, never interpreted as HTML or instructions", async () => {
  const b = await browser();
  b.body.records = [{kind:"syslog", observedAt:new Date(now).toISOString(), sourceKind:"AzureMonitorHost",
    sourceAssetId:"fixture-owned-host", payload:{message:"<script>do-not-execute</script>"},
    provenance:{table:"Syslog"}, eventId:"fixture", delivery:"timely", freshness:"fresh"}];
  await b.element("refresh").events.click();
  const row = b.element("activity-rows").children[0];
  assert.match(row.children[2].children[0].textContent, /<script>do-not-execute<\/script>/);
  b.state.clock += 301000; b.intervals.get(1000)();
  assert.equal(b.element("diagram").classList.contains("running"), false);
  assert.match(b.element("process-time").textContent, /STALE/);
});
