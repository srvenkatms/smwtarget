const assert = require("node:assert/strict");
const {readFileSync} = require("node:fs");
const {join} = require("node:path");
const {test} = require("node:test");
const vm = require("node:vm");

const template = readFileSync(join(__dirname, "..", "site", "target", "templates", "hmi.html"), "utf8");
const script = template.match(/<script>([\s\S]*?)<\/script>/)[1];
const fixture = {TankLevelPct:56.78, ClResidual:1.2, FlowPctPerMin:3.6,
  PumpLowSetpoint:40, PumpHighSetpoint:90, ClDoseSetpoint:1.2,
  PumpOverride:0, Mode:0, PumpState:0, DoseRate:1.2};
const settle = () => new Promise(resolve => setImmediate(resolve));

async function browser({preview = false, user = "fixture-operator"} = {}) {
  const elements = new Map(), intervals = new Map(), timeouts = new Map(), documentEvents = {}, windowEvents = {};
  function element(id) {
    if (!elements.has(id)) {
      const classes = new Set(), listeners = {};
      elements.set(id, {textContent:"", value:"", disabled:false, hidden:false, attributes:{}, listeners,
        classList:{add:(...items) => items.forEach(item => classes.add(item)),
          remove:(...items) => items.forEach(item => classes.delete(item)),
          contains:item => classes.has(item), toggle:(item, force) => {
            const enabled = force === undefined ? !classes.has(item) : force;
            if (enabled) classes.add(item); else classes.delete(item);
            return enabled;
          }},
        setAttribute(name, value) { this.attributes[name] = value; },
        addEventListener(name, callback) { listeners[name] = callback; },
        reportValidity() { return this.value !== "" && Number.isFinite(Number(this.value)); }});
    }
    return elements.get(id);
  }
  element("t").value = "PumpLowSetpoint";
  const clock = {now:Date.parse("2026-11-24T23:00:00Z")};
  const state = {readMode:"ok", values:{...fixture}, calls:[], confirms:0, confirm:() => true, deferred:null};
  const response = (status, data) => ({ok:status === 200, status, json:async () => data});
  const document = {hidden:false, body:{dataset:{preview:String(preview)}, classList:element("body").classList},
    getElementById:element, addEventListener:(name, callback) => { documentEvents[name] = callback; }};
  const window = {confirm:() => { state.confirms++; return state.confirm(); },
    addEventListener:(name, callback) => { windowEvents[name] = callback; }};
  const context = vm.createContext({document, window, AbortController,
    Date:class extends Date { static now() { return clock.now; } },
    setInterval:(callback, delay) => intervals.set(delay, callback),
    setTimeout:(callback, delay) => { const key = Symbol(); timeouts.set(key, {callback, delay}); return key; },
    clearTimeout:key => timeouts.delete(key),
    fetch:async (path, options) => {
      assert.match(path, /^\/(session|values|login|logout|setpoint)$/);
      state.calls.push({path, ...options});
      if (path === "/session") return response(200, {user, csrf:"fixture-only-csrf"});
      if (path === "/logout") return response(200, {loggedOut:true});
      if (path === "/setpoint") {
        if (state.writeFailure) throw new Error("Fixture transport failure");
        return response(200, {written:true, requestId:"fixture-request"});
      }
      if (path !== "/values") throw new Error("Fixture does not support sign-in");
      if (state.readMode === "expired") return response(401, {});
      if (state.readMode === "unavailable") return response(503, {});
      if (state.readMode === "pending") return new Promise(resolve => { state.deferred = () => resolve(response(200, state.values)); });
      if (state.readMode === "timeout") return new Promise((resolve, reject) => {
        options.signal.addEventListener("abort", () => reject(new DOMException("Fixture timeout", "AbortError")), {once:true});
      });
      return response(200, {...state.values});
    }});
  vm.runInContext(script, context, {filename:"hmi.html"});
  await settle();
  return {...state, state, clock, document, element, intervals, timeouts, documentEvents, windowEvents,
    async fire(id, name) { await element(id).listeners[name]({preventDefault(){}}); await settle(); },
    async tick(delay) { await intervals.get(delay)(); await settle(); }};
}

test("fresh pump-off observation animates consumption, not the pump; loading never writes", async () => {
  const h = await browser();
  assert.equal(h.element("level-value").textContent, "56.78");
  assert.equal(h.element("pump-value").textContent, "OFF");
  assert.equal(h.element("plant-diagram").classList.contains("outlet-running"), true);
  assert.equal(h.element("plant-diagram").classList.contains("pump-running"), false);
  assert.ok(Math.abs(Number(h.element("tank-water").attributes.height) - 116.9668) < .000001);
  assert.equal(h.element("apply-button").disabled, false);
  assert.deepEqual(h.state.calls.map(call => call.path), ["/session", "/values"]);
});

test("pump and dosing animations reflect output changes on the next actual observation", async () => {
  const h = await browser();
  Object.assign(h.state.values, {PumpState:1, DoseRate:0, FlowPctPerMin:0, TankLevelPct:70});
  h.clock.now += 5000; await h.tick(5000);
  const diagram = h.element("plant-diagram").classList;
  assert.equal(diagram.contains("pump-running"), true);
  assert.equal(diagram.contains("outlet-running"), false);
  assert.equal(diagram.contains("dosing"), false);
  assert.equal(h.element("tank-label").textContent, "70 %");
});

test("stale readings retain last values but disable commands and all process animations", async () => {
  const h = await browser();
  h.clock.now += 12001; await h.tick(1000);
  assert.equal(h.element("level-value").textContent, "56.78");
  assert.equal(h.element("apply-button").disabled, true);
  assert.equal(h.element("plant-diagram").classList.contains("outlet-running"), false);
  assert.match(h.element("connection-label").textContent, /STALE/);
  h.element("v").value = "45"; await h.fire("command-form", "submit");
  assert.equal(h.state.calls.some(call => call.path === "/setpoint"), false);
});

test("failed, malformed and non-finite reads never become fresh zeros", async () => {
  for (const invalid of [{TankLevelPct:NaN}, {Mode:2}, {ClResidual:"1.2"}, {TankLevelPct:101}]) {
    const h = await browser();
    Object.assign(h.state.values, invalid); await h.tick(5000);
    assert.equal(h.element("apply-button").disabled, true);
    assert.equal(h.element("level-value").textContent, "56.78");
    assert.match(h.element("reading-status").textContent, /Invalid PLC/);
  }
  const h = await browser(); h.state.readMode = "unavailable"; await h.tick(5000);
  assert.equal(h.element("apply-button").disabled, true);
  assert.match(h.element("reading-status").textContent, /HTTP 503/);
});

test("read timeout stops animations and never retries a command", async () => {
  const h = await browser(); h.state.readMode = "timeout";
  const pending = h.tick(5000); await settle();
  const timeout = [...h.timeouts.values()].find(timer => timer.delay === 8000);
  timeout.callback(); await pending;
  assert.match(h.element("reading-status").textContent, /timed out/);
  assert.equal(h.element("apply-button").disabled, true);
  assert.equal(h.state.calls.some(call => call.path === "/setpoint"), false);
});

test("session expiry stops polling and returns to named local sign-in", async () => {
  const h = await browser(); h.state.readMode = "expired"; await h.tick(5000);
  assert.equal(h.element("login-form").hidden, false);
  assert.equal(h.element("session-panel").hidden, true);
  assert.equal(h.element("apply-button").disabled, true);
  const requests = h.state.calls.length; await h.tick(5000);
  assert.equal(h.state.calls.length, requests);
});

test("refreshes do not overlap and an old response cannot restore a signed-out session", async () => {
  const h = await browser(); h.state.readMode = "pending";
  const pending = h.tick(5000); await settle();
  await h.tick(5000);
  assert.equal(h.state.calls.filter(call => call.path === "/values").length, 2);
  await h.fire("logout-button", "click");
  h.state.deferred(); await pending;
  assert.equal(h.element("apply-button").disabled, true);
  assert.equal(h.element("plant-diagram").classList.contains("outlet-running"), false);
  assert.equal(h.element("login-form").hidden, false);
});

test("preview remains explicitly labelled with all command paths disabled", async () => {
  const h = await browser({preview:true});
  assert.equal(h.element("connection-label").textContent, "FIXTURE PREVIEW");
  assert.equal(h.element("apply-button").disabled, true);
  h.element("v").value = "45"; await h.fire("command-form", "submit");
  assert.equal(h.state.calls.some(call => call.path === "/setpoint"), false);
  assert.match(template, /FIXTURE READINGS \/ NOT THE DEPLOYED HMI \/ CONTROLS DISABLED/);
});

test("tag selection and cancelled confirmation cannot submit any process change", async () => {
  const h = await browser();
  h.element("t").value = "Mode"; await h.fire("t", "change");
  assert.equal(h.element("v").value, "");
  assert.equal(h.element("v").step, "1");
  h.element("v").value = "1"; h.state.confirm = () => false; await h.fire("command-form", "submit");
  assert.equal(h.state.confirms, 1);
  assert.equal(h.state.calls.some(call => call.path === "/setpoint"), false);
});

test("a confirmation left open past freshness expiry cannot send a command", async () => {
  const h = await browser(); h.element("v").value = "45";
  h.state.confirm = () => { h.clock.now += 13000; return true; };
  await h.fire("command-form", "submit");
  assert.equal(h.state.calls.some(call => call.path === "/setpoint"), false);
  assert.match(h.element("reading-status").textContent, /expired during confirmation/);
});

test("a confirmed fixture command submits once with CSRF and shows an audit acknowledgement", async () => {
  const h = await browser(); h.element("v").value = "45";
  await h.fire("command-form", "submit");
  const writes = h.state.calls.filter(call => call.path === "/setpoint");
  assert.equal(writes.length, 1);
  assert.equal(writes[0].headers["X-CSRF"], "fixture-only-csrf");
  assert.deepEqual(JSON.parse(writes[0].body), {tag:"PumpLowSetpoint", value:45});
  assert.match(h.element("result").textContent, /Audit request fixture-request/);
  assert.match(h.element("result").textContent, /not a process-recovery acceptance/);
});

test("uncertain command transport is visible and never automatically retried", async () => {
  const h = await browser(); h.element("v").value = "45"; h.state.writeFailure = true;
  await h.fire("command-form", "submit"); await h.tick(5000);
  assert.equal(h.state.calls.filter(call => call.path === "/setpoint").length, 1);
  assert.match(h.element("result").textContent, /outcome is not confirmed/);
});

test("hidden/offline views stop animations; a successful visible read creates a trend gap", async () => {
  const h = await browser(); h.document.hidden = true; h.documentEvents.visibilitychange();
  const requests = h.state.calls.length; await h.tick(5000);
  assert.equal(h.state.calls.length, requests);
  assert.equal(h.element("apply-button").disabled, true);
  h.document.hidden = false; h.clock.now += 30000; h.documentEvents.visibilitychange(); await settle();
  assert.equal((h.element("tank-trend").attributes.d.match(/M/g) || []).length, 2);
  h.windowEvents.offline();
  assert.equal(h.element("apply-button").disabled, true);
  assert.equal(h.element("plant-diagram").classList.contains("outlet-running"), false);
});
