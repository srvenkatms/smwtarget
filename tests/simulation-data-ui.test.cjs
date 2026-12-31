const test = require("node:test");
const assert = require("node:assert/strict");
const {create} = require("../site/target/static/simulation_data.js");
const vm = require("node:vm"), fs = require("node:fs"), path = require("node:path");
global.SyntheticData = require("../site/target/static/synthetic_data.js");
const utilityId = "utility-demo-001";
const first = "11111111-2222-4333-8444-555555555555", second = "22222222-2222-4333-8444-555555555555";
const run = (runId, scenario = "normal", status = "upload-accepted") => ({runId, scenario, status});
const saved = (entry = null, runs = entry ? [entry] : []) => ({
  utilityId, run: entry, runs, latestRunId: runs.at(-1)?.runId || null});
test("Sync simulation evidence and Signals links both reach the supported same-run workspace", async () => {
  const value = ui([{...saved(run(first)), utilityId:"utility-sync"}]);
  await value.panel.connect(true, ["view"], "utility-sync");
  for (const name of ["evidence", "signals"])
    assert.equal(value.node(name).href, `/utilities/utility-sync/?runId=${first}#signals`);
  assert.ok(value.calls.every(call => !call.body));
});
function ui(responses) {
  const nodes = new Map(), calls = [];
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {value: "", disabled: false, checked: false, hidden: false,
      textContent: "", children: [], events: {},
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; },
      addEventListener(name, fn) { this.events[name] = fn; }});
    return nodes.get(id);
  }
  node("scenario").value = "normal";
  const panel = create({getElementById: node, createElement: () => ({})}, async (path, body) => {
    calls.push({path, body});
    const result = responses.shift();
    if (result instanceof Error) throw result;
    return typeof result === "function" ? result(path, body) : result;
  }, "/administration");
  return {panel, calls, node: name => node("utility-" + name),
    select(value) { node("scenario").value = value; node("scenario").events.change(); },
    confirm() { node("utility-confirm").checked = true; node("utility-confirm").events.change(); }};
}
async function selectedPage(search, utilities, options = {}) {
  const nodes = new Map(), calls = [], events = {};
  let signins = 0;
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {value: id === "scenario" ? "normal" : "", disabled: id.startsWith("utility-"), checked: false,
      textContent: "", children: [], events: {}, addEventListener(name, callback) { this.events[name] = callback; },
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; }});
    return nodes.get(id);
  }
  const responses = [
    {authMode: "server-session", syntheticDataEnabled: true, syntheticUtilities: [utilityId, "utility-sync"]},
    {utilities: utilities.map(utilityId => ({utilityId, permissions: ["view", "test-generate"]}))},
    {utilityId: "utility-sync", run: null, runs: [], latestRunId: null},
  ];
  await vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../site/target/static/simulation_data.js"), "utf8"), {
    module: {exports: {}}, SyntheticData, URLSearchParams, AbortSignal,
    document: {getElementById: node, createElement: () => ({})},
    window: {location: {pathname: "/administration/simulation", search},
      addEventListener(name, callback) { events[name] = callback; }},
    WaterGuardSession: {options: value => value, connect: async () => {
      if (options.failAt === "session") throw new Error("Session discovery unavailable.");
      return options.authenticated === false ? null : {csrfToken: "fixture"};
    }, signIn() { signins++; }},
    fetch: async (url, request) => {
      calls.push({url, options: request});
      if (options.failAt === "configuration") throw new Error("Configuration discovery unavailable.");
      return {ok: true, json: async () => responses.shift()};
    },
  });
  return {calls, node, events, get signins() { return signins; }};
}
test("configuration or session discovery failure leaves sign-in usable without enabling real-data controls", async () => {
  for (const failAt of ["configuration", "session"]) {
    const value = await selectedPage("", [utilityId], {failAt});
    assert.equal(value.node("utility-signin").disabled, false);
    assert.match(value.node("utility-status").textContent, /discovery unavailable.*No upload started or retried/);
    for (const name of ["generate", "read", "confirm", "run", "selection"])
      assert.equal(value.node("utility-" + name).disabled, true);
    for (const name of ["play", "step", "reset", "scenario", "speed"])
      assert.equal(value.node(name).disabled, false);
    value.node("utility-signin").events.click();
    assert.equal(value.signins, 1);
    assert.ok(value.calls.every(call => call.options.method === "GET"));
  }
});
test("session failure after connection restores sign-in but clears all real-data authority", async () => {
  const value = await selectedPage("?utilityId=utility-sync", [utilityId, "utility-sync"]);
  assert.equal(value.node("utility-signin").disabled, true);
  assert.equal(value.node("utility-read").disabled, false);
  value.events["waterguard-session-unavailable"]();
  assert.equal(value.node("utility-signin").disabled, false);
  assert.match(value.node("utility-status").textContent, /Session service unavailable/);
  for (const name of ["generate", "read", "confirm", "run"])
    assert.equal(value.node("utility-" + name).disabled, true);
  assert.equal(value.node("utility-confirm").checked, false);
  assert.equal(value.node("utility-result").textContent, "");
  assert.ok(value.calls.every(call => call.options.method === "GET"));
});
test("explicit unavailable or ambiguous utility selection fails closed rather than defaulting to demo", async () => {
  for (const search of ["?utilityId=utility-sync", "?utilityId=utility-other",
    "?utilityId=utility-demo-001&utilityId=utility-sync", "?utilityId="]) {
    const value = await selectedPage(search, [utilityId]);
    assert.equal(value.calls.length, 2);
    assert.ok(value.calls.every(call => call.options.method === "GET"));
    assert.equal(value.node("utility-selection").disabled, true);
    assert.equal(value.node("utility-generate").disabled, true);
    assert.match(value.node("utility-status").textContent, /No other utility was selected/);
  }
});
test("explicit Utility-Sync selection reads only that utility without inheriting a demo run", async () => {
  const value = await selectedPage("?utilityId=utility-sync", [utilityId, "utility-sync"]);
  assert.equal(value.node("utility-selection").value, "utility-sync");
  assert.match(value.calls[2].url, /\/utilities\/utility-sync\/synthetic-data$/);
  assert.ok(value.calls.every(call => call.options.method === "GET"));
  assert.equal(value.node("utility-confirm").checked, false);
});
test("disabled feature, missing utility and view-only access never gain generation authority", async () => {
  const value = ui([saved()]);
  await value.panel.connect(false, ["view", "test-generate"]);
  await value.panel.connect(true, []);
  assert.equal(value.calls.length, 0);
  await value.panel.connect(true, ["view"]);
  value.confirm();
  assert.equal(value.node("generate").disabled, true);
  assert.equal(value.node("read").disabled, false);
  assert.equal(value.calls.length, 1);
  assert.ok(value.calls.every(call => !call.body));
});
test("selected real scenario requires fresh confirmation; unsupported security demo never uploads", async () => {
  const value = ui([saved(), (path, body) => saved(run(body.runId, body.scenario))]);
  await value.panel.connect(true, ["view", "test-generate"]);
  value.confirm();
  assert.equal(value.node("generate").disabled, false);
  value.select("sentinel-design"); value.confirm();
  assert.equal(value.node("generate").disabled, true);
  value.select("concern");
  assert.equal(value.node("generate").disabled, true);
  value.confirm();
  await value.node("generate").events.click();
  assert.equal(value.calls[1].body.scenario, "concern");
  assert.equal(value.calls[1].body.previousRunId, null);
  assert.match(value.node("status").textContent, /Ingestion is not yet verified/);
  assert.ok(!value.node("result").textContent.includes("delivered"));
});
test("historical run selection reads that run while admission remains tied to latest run", async () => {
  const one = run(first, "gap"), two = run(second, "concern");
  const value = ui([saved(two, [one, two]), saved(one, [one, two]),
    {utilityId, syntheticRunId: first, records: []}, {utilityId, syntheticRunId: first, concerns: [], visibility: {status: "paused"}},
    (path, body) => saved(run(body.runId, body.scenario))]);
  await value.panel.connect(true, ["view", "test-generate"]);
  value.node("run").value = first; value.node("run").events.change();
  assert.equal(value.node("result").textContent, "");
  await value.node("read").events.click();
  assert.match(value.calls[1].path, new RegExp("runId=" + first));
  assert.match(value.calls[2].path, /\/evidence\?windowMinutes=60&runId=/);
  assert.match(value.calls[3].path, /\/signals\?windowMinutes=60&runId=/);
  assert.match(value.node("result").textContent, /"status": "paused"/);
  assert.equal(value.node("evidence").href, `/?runId=${first}#process`);
  value.confirm(); await value.node("generate").events.click();
  assert.equal(value.calls[4].body.previousRunId, second);
});
test("uncertain POST and duplicate click never replay; Reset/demo cannot clear the durable run", async () => {
  const value = ui([saved(), new Error("transport timeout"),
    path => saved(run(path.split("runId=")[1], "normal", "upload-outcome-unknown")),
    new Error("Evidence.Reader missing"), new Error("Evidence utility access denied")]);
  await value.panel.connect(true, ["view", "test-generate"]);
  value.confirm();
  await Promise.all([value.node("generate").events.click(), value.node("generate").events.click()]);
  assert.equal(value.calls.filter(call => call.body).length, 1);
  const id = value.calls[1].body.runId;
  value.select("normal"); value.confirm();
  assert.equal(value.node("generate").disabled, true);
  await value.node("read").events.click();
  assert.match(value.calls[2].path, new RegExp(id));
  assert.match(value.node("result").textContent, /Evidence.Reader missing/);
  assert.equal(value.node("generate").disabled, true);
});
test("read failures and late responses cannot fabricate data or revive signed-out controls", async () => {
  const failure = ui([new Error("Cosmos unavailable")]);
  await failure.panel.connect(true, ["view", "test-generate"]);
  assert.equal(failure.node("generate").disabled, true);
  assert.equal(failure.node("result").textContent, "");
  let resolve;
  const value = ui([() => new Promise(done => { resolve = done; })]);
  const pending = value.panel.connect(true, ["view", "test-generate"]);
  value.panel.clear(); resolve(saved(run(first))); await pending;
  assert.equal(value.node("generate").disabled, true);
  assert.equal(value.node("result").textContent, "");
});
test("foreign selected-run results are not displayed as actual telemetry or Signals", async () => {
  const value = ui([saved(run(first)), saved(run(first)),
    {utilityId, syntheticRunId: second, records: [{fake: true}]},
    {utilityId: "utility-foreign", syntheticRunId: first, concerns: [{fake: true}]}]);
  await value.panel.connect(true, ["view"]);
  await value.node("read").events.click();
  const shown = JSON.parse(value.node("result").textContent);
  assert.equal(shown.portalEvidence.status, "unavailable");
  assert.equal(shown.portalSignals.status, "unavailable");
  assert.ok(!value.node("result").textContent.includes('"fake"'));
});
