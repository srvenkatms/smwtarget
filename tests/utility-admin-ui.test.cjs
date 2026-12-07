const test = require("node:test");
const assert = require("node:assert/strict");
const {Selection, initial, validateResult, validateDraft} = require("../site/target/static/utility_admin.js");

test("utility switch and logout invalidate in-flight responses, even when switching back", () => {
  const selected = new Selection();
  const first = selected.select("utility-01");
  assert.equal(selected.accepts(first), true);
  selected.select("utility-02");
  assert.equal(selected.accepts(first), false);
  selected.select("utility-01");
  assert.equal(selected.accepts(first), false);
  const next = selected.ticket();
  selected.select("");
  assert.equal(selected.accepts(next), false);
});

test("cross-utility or runtime-activation responses cannot render", () => {
  const value = {utilityId: "utility-01", revision: 1, draft: initial("utility-01"),
    history: [], audit: [], approved: false, publicationScope: "local-development",
    runtimeActivation: "not-connected"};
  assert.equal(validateResult(value, "utility-01"), value);
  assert.throws(() => validateResult(value, "utility-02"));
  assert.throws(() => validateResult({...value, draft: initial("utility-02")}, "utility-01"));
  assert.throws(() => validateResult({...value, runtimeActivation: "active"}, "utility-01"));
  assert.throws(() => validateResult({...value, published: initial("utility-02")}, "utility-01"));
});

test("new utilities have no implicit recipients, assets or enabled monitoring", () => {
  const first = initial("utility-01"), second = initial("utility-02");
  first.notifications.recipients.push("operator@example.test");
  assert.deepEqual(second.notifications.recipients, []);
  assert.deepEqual(second.assets, []);
  assert.equal(second.monitoring.enabled, false);
  assert.equal(second.monitoring.intervalSeconds, 60);
});

test("malformed imports cannot partially populate the draft editor", () => {
  const value = initial("utility-01");
  assert.equal(validateDraft(value, "utility-01"), value);
  assert.throws(() => validateDraft({...value, notifications: null}, "utility-01"));
  assert.throws(() => validateDraft({...value, utilityId: "utility-02"}, "utility-01"));
  assert.throws(() => validateDraft({...value, monitoring: {enabled: true}}, "utility-01"));
});

const vm = require("node:vm");
const {readFileSync} = require("node:fs");
const settle = () => new Promise(resolve => setImmediate(resolve));
async function browser(cloud = false) {
  const nodes = new Map(), now = Date.now(), origin = "https://portal.platform.swutgt.internal";
  const basePath = cloud ? "/administration" : "";
  const publicationScope = cloud ? "cloud-draft" : "local-development";
  function element(id) {
    if (!nodes.has(id)) nodes.set(id, {
      value: "", checked: false, disabled: false, hidden: false, textContent: "", children: [], events: {},
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; },
      addEventListener(name, callback) { this.events[name] = callback; },
      reset() { for (const [key, node] of nodes) if (key !== "utility") node.value = ""; },
    });
    return nodes.get(id);
  }
  const state = {pending: false, failure: false, resolve: null, calls: []};
  const packet = utility => ({
    utilityId: utility, revision: 1, draft: initial(utility), approved: false,
    publishedVersion: null, history: [], audit: [], publicationScope,
    runtimeActivation: "not-connected",
  });
  const response = value => ({ok: true, status: 200, json: async () => value});
  const config = {tenantId: "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf",
    clientId: "11111111-2222-4333-8444-555555555555", origin,
    scope: "api://11111111-2222-4333-8444-555555555555/Configuration.Manage",
    publicationScope, runtimeActivation: "not-connected",
    basePath, redirectUri: origin + basePath + "/",
    actions: cloud ? ["create", "save"] : ["create", "save", "approve", "publish", "restore"]};
  const context = vm.createContext({
    document: {body: {dataset: {adminBase: basePath}}, getElementById: element, createElement: tag => element(Symbol(tag))},
    window: {location: {search: "?code=fixture&state=state", pathname: basePath + "/", origin}},
    history: {replaceState() {}}, URLSearchParams, AbortSignal, AbortController,
    sessionStorage: {getItem: () => JSON.stringify({state: "state", verifier: "fixture", createdAt: now}), removeItem() {}},
    fetch: async (path, options) => {
      state.calls.push({path, options});
      if (basePath && path.startsWith(basePath)) path = path.slice(basePath.length);
      if (path === "/admin-config") return response(config);
      if (path.startsWith("https://login.microsoftonline.com/"))
        return response({access_token: "fixture-not-a-token", token_type: "Bearer", expires_in: 3600});
      if (path === "/api/configuration/utilities")
        return response({utilities: ["utility-01", "utility-02"].map(utilityId => ({
          utilityId, permissions: ["view", "edit", "approve", "publish"],
        }))});
      if (state.pending) return new Promise(resolve => { state.resolve = () => resolve(response(packet("utility-01"))); });
      if (state.failure) return {ok: false, status: 503, json: async () => ({error: "Storage unavailable"})};
      if (options.body) {
        const body = JSON.parse(options.body), utility = path.split("/").at(-2);
        return response({...packet(utility), revision: 2, draft: body.configuration});
      }
      return response(packet(path.split("/").at(-1)));
    },
  });
  vm.runInContext(readFileSync(require.resolve("../site/target/static/utility_admin.js"), "utf8"), context);
  await settle(); await settle();
  return {element, state};
}

test("real admin script loads only assigned configuration and clears prior utility before switching", async () => {
  const b = await browser();
  assert.match(b.element("version").textContent, /utility-01/);
  assert.equal(b.element("editor").disabled, false);
  b.state.pending = true;
  const pending = b.element("reload").events.click();
  await settle();
  assert.equal(b.element("display-name").value, "");
  b.state.pending = false;
  b.element("utility").value = "utility-02";
  await b.element("utility").events.change();
  assert.match(b.element("version").textContent, /utility-02/);
  b.state.resolve(); await pending;
  assert.match(b.element("version").textContent, /utility-02/);
});

test("failed load is visible and cannot become an editable new-utility success", async () => {
  const b = await browser();
  b.state.failure = true;
  await b.element("reload").events.click();
  assert.match(b.element("status").textContent, /Storage unavailable/);
  assert.equal(b.element("editor").disabled, true);
  assert.equal(b.element("approve").disabled, true);
  assert.equal(b.element("publish").disabled, true);
  b.element("configuration").events.input();
  assert.equal(b.element("editor").disabled, true);
});

test("late configuration response cannot repopulate after logout", async () => {
  const b = await browser();
  b.state.pending = true;
  const pending = b.element("reload").events.click();
  await settle();
  b.element("sign-out").events.click();
  b.state.resolve(); await pending;
  assert.equal(b.element("display-name").value, "");
  assert.equal(b.element("editor").disabled, true);
});

test("mounted cloud script saves disabled drafts on the mounted API without publication controls", async () => {
  const b = await browser(true);
  assert.match(b.element("version").textContent, /cloud-draft/);
  assert.equal(b.element("editor").disabled, false);
  assert.equal(b.element("approve").disabled, true);
  assert.equal(b.element("publish").disabled, true);
  assert.equal(b.element("restore").disabled, true);
  const exchange = b.state.calls.find(call => call.path.includes("/oauth2/v2.0/token"));
  assert.equal(exchange.options.body.get("redirect_uri"),
    "https://portal.platform.swutgt.internal/administration/");
  b.element("display-name").value = "UI validation draft";
  b.element("configuration").events.submit({preventDefault() {}});
  await settle(); await settle();
  const save = b.state.calls.find(call => call.path.endsWith("/utility-01/save"));
  assert.equal(save.path, "/administration/api/configuration/utilities/utility-01/save");
  assert.equal(JSON.parse(save.options.body).configuration.monitoring.enabled, false);
  assert.match(b.element("status").textContent, /save completed/);
  assert.equal(b.element("publish").disabled, true);
});
