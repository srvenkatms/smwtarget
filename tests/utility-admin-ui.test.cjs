const test = require("node:test");
const assert = require("node:assert/strict");
const {Selection, initial, validateResult, validateDraft, createEditors} = require("../site/target/static/utility_admin.js");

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
function dom() {
  const nodes = new Map();
  function node(tag = "div") {
    let value = "";
    return {
      tag, checked: false, disabled: false, hidden: false, textContent: "", children: [], events: {}, attributes: {},
      get value() { return value; }, set value(next) { value = String(next); },
      get options() { return this.children; },
      append(...children) { for (const child of children) { child.parent = this; this.children.push(child); } },
      replaceChildren(...children) { this.children = []; this.append(...children); this.value = children[0]?.value || ""; },
      remove() { if (this.parent) this.parent.children = this.parent.children.filter(child => child !== this); },
      setAttribute(key, value) { this.attributes[key] = value; },
      focus() { this.focused = true; },
      addEventListener(name, callback) { this.events[name] = callback; },
      reset() {
        for (const id of ["display-name", "context-version", "interval", "trend", "freshness", "maintenance", "recipients", "acknowledgement"])
          element(id).value = "";
        element("enabled").checked = false;
      },
    };
  }
  function element(id) { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); }
  const document = {getElementById: element, createElement: node};
  return {element, document};
}
async function browser(cloud = false, draft = initial("utility-01"), options = {}) {
  const fixtureOptions = options;
  const {element, document} = dom(), now = Date.now(), origin = "https://portal.platform.swutgt.internal";
  const basePath = cloud ? "/administration" : "";
  const publicationScope = options.publishing ? "cloud-configuration" : cloud ? "cloud-draft" : "local-development";
  const grantedPermissions = options.permissions || ["view", "edit", "approve", "publish"];
  const cyberDenied = options.cyberDenied;
  const procedureEnabled = options.procedures === true;
  const followupEnabled = options.followup === true;
  const state = {pending: false, failure: false, resolve: null, calls: [], discard: true,
    record: options.record || {}, nextResponse: {}};
  const packet = utility => ({
    utilityId: utility, revision: 1, draft: utility === draft.utilityId ? JSON.parse(JSON.stringify(draft)) : initial(utility), approved: false,
    publishedVersion: null, published: null, history: [], audit: [], publicationScope,
    runtimeActivation: "not-connected",
    viewerIsDraftAuthor: options.author || false, draftMatchesPublished: false,
    ...(utility === draft.utilityId ? state.record : {}),
  });
  const response = value => ({ok: true, status: 200, json: async () => value});
  const config = {tenantId: "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf",
    clientId: "11111111-2222-4333-8444-555555555555", origin,
    scope: "api://11111111-2222-4333-8444-555555555555/Configuration.Manage",
    publicationScope, runtimeActivation: "not-connected",
    cyberReviewEnabled: options.cyber || false,
    procedureLibraryEnabled: options.procedures || false,
    monitoringFollowupEnabled: options.followup || false,
    syntheticDataEnabled: options.synthetic || false,
    combinedContextPublication: options.publishing || false,
    basePath, redirectUri: origin + basePath + "/",
    actions: cloud && !options.publishing ? ["create", "save"] : ["create", "save", "approve", "publish", "restore"]};
  if (options.sharedSession) config.authMode = "server-session";
  const context = vm.createContext({
    CyberReviewPanel: require("../site/target/static/cyber_review.js"),
    ProcedureManagement: options.procedures ? require("../site/target/static/procedure_library.js") : undefined,
    MonitoringFollowup: options.followup ? require("../site/target/static/monitoring_followup.js") : undefined,
    SyntheticData: {create() { throw new Error("Setup must not initialize the removed generator."); }},
    document: {...document, body: {dataset: {adminBase: basePath}}},
    window: {location: {search: options.sharedSession ? "" : "?code=fixture&state=state", pathname: basePath + "/", origin,
      hash:options.sharedSession ? options.returnTo || "" : undefined, assign:value => { state.authorizeUrl = value; }},
      addEventListener() {}, confirm: () => state.discard},
    history: {replaceState() {}}, URLSearchParams, AbortSignal, AbortController,
    sessionStorage: {getItem: () => JSON.stringify({state: "state", verifier: "fixture", createdAt: now,
      returnTo: options.returnTo}), removeItem() {}},
    fetch: async (path, options) => {
      state.calls.push({path, options});
      if (path === "/auth/session") return response({authenticated:true, expiresAt:now + 3600000, csrfToken:"x".repeat(43)});
      if (path === "/auth/logout") return response({authenticated:false});
      if (basePath && path.startsWith(basePath)) path = path.slice(basePath.length);
      if (path === "/admin-config") return response(config);
      if (path.startsWith("https://login.microsoftonline.com/"))
        return response({access_token: "fixture-not-a-token", token_type: "Bearer", expires_in: 3600});
      if (path === "/api/configuration/utilities" && fixtureOptions.accessDenied)
        return {ok:false, status:403, json:async () => ({error:"Missing administrator assignment"})};
      if (path === "/api/configuration/utilities")
        return response({utilities: (followupEnabled ? ["utility-01", draft.utilityId] :
          [procedureEnabled ? draft.utilityId : "utility-01", "utility-02"]).map(utilityId => ({
          utilityId, permissions: grantedPermissions,
        }))});
      if (followupEnabled && /\/monitoring-followup\/[a-f0-9-]+$/.test(path)) {
        const caseId = path.split("/").at(-1);
        return response({utilityId: draft.utilityId, caseId, workflowRevision: 7,
          sourceSha256: "a".repeat(64), status: "pending",
          case: {id: caseId, utilityId: draft.utilityId}, followUp: null,
          capabilities: {canRun: true, canNotify: false, canReview: false}, limitations: []});
      }
      if (procedureEnabled && path.endsWith("/procedures"))
        return response({actorId: "11111111-2222-4333-8444-555555555555", permissions: grantedPermissions,
          library: {id: "procedure-library", schemaVersion: "1", utilityId: "utility-demo-001",
            revision: 0, documents: {}}});
      if (path === "/cyber-review/api/access")
        return cyberDenied ? {ok: false, status: 403, json: async () => ({error: "No explicit cyber-review assignment"})}
          : response({utilityId: "utility-demo-001", actorId: "b0000000-0000-4000-8000-000000000002",
            permissions: ["view", "review"]});
      if (path.startsWith("/cyber-review/api/"))
        return {ok: false, status: 401, json: async () => ({error: "Fixture expired token"})};
      if (state.pending) return new Promise(resolve => { state.resolve = () => resolve(response(packet("utility-01"))); });
      if (state.failure) {
        const failure = state.failure === true ? {status: 503, error: "Storage unavailable"} : state.failure;
        return {ok: false, status: failure.status, json: async () => ({error: failure.error})};
      }
      if (path.includes("/versions/"))
        return response({utilityId: path.split("/").at(-3), version: Number(path.split("/").at(-1)),
          configuration: draft, publicationScope, ...state.versionResponse});
      if (options.body) {
        const body = JSON.parse(options.body), utility = path.split("/").at(-2), previous = packet(utility);
        const result = {...previous, revision: 2, ...state.nextResponse,
          viewerIsDraftAuthor: body.configuration ? true : previous.viewerIsDraftAuthor,
          draft: body.configuration || previous.draft};
        if (config.publicationScope === "cloud-configuration") state.record = result;
        return response(result);
      }
      return response(packet(path.split("/").at(-1)));
    },
  });
  for (const script of ["workspace_session", "utility_admin"])
    vm.runInContext(readFileSync(require.resolve(`../site/target/static/${script}.js`), "utf8"), context);
  await settle(); await settle();
  return {element, state, location: context.window.location};
}

test("Setup never initializes or reads synthetic generation on load or utility switch", async () => {
  const b = await browser(true, initial("utility-01"), {sharedSession:true, synthetic:true});
  b.element("utility").value = "utility-02";
  await b.element("utility").events.change();
  await settle();
  assert.equal(b.state.calls.some(call => call.path.includes("/synthetic-data")), false);
  assert.ok(b.state.calls.filter(call => call.options.body).length === 0);
});

test("Administration reuses the cookie session without another sign-in and signs out globally with CSRF", async () => {
  const b = await browser(true, initial("utility-01"), {sharedSession:true});
  assert.equal(b.element("sign-in").hidden, true);
  assert.equal(b.element("sign-out").hidden, false);
  assert.equal(b.element("sign-out").textContent, "Sign out of WaterGuard");
  assert.equal(b.element("display-name").value, "utility-01");
  assert.equal(b.state.calls.some(call => call.path.includes("/oauth2/")), false);
  for (const call of b.state.calls.filter(call => call.path.startsWith("/administration/api/"))) {
    assert.equal(call.options.credentials, "same-origin");
    assert.equal(call.options.headers.Authorization, undefined);
  }
  b.element("display-name").value = "Shared session fixture utility";
  b.element("configuration").events.input();
  b.element("configuration").events.submit({preventDefault() {}});
  await settle();
  const saved = b.state.calls.find(call => call.path.endsWith("/save"));
  assert.equal(saved.options.headers["X-WaterGuard-CSRF"], "x".repeat(43));
  assert.equal(saved.options.headers.Authorization, undefined);
  assert.equal(saved.options.credentials, "same-origin");
  await b.element("sign-out").events.click();
  const call = b.state.calls.find(call => call.path === "/auth/logout");
  assert.equal(call.options.headers["X-WaterGuard-CSRF"], "x".repeat(43));
  assert.equal(call.options.credentials, "same-origin");
  assert.equal(b.state.authorizeUrl, "/");
  assert.equal(b.element("sign-out").hidden, true);
});

test("shared sign-in does not grant Administration roles or suggest another login when permission is missing", async () => {
  const b = await browser(true, initial("utility-01"), {sharedSession:true, accessDenied:true});
  assert.equal(b.element("sign-in").hidden, true);
  assert.equal(b.element("sign-out").hidden, false);
  assert.match(b.element("status").textContent, /Signed in.*Administration access is denied/);
  assert.equal(b.state.calls.some(call => /\/api\/configuration\/utilities\//.test(call.path)), false);
});

test("follow-up sign-in target selects its authorized utility and reuses delegated admin authentication", async () => {
  const caseId = "e9b29284-9750-5e46-8af0-ae1f841fc9d9";
  const fragment = `#monitoring-followup/utility-demo-001/${caseId}`;
  const b = await browser(true, initial("utility-demo-001"), {publishing: true, followup: true,
    returnTo: fragment});
  assert.equal(b.element("utility").value, "utility-demo-001");
  assert.equal(b.location.hash, fragment);
  assert.equal(b.element("followup-panel").hidden, false);
  assert.equal(b.element("followup-case-id").value, caseId);
  await b.element("followup-load").events.click();
  const calls = b.state.calls.filter(call => call.path.includes("/monitoring-followup/"));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].options.body, undefined);
  assert.equal(calls[0].options.headers.Authorization, "Bearer fixture-not-a-token");
  assert.match(b.element("followup-summary").textContent, /Waiting/);
  b.element("utility").value = "utility-01"; await b.element("utility").events.change();
  assert.equal(b.element("followup-panel").hidden, true);
  b.element("sign-out").events.click();
  assert.equal(b.element("followup-case-id").value, "");
  assert.equal(b.element("followup-run").disabled, true);
});

test("enabled procedure management reuses mounted admin authentication and clears on logout or utility switch", async () => {
  const b = await browser(true, initial("utility-demo-001"), {publishing: true, procedures: true,
    permissions: ["view", "procedure-view", "procedure-upload"]});
  const calls = b.state.calls.filter(call => call.path.endsWith("/procedures"));
  assert.equal(calls.length, 1, b.element("status").textContent);
  assert.equal(calls[0].path, "/administration/api/configuration/utilities/utility-demo-001/procedures");
  assert.equal(calls[0].options.headers.Authorization, "Bearer fixture-not-a-token");
  assert.equal(b.element("procedure-library").hidden, false);
  assert.equal(b.element("procedure-upload").disabled, false);
  b.state.pending = true;
  b.element("utility").value = "utility-02";
  const switching = b.element("utility").events.change();
  assert.match(b.element("procedure-status").textContent, /Loading the selected utility/);
  assert.equal(b.element("procedure-menu").children.length, 0);
  assert.equal(b.element("procedure-content").textContent, "");
  b.state.resolve(); await switching;
  assert.equal(b.element("procedure-library").hidden, false);
  assert.equal(b.element("procedure-controls").hidden, true);
  assert.match(b.element("procedure-status").textContent, /not available for utility-02/);
  assert.equal(b.state.calls.filter(call => call.path.endsWith("/procedures")).length, 1);
  b.element("sign-out").events.click();
  assert.equal(b.element("procedure-upload").disabled, true);
});

test("settings and procedures keep separate review destinations, state and permissions", async () => {
  for (const returnTo of ["#publication", "#procedure-library"]) {
    const b = await browser(true, initial("utility-demo-001"), {publishing:true, procedures:true, returnTo,
      permissions:["view", "procedure-view"]});
    assert.equal(b.location.hash, returnTo);
    assert.match(b.element("publication-state").textContent, /utility-demo-001.*Saved settings revision 1/);
    assert.match(b.element("procedure-status").textContent, /No saved operating procedures/);
    assert.equal(b.element("approve").disabled, true);
    assert.equal(b.element("publish").disabled, true);
    assert.equal(b.element("procedure-review").disabled, true);
    assert.equal(b.element("procedure-publish").disabled, true);
    assert.equal(b.state.calls.filter(call => call.options.method === "POST"
      && !call.path.startsWith("https://login.microsoftonline.com/")).length, 0);
    b.state.failure = {status:503, error:"Settings unavailable"};
    await b.element("reload").events.click();
    assert.match(b.element("status").textContent, /Settings unavailable/);
    assert.match(b.element("procedure-status").textContent, /No saved operating procedures/);
    assert.equal(b.element("procedure-controls").hidden, false);
  }
});

test("combined plant context survives save and needs explicit independent review without leaking on utility switch", async () => {
  const draft = initial("utility-01");
  draft.assets = [{id: "tank-01", label: "Tank", type: "Tank",
    limits: [{tag: "TankLevelPct", unit: "percent", minimum: 10, maximum: 95}]}];
  draft.plantContext = {validFrom: "2026-12-01T00:00:00Z", provenance: "Fixture source verified"};
  const b = await browser(true, draft, {publishing: true});
  assert.equal(b.element("include-plant-context").checked, true);
  assert.equal(b.element("context-provenance").value, draft.plantContext.provenance);
  const before = b.state.calls.length;
  await b.element("approve").events.click();
  assert.equal(b.state.calls.length, before);
  b.element("review-confirmed").checked = true;
  await b.element("approve").events.click();
  assert.deepEqual(JSON.parse(b.state.calls.at(-1).options.body), {expectedRevision: 1, contextReviewed: true});
  b.element("configuration").events.submit({preventDefault() {}});
  await settle();
  assert.deepEqual(JSON.parse(b.state.calls.at(-1).options.body).configuration.plantContext, draft.plantContext);
  b.element("utility").value = "utility-02";
  await b.element("utility").events.change();
  assert.equal(b.element("include-plant-context").checked, false);
  assert.equal(b.element("context-valid-from").value, "");
  assert.equal(b.element("context-provenance").value, "");
});

test("context imports cannot assert approval or hide foreign mapping types", () => {
  const value = initial("utility-01");
  value.assets = [{id: "tank-01", label: "Tank", type: "Tank",
    limits: [{tag: "TankLevelPct", unit: "percent", minimum: 10, maximum: 95}]}];
  value.plantContext = {validFrom: "2026-12-01T00:00:00Z", provenance: "Fixture source"};
  assert.equal(validateDraft(value, "utility-01"), value);
  assert.throws(() => validateDraft({...value, plantContext: {...value.plantContext, approvedBy: "caller"}}, "utility-01"));
  value.assets[0].type = "Pump";
  assert.throws(() => validateDraft(value, "utility-01"));
});

for (const [permission, mode, description] of [
  ["approve-own-poc", "poc-self-approval", "POC"],
  ["approve-own", "role-authorized-self-approval", "Role-authorized"],
]) test(`assigned cloud ${description} authors may explicitly self-review; local authors remain blocked`, async () => {
  const permissions = ["view", "edit", "approve", "publish", permission];
  const b = await browser(true, initial("utility-01"), {publishing: true, author: true, permissions});
  assert.equal(b.element("review-confirmed").disabled, false);
  assert.equal(b.element("approve").disabled, true);
  assert.ok(b.element("review-help").textContent.includes(description + " self-review"));
  b.element("review-confirmed").checked = true;
  const actor = "cf90ed60-a38b-4dab-a33b-d4456b20800a";
  b.state.nextResponse = {approved: true, approvedBy: actor, draftAuthor: actor, approvalMode: mode};
  await b.element("approve").events.click();
  assert.equal(b.element("publish").disabled, false);
  assert.match(b.element("publication-state").textContent, /self-approved \(not independently reviewed\)/);
  b.element("display-name").value = "Changed after approval";
  b.element("configuration").events.input();
  assert.equal(b.element("publish").disabled, true);
  const local = await browser(false, initial("utility-01"), {author: true, permissions});
  assert.equal(local.element("review-confirmed").disabled, true);
  assert.equal(local.element("approve").disabled, true);
});

test("administration retains its legacy bookmark but no longer loads or authorizes investigations", async () => {
  const b = await browser(true, initial("utility-01"), {cyber: true, returnTo: "#security-review"});
  assert.equal(b.state.calls.some(call => call.path.startsWith("/cyber-review/")), false);
  assert.equal(b.location.hash, "#security-review");
  assert.equal(b.element("editor").disabled, false);
});

test("administration callback navigation still rejects foreign return locations", async () => {
  const b = await browser(true, initial("utility-01"), {cyber: true, cyberDenied: true,
    returnTo: "https://invalid.test/"});
  assert.equal(b.element("editor").disabled, false);
  assert.equal(b.state.calls.some(call => call.path.startsWith("/cyber-review/")), false);
  assert.equal(b.location.hash, undefined);
});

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
  assert.match(b.element("save-state").textContent, /Saved/);
  assert.equal(b.element("editor").disabled, false);
  assert.equal(b.element("approve").disabled, true);
  assert.equal(b.element("publish").disabled, true);
  assert.equal(b.element("restore").disabled, true);
  assert.match(b.element("publication-state").textContent, /Review and publication are not available here/);
  const exchange = b.state.calls.find(call => call.path.includes("/oauth2/v2.0/token"));
  assert.equal(exchange.options.body.get("redirect_uri"),
    "https://portal.platform.swutgt.internal/administration/");
  b.element("display-name").value = "UI validation draft";
  b.element("configuration").events.submit({preventDefault() {}});
  await settle(); await settle();
  const save = b.state.calls.find(call => call.path.endsWith("/utility-01/save"));
  assert.equal(save.path, "/administration/api/configuration/utilities/utility-01/save");
  assert.equal(JSON.parse(save.options.body).configuration.monitoring.enabled, false);
  assert.match(b.element("status").textContent, /Plant settings draft saved\. Review and publication are separate/);
  assert.equal(b.element("publish").disabled, true);
});

test("failed save shows the actual reason beside Save and preserves edited fields", async () => {
  const b = await browser(true, configured());
  b.element("maintenance").value = "Water tank inspection planned for 8 December.";
  b.element("configuration").events.input();
  b.state.failure = true;
  b.element("configuration").events.submit({preventDefault() {}});
  await settle(); await settle();
  assert.equal(b.element("save-state").textContent, "Save needs attention: Storage unavailable");
  assert.match(b.element("status").textContent, /Copy them before reloading/);
  assert.equal(b.element("maintenance").value, "Water tank inspection planned for 8 December.");
  assert.equal(controls(b.element("assets"), "Lowest normal value")[0].value, "10");
  assert.equal(b.element("editor").disabled, false);
  assert.equal(b.state.calls.filter(call => call.path.endsWith("/save")).length, 1);
});

test("opening a same-utility backup marks only the form unsaved and requires a fresh review", async () => {
  const b = await browser(true, configured(), {publishing: true});
  b.element("review-confirmed").checked = true;
  b.element("review-confirmed").events.change();
  assert.equal(b.element("approve").disabled, false);
  const reads = b.state.calls.length;
  const backup = {...configured(), displayName: "Backup form values"};
  b.element("import-file").files = [{size: 2048, text: async () => JSON.stringify(backup)}];
  await b.element("import-file").events.change();
  assert.equal(b.element("display-name").value, "Backup form values");
  assert.equal(b.element("save-state").textContent, "Unsaved changes");
  assert.equal(b.element("review-confirmed").checked, false);
  assert.equal(b.element("approve").disabled, true);
  assert.equal(b.element("publish").disabled, true);
  assert.match(b.element("publication-state").textContent, /revision 1\..*Unsaved edits must be saved before review/);
  assert.match(b.element("status").textContent, /form only.*Save plant settings draft.*review and publication are separate/);
  assert.equal(b.state.calls.length, reads);
  assert.equal(b.element("import-file").value, "");
});

test("unfinished form explains the correction beside Save without sending a write", async () => {
  const b = await browser(true, configured());
  controls(b.element("assets"), "Lowest normal value")[0].value = "99";
  b.element("configuration").events.submit({preventDefault() {}});
  assert.match(b.element("save-state").textContent, /Save needs attention:.*normal range/);
  assert.equal(controls(b.element("assets"), "Lowest normal value")[0].value, "99");
  assert.equal(b.state.calls.filter(call => call.path.endsWith("/save")).length, 0);
});

test("stale save explains recovery beside Save without reloading or retrying over edited fields", async () => {
  const b = await browser(true, configured());
  b.element("maintenance").value = "Water tank inspection planned for 8 December.";
  b.element("configuration").events.input();
  b.state.failure = {status: 409, error: "Draft changed. Reload before writing."};
  const readsBeforeSave = b.state.calls.filter(call => call.path.endsWith("/utility-01")).length;
  b.element("configuration").events.submit({preventDefault() {}});
  await settle(); await settle();
  assert.match(b.element("save-state").textContent, /newer version.*Copy your edits before reloading/);
  assert.equal(b.element("maintenance").value, "Water tank inspection planned for 8 December.");
  assert.equal(b.element("utility").value, "utility-01");
  assert.equal(b.state.calls.filter(call => call.path.endsWith("/save")).length, 1);
  assert.equal(b.state.calls.filter(call => call.path.endsWith("/utility-01")).length, readsBeforeSave);
});

test("cloud review confirmation gates approval and publishing preserves the released snapshot during edits", async () => {
  const original = configured(), b = await browser(true, original, {publishing: true});
  assert.equal(b.element("approve").disabled, true);
  b.element("review-confirmed").checked = true;
  b.element("review-confirmed").events.change();
  assert.equal(b.element("approve").disabled, false);
  b.state.nextResponse = {approved: true, approvedBy: "22222222-2222-4222-8222-222222222222", revision: 2};
  await b.element("approve").events.click();
  assert.match(b.element("publication-state").textContent, /approved and ready/);
  assert.equal(b.element("publish").disabled, false);
  const approval = b.state.calls.find(call => call.path.endsWith("/approve"));
  assert.deepEqual(JSON.parse(approval.options.body), {expectedRevision: 1});
  b.state.nextResponse = {approved: false, approvedBy: null, revision: 3, publishedVersion: 1,
    published: original, draftMatchesPublished: true, history: [{version: 1, recorded_at: "2026-12-07T23:00:00Z"}]};
  await b.element("publish").events.click();
  assert.match(b.element("publication-state").textContent, /Published version 1/);
  assert.match(b.element("status").textContent, /Deployed runtime activation is unchanged/);
  assert.match(b.element("published-preview").children[0].textContent, /version 1.*read-only/);
  b.element("maintenance").value = "New draft note";
  b.element("configuration").events.input();
  assert.match(b.element("publication-state").textContent, /Unsaved edits/);
  b.state.nextResponse = {...b.state.nextResponse, revision: 4, draftMatchesPublished: false};
  b.element("configuration").events.submit({preventDefault() {}});
  await settle(); await settle();
  assert.match(b.element("publication-state").textContent, /awaiting approval/);
  assert.match(b.element("publication-state").textContent, /Published version 1/);
  assert.equal(b.state.record.published.monitoring.maintenanceNote, original.monitoring.maintenanceNote);
  assert.equal(b.state.record.draft.monitoring.maintenanceNote, "New draft note");
});

test("authors cannot approve their own draft and review-only users cannot edit or publish", async () => {
  const author = await browser(true, configured(), {publishing: true, author: true});
  author.element("review-confirmed").checked = true;
  author.element("review-confirmed").events.change();
  assert.equal(author.element("approve").disabled, true);
  assert.match(author.element("review-help").textContent, /Another authorized reviewer/);
  const reviewer = await browser(true, configured(), {publishing: true, permissions: ["view", "approve"]});
  assert.equal(reviewer.element("editor").disabled, true);
  assert.equal(reviewer.element("review-confirmed").disabled, false);
  assert.equal(reviewer.element("publish").disabled, true);
  reviewer.element("review-confirmed").checked = true;
  reviewer.element("review-confirmed").events.change();
  assert.equal(reviewer.element("approve").disabled, false);
});

test("restoring a version requires confirmation before discarding edited fields or sending requests", async () => {
  const value = configured(), b = await browser(true, value, {publishing: true,
    record: {publishedVersion: 1, published: value, draftMatchesPublished: true,
      history: [{version: 1, recorded_at: "2026-12-07T23:00:00Z"}]}});
  b.element("maintenance").value = "Keep this unsaved note";
  b.element("configuration").events.input();
  b.state.discard = false;
  const count = b.state.calls.length;
  await b.element("restore").events.click();
  assert.equal(b.state.calls.length, count);
  assert.equal(b.element("maintenance").value, "Keep this unsaved note");
});

test("workflow conflicts retain their actual reason instead of claiming a newer save", async () => {
  const b = await browser(true, configured(), {publishing: true});
  b.state.failure = {status: 409, error: "The current draft must be approved before publishing"};
  await b.element("publish").events.click();
  assert.match(b.element("save-state").textContent, /must be approved/);
  assert.doesNotMatch(b.element("save-state").textContent, /newer version/);
});

test("viewing an older published version is read-only and rejects mismatched utility responses", async () => {
  const value = configured(), latest = {...value, displayName: "Latest published name"};
  const b = await browser(true, value, {publishing: true,
    record: {publishedVersion: 2, published: latest, draftMatchesPublished: false,
      history: [{version: 2, recorded_at: "2026-12-08T01:00:00Z"},
        {version: 1, recorded_at: "2026-12-07T23:00:00Z"}]}});
  b.element("history-version").value = "1";
  await b.element("view-version").events.click();
  assert.match(b.element("published-preview").children[0].textContent, /version 1.*read-only/);
  assert.equal(b.element("display-name").value, value.displayName);
  assert.equal(b.state.calls.filter(call => call.path.startsWith("/administration/api/") && call.options?.body).length, 0);
  b.state.versionResponse = {utilityId: "utility-02"};
  await b.element("view-version").events.click();
  assert.match(b.element("status").textContent, /differs from the selected utility/);
  assert.equal(b.element("display-name").value, value.displayName);
});

function controls(parent, caption) {
  return parent.children.flatMap(child => [
    ...(child.attributes?.["aria-label"] === caption ? [child] : []), ...controls(child, caption),
  ]);
}
function button(parent, caption) {
  for (const child of parent.children) {
    if (child.tag === "button" && child.textContent === caption) return child;
    const found = button(child, caption); if (found) return found;
  }
}
function configured() {
  const value = initial("utility-01");
  value.contextVersion = "2.3.4";
  value.assets = [
    {id: "tank-01", label: "North tank", type: "Tank",
      limits: [{tag: "TankLevelPct", unit: "percent", minimum: 10, maximum: 95}]},
    {id: "pump-01", label: "Inlet pump", type: "Pump", limits: []},
  ];
  value.relationships = [{source: "pump-01", type: "fills", target: "tank-01"}];
  value.playbooks = [{documentId: "tank-response", version: "2.0.1"}];
  value.monitoring = {...value.monitoring, intervalSeconds: 61, trendMinutes: 7, freshnessSeconds: 71};
  return value;
}

test("plain-language form round trips existing IDs, units, procedures and nonstandard saved intervals", async () => {
  const original = configured(), b = await browser(true, original);
  assert.equal(controls(b.element("assets"), "Equipment name")[0].value, "North tank");
  b.element("display-name").value = "Operator-friendly name";
  b.element("configuration").events.submit({preventDefault() {}});
  await settle(); await settle();
  const posted = JSON.parse(b.state.calls.find(call => call.path.endsWith("/save")).options.body).configuration;
  assert.deepEqual(posted, {...original, displayName: "Operator-friendly name"});
});

test("equipment and measurement fields validate ranges and never silently remove linked equipment", () => {
  const {document, element} = dom(), errors = [];
  const editors = createEditors(document, () => {}, message => errors.push(message));
  const value = configured(); editors.load(value);
  button(element("assets").children[0], "Remove equipment").events.click();
  assert.match(errors[0], /Remove.*connections/);
  assert.equal(editors.read().assets.length, 2);
  const lower = controls(element("assets"), "Lowest normal value")[0];
  lower.value = 96;
  assert.throws(() => editors.read(), /normal range/);
  lower.value = 20;
  assert.equal(editors.read().assets[0].limits[0].minimum, 20);
  button(element("relationships"), "Remove connection").events.click();
  button(element("assets").children[0], "Remove equipment").events.click();
  assert.equal(editors.read().assets[0].id, "pump-01");
  element("add-equipment").events.click();
  const added = element("assets").children[1];
  controls(added, "Equipment name")[0].value = "South tank";
  button(added, "Add measurement").events.click();
  assert.throws(() => editors.read(), /normal range/);
  controls(added, "Lowest normal value")[0].value = 15;
  controls(added, "Highest normal value")[0].value = 90;
  const saved = editors.read();
  assert.equal(saved.assets[1].id, "equipment-1");
  assert.equal(saved.assets[1].limits[0].unit, "percent");
  assert.equal(saved.assets[1].limits[0].maximum, 90);
});

test("switching away from unsaved form edits can be cancelled", async () => {
  const b = await browser(true);
  b.element("configuration").events.input();
  b.state.discard = false;
  const before = b.state.calls.length;
  b.element("utility").value = "utility-02";
  await b.element("utility").events.change();
  assert.equal(b.element("utility").value, "utility-01");
  assert.equal(b.state.calls.length, before);
  assert.equal(b.element("save-state").textContent, "Unsaved changes");
});

test("invalid nested backup data is rejected before form population", () => {
  const value = configured();
  value.assets[0].limits[0].unit = "mg/L";
  assert.throws(() => validateDraft(value, "utility-01"), /measurement/);
  value.assets[0].limits[0].unit = "percent";
  value.relationships[0].target = "other-utility-tank";
  assert.throws(() => validateDraft(value, "utility-01"), /connection/);
});
