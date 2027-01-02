const {test} = require("node:test");
const assert = require("node:assert/strict");
const view = require("../site/target/static/evidence.js");
const {readFileSync} = require("node:fs");
const vm = require("node:vm");
const retainedHistory = require("./fixtures/monitoring-history.json");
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

test("main navigation survives dashboard hash transitions with exactly one current primary destination", () => {
  const links = ["dashboard", "investigations", "setup", "evidence", "simulation"].map(page => ({
    dataset:{primaryPage:page}, attributes:page === "dashboard" ? {"aria-current":"page"} : {},
    setAttribute(name, value) { this.attributes[name] = value; },
    removeAttribute(name) { delete this.attributes[name]; }
  }));
  const events = {}, location = {hash:"#investigations"};
  const context = {document:{querySelector:() => ({querySelectorAll:() => links})},
    window:{location, addEventListener:(name, handler) => { events[name] = handler; }}};
  vm.runInNewContext(readFileSync("site/target/static/primary_navigation.js", "utf8"), context);
  const current = () => links.filter(link => link.attributes["aria-current"] === "page").map(link => link.dataset.primaryPage);
  assert.deepEqual(current(), ["investigations"]);
  for (const [hash, expected] of [["#dashboard", "dashboard"], ["#signals", "evidence"], ["#process", "evidence"],
    ["#security-review", "investigations"], ["#case", "evidence"], ["#investigations", "investigations"],
    ["#main-content", "investigations"], ["", "dashboard"]]) {
    location.hash = hash; events.hashchange();
    assert.deepEqual(current(), [expected]);
    assert.equal(links.length, 5);
  }
});
test("same-utility Dashboard and Evidence navigation retain one exact run without leaking into other destinations", () => {
  for (const search of ["?runId=11111111-2222-4333-8444-555555555555", "?runId=invalid",
    "?runId=11111111-2222-4333-8444-555555555555&runId=22222222-2222-4333-8444-555555555555"]) {
    const links = ["dashboard", "evidence", "investigations"].map(page => ({
      dataset:{primaryPage:page}, href:"https://portal.invalid/utilities/utility-sync/#"+page,
      setAttribute() {}, removeAttribute() {}}));
    const foreign = {dataset:{primaryPage:"evidence"}, href:"https://portal.invalid/#signals",
      setAttribute() {}, removeAttribute() {}};
    links.push(foreign);
    vm.runInNewContext(readFileSync("site/target/static/primary_navigation.js", "utf8"), {
      URL, URLSearchParams, document:{querySelector:() => ({querySelectorAll:() => links})},
      window:{location:{pathname:"/utilities/utility-sync/", href:"https://portal.invalid/utilities/utility-sync/"+search,
        search, hash:"#signals"}, addEventListener() {}}
    });
    const valid = !search.includes("invalid") && !search.includes("&");
    assert.equal(links[0].href.includes("?runId="), valid);
    assert.equal(links[1].href.includes("?runId="), valid);
    assert.equal(links[2].href.includes("?runId="), false);
    assert.equal(foreign.href.includes("?runId="), false);
  }
});
test("shared sign-in preserves the exact current return query so server validation cannot be bypassed by filtering", () => {
  for (const [pathname, search, hash] of [
    ["/", "", "#dashboard"],
    ["/utilities/utility-sync/", "?runId=11111111-2222-4333-8444-555555555555", "#dashboard"],
    ["/administration/simulation", "?utilityId=utility-sync", ""],
    ["/", "?runId=11111111-2222-4333-8444-555555555555&runId=bad", "#signals"],
    ["/administration/simulation", "?utilityId=utility-sync&unexpected=value", ""],
  ]) {
    let destination;
    const module = {exports:{}};
    vm.runInNewContext(readFileSync("site/target/static/workspace_session.js", "utf8"), {
      module, URLSearchParams, window:{location:{pathname, search, hash, assign:value => { destination = value; }},
        addEventListener() {}}
    });
    module.exports.signIn();
    assert.equal(new URL(destination, "https://portal.invalid").searchParams.get("returnTo"), pathname + search + hash);
  }
});
test("disabled investigations cannot become a phantom current primary page", () => {
  const attributes = {}, events = {};
  const link = {dataset:{primaryPage:"dashboard"}, setAttribute:(name, value) => { attributes[name] = value; },
    removeAttribute:name => { delete attributes[name]; }};
  vm.runInNewContext(readFileSync("site/target/static/primary_navigation.js", "utf8"), {
    document:{querySelector:() => ({querySelectorAll:() => [link]})},
    window:{location:{hash:"#investigations"}, addEventListener:(name, handler) => { events[name] = handler; }}
  });
  assert.equal(attributes["aria-current"], undefined);
});
test("primary hash handling leaves non-dashboard pages and their server-rendered current state untouched", () => {
  vm.runInNewContext(readFileSync("site/target/static/primary_navigation.js", "utf8"), {
    document:{querySelector:() => null},
    window:{addEventListener:() => { throw new Error("Non-dashboard hash listener must not be added"); }}
  });
});
test("unsupported security deep links do not label Dashboard or Evidence as current", () => {
  for (const defaultPrimary of ["dashboard", "evidence"]) {
    const links = ["dashboard", "evidence"].map(primaryPage => ({dataset:{primaryPage}, attributes:{},
      setAttribute(name, value) { this.attributes[name] = value; }, removeAttribute(name) { delete this.attributes[name]; }}));
    vm.runInNewContext(readFileSync("site/target/static/primary_navigation.js", "utf8"), {
      document:{querySelector:() => ({dataset:{defaultPrimary}, querySelectorAll:() => links})},
      window:{location:{hash:"#investigations"}, addEventListener() {}}
    });
    assert.deepEqual(links.filter(x => x.attributes["aria-current"] === "page").map(x => x.dataset.primaryPage), []);
  }
});

const settle = () => new Promise(resolve => setImmediate(resolve));
async function browser(options = {}) {
  const fixtureOptions = options;
  const nodes = new Map(), intervals = new Map(), events = {}, storage = new Map();
  function element(id) {
    if (!nodes.has(id)) {
      const classes = new Set();
      nodes.set(id, {textContent:"", hidden:id === "investigations-panel", disabled:["cyber-open", "cyber-submit", "cyber-review"].includes(id),
        value:id === "operations-window" ? "24" : id === "security-family" ? "all" : ["case-title", "case-summary"].includes(id) ? "" : "15",
        children:[], events:{}, attributes:{}, style:{},
        classList:{toggle:(name, active) => active ? classes.add(name) : classes.delete(name),
          contains:name => classes.has(name)},
        replaceChildren(...children) { this.children = children; },
        append(...children) { this.children.push(...children); },
        click() { this.clicked = true; },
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
  const state = {pending:false, resolve:null, clock:now, calls:[], draftPending:false, draftResolve:null, draftError:null,
    cyberDenied:options.cyberDenied, cyberPending:false, cyberResolve:null,
    iqPending:false, iqResolve:null, iqError:null, iqPacket:iqPacket(),
    knowledgePending:false, knowledgeResolve:null,
    securityPending:false, securityResolve:null, securityPacket:securityPacket(),
    signalsPending:false, signalsResolve:null, signalsPacket:signalsPacket(), signalsError:null,
    historyPending:false, historyResolve:null, historyPacket:structuredClone(retainedHistory)};
  if (options.runId) {
    body.syntheticRunId = options.runId;
    body.records = options.syntheticRecords || [];
    state.signalsPacket.syntheticRunId = options.runId;
    state.signalsPacket.correlation = "Persisted concerns citing exact synthetic run EventIds; other inputs may be included.";
  }
  const config = {tenantId:"bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf",
    clientId:"22222222-2222-4222-8222-222222222222", origin:"https://portal.platform.swutgt.internal",
    scope:"api://33333333-3333-4333-8333-333333333333/Evidence.Read",
    workspaceId:"11111111-1111-4111-8111-111111111111"};
  if (options.sharedSession) config.authMode = "server-session";
  if (options.investigations) config.investigations = {
    scope:options.investigationScope || config.scope.replace("Evidence.Read", "Configuration.Manage")};
  const kind = options.callbackKind || "evidence";
  const callbackState = kind === "evidence" ? "fixture-state" : "investigations.fixture-state";
  storage.set(`target-${kind}-pkce`, JSON.stringify({
    verifier:"fixture-verifier", state:options.storedState || callbackState, createdAt:now - (options.transactionAge || 0)}));
  const location = {search:options.runId ? `?runId=${options.runId}` : options.callback === false ? "" : `?code=fixture&state=${callbackState}`,
    pathname:"/", origin:config.origin, hash:options.hash ?? "#signals",
    assign:url => { state.authorizeUrl = url; }, replace:url => { state.authorizeUrl = url; }};
  const response = data => ({ok:true, status:200, json:async () => data});
  const context = vm.createContext({
    document:{getElementById:element, createElement:tag => element(Symbol(tag)), body:element("body")},
    window:{location, isSecureContext:true, addEventListener:(name, callback) => { events[name] = callback; },
      confirm:() => options.discard !== false},
    history:{replaceState(){}}, URLSearchParams, AbortSignal, Blob, FormData,
    URL:{createObjectURL:blob => { state.downloadBlob = blob; return "blob:fixture-local-only"; },
      revokeObjectURL:url => { state.revokedUrl = url; }},
    sessionStorage:{getItem:key => storage.get(key), removeItem:key => storage.delete(key),
      setItem:(key, value) => storage.set(key, value)},
    crypto:require("node:crypto").webcrypto, btoa, TextEncoder, TextDecoder,
    Date:class extends Date { static now() { return state.clock; } },
    setInterval:(callback, delay) => intervals.set(delay, callback),
    fetch:async (path, options) => {
      state.calls.push({path, options});
      if (path === "/portal-config") return response(config);
      if (path === "/api/utilities") return response({utilities:fixtureOptions.utilities || [
        {utilityId:"utility-demo-001", displayName:"utility-demo-001"},
        {utilityId:"utility-sync", displayName:"Utility-Sync"}]});
      if (path === "/api/utilities/utility-demo-001/monitoring-cases") {
        const result = response({...state.historyPacket, cases:state.historyPacket.latestCase ? [state.historyPacket.latestCase] : []});
        if (state.historyPending) return new Promise(resolve => { state.historyResolve = () => resolve(result); });
        return result;
      }
      if (path === "/auth/session") return response(fixtureOptions.signedOut
        ? {authenticated:false} : {authenticated:true, expiresAt:now + 3600000, csrfToken:"x".repeat(43)});
      if (path === "/auth/logout") return fixtureOptions.logoutFailure
        ? {ok:false, status:503} : response({authenticated:false});
      if (path === `https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/token`) {
        const result = response({access_token:"fixture-not-a-real-access-token", token_type:"Bearer", expires_in:3600});
        if (fixtureOptions.tokenPending) return new Promise(resolve => { state.tokenResolve = () => resolve(result); });
        return result;
      }
      if (path === "/cyber-review/api/access") {
        const result = state.cyberDenied ? {ok:false, status:403, json:async () => ({error:"No explicit cyber-review assignment"})}
          : response({utilityId:"utility-demo-001", actorId:"b0000000-0000-4000-8000-000000000002",
            permissions:fixtureOptions.permissions || ["view", "review"]});
        if (fixtureOptions.accessPending) return new Promise(resolve => { state.accessResolve = () => resolve(result); });
        return result;
      }
      if (path.startsWith("/cyber-review/api/")) {
        const result = {ok:false, status:503, json:async () => ({error:"Investigation history unavailable"})};
        if (state.cyberPending) return new Promise(resolve => { state.cyberResolve = () => resolve(result); });
        return result;
      }
      if (path.startsWith("/api/utilities/utility-demo-001/signals?")) {
        if (fixtureOptions.evidenceDenied) return {ok:false, status:401, json:async () => ({error:"Authorized reader required"})};
        const result = state.signalsError ? {ok:false, status:503, json:async () => ({error:state.signalsError})}
          : response(state.signalsPacket);
        if (state.signalsPending) return new Promise(resolve => { state.signalsResolve = () => resolve(result); });
        return result;
      }
      if (path.startsWith("/api/utilities/utility-demo-001/security?")) {
        const result = {...response(state.securityPacket),
          ok:state.securityPacket.sourceErrors.length === 0, status:state.securityPacket.sourceErrors.length ? 503 : 200};
        if (state.securityPending) return new Promise(resolve => { state.securityResolve = () => resolve(result); });
        return result;
      }
      if (path === "/api/utilities/utility-demo-001/knowledge-candidates") {
        const candidate = {utilityId:"utility-demo-001", reviewState:"review-required",
          approvalVerified:false, publicationAuthorized:false, references:[],
          chunks:[{id:"review-1.0.0-0000", content:"tank-01 <script>untrusted</script>"}],
          sourceSha256:"a".repeat(64), candidateSha256:"b".repeat(64)};
        if (state.knowledgePending)
          return new Promise(resolve => { state.knowledgeResolve = () => resolve(response(candidate)); });
        return response(candidate);
      }
      if (path === "/api/utilities/utility-demo-001/case-drafts") {
        const input = JSON.parse(options.body);
        const packet = input.includeImpact ? impactPacket(input.citations) : draftPacket(input.citations);
        packet.draft.title = input.title; packet.draft.summary = input.summary;
        const result = state.draftError ? {ok:false, status:409, json:async () => ({error:state.draftError})} : response(packet);
        if (state.draftPending) return new Promise(resolve => { state.draftResolve = () => resolve(result); });
        return result;
      }
      if (path.startsWith("/api/utilities/utility-demo-001/iq/assets/")) {
        const result = state.iqError ? {ok:false, status:503, json:async () => ({error:state.iqError})}
          : response(state.iqPacket);
        if (state.iqPending) return new Promise(resolve => { state.iqResolve = () => resolve(result); });
        return result;
      }
      assert.match(path, /^\/api\/utilities\/utility-demo-001\/evidence\?windowMinutes=(15|30|60)(?:&runId=[a-f0-9-]+)?$/);
      if (state.pending) return new Promise(resolve => { state.resolve = () => resolve(response(body)); });
      return response(body);
    }
  });
  for (const script of ["delegated_auth", "workspace_session", "utility_navigation", "monitoring_history", "operations_dashboard", ...(options.realInvestigations ? ["investigations"] : []),
    "case_readable", "cyber_review", "evidence"])
    vm.runInContext(readFileSync(require.resolve(`../site/target/static/${script}.js`), "utf8"), context);
  await settle(); await settle();
  return {element, state, intervals, body, events, storage, location, config,
    navigate(hash) { location.hash = hash; events.hashchange(); }};
}

function signalsPacket() {
  return {schemaVersion:"1", utilityId:"utility-demo-001", generatedAt:new Date(now).toISOString(),
    windowMinutes:15, visibility:{status:"available", summary:"Fixture monitoring coverage; not a water-safety assurance."},
    concerns:[{id:"fixture-concern", severity:"medium", summary:"Tank trend <script>literal only</script> needs review.",
      firstSeenAt:new Date(now - 60000).toISOString(), lastSeenAt:new Date(now).toISOString(),
      notificationStatus:"submitted", evidence:[{assetId:"tank-01", tag:"TankLevelPct", value:96, unit:"%",
        observedAt:new Date(now - 10000).toISOString(),
        provenance:{workspaceId:"11111111-1111-4111-8111-111111111111", table:"TargetEvidence_CL", recordId:"fixture-record"}}]}]};
}

test("same-portal synthetic deep link renders actual labelled records and run-filtered persisted Signals", async () => {
  const runId = "11111111-2222-4333-8444-555555555555";
  const record = {eventId: "22222222-2222-4333-8444-555555555555", kind: "process",
    observedAt: new Date(now - 10000).toISOString(), delivery: "timely", freshness: "fresh",
    payload: {TankLevelPct: 51, ClResidual: .1, SyntheticRunId: runId, SyntheticScenario: "concern"},
    provenance: {table: "TargetEvidence_CL", recordId: "22222222-2222-4333-8444-555555555555"}};
  const ui = await browser({sharedSession:true, callback:false, hash:"#process", runId, syntheticRecords:[record]});
  assert.equal(ui.element("synthetic-filter").hidden, false);
  assert.equal(ui.element("synthetic-filter-id").textContent, runId);
  assert.ok(ui.state.calls.some(call => call.path.includes("/evidence?windowMinutes=15&runId=" + runId)));
  assert.equal(ui.element("synthetic-evidence").hidden, false);
  assert.equal(ui.element("synthetic-evidence-rows").children.length, 1);
  assert.match(ui.element("synthetic-evidence-rows").children[0].children[1].textContent, /concern \/ process/);
  await ui.element("signals-tab").events.click(); await settle(); await settle();
  assert.ok(ui.state.calls.some(call => call.path.includes("/signals?windowMinutes=15&runId=" + runId)));
  assert.match(ui.element("signals-cards").children[0].children[0].textContent, /SYNTHETIC RUN/);
  assert.match(ui.element("signals-notice").textContent, /exact synthetic run EventIds/);
  await ui.element("sign-out").events.click();
  assert.equal(ui.element("synthetic-evidence-rows").children.length, 0);
  assert.equal(ui.element("signals-cards").children.length, 0);
});

test("Security investigations is a first-class dashboard view and normal sign-in reuses separately checked access", async () => {
  const b = await browser({investigations:true});
  const token = b.state.calls.find(call => call.path.includes("/oauth2/v2.0/token"));
  assert.equal(token.options.body.get("scope"), b.config.scope + " " + b.config.investigations.scope);
  const access = b.state.calls.find(call => call.path === "/cyber-review/api/access");
  assert.equal(access.options.headers.Authorization, "Bearer fixture-not-a-real-access-token");
  assert.equal(access.options.credentials, "omit");
  assert.equal(access.options.redirect, "error");
  b.navigate("#investigations");
  assert.equal(b.element("view-title").textContent, "Security investigations");
  assert.equal(b.element("investigations-panel").hidden, false);
  assert.equal(b.element("process-panel").hidden, true);
  assert.equal(b.element("signals-panel").hidden, true);
  assert.equal(b.element("dashboard-panel").hidden, true);
  assert.equal(b.element("evidence-navigation").hidden, true);
  assert.equal(b.element("evidence-auth").hidden, true);
  assert.match(b.element("cyber-status").textContent, /view, review/);
  assert.equal(b.state.calls.filter(call => call.options?.method === "POST").length, 1);
  assert.equal([...b.storage.values()].some(value => value.includes("fixture-not-a-real-access-token")), false);
});
test("Dashboard and evidence remain distinct; shared-session legacy investigation navigation routes to Cases", async () => {
  for (const hash of ["#dashboard", "#signals"]) {
    const b = await browser({sharedSession:true, callback:false, investigations:true, hash});
    for (const target of [hash, "#signals", "#dashboard", hash]) {
      b.location.hash = target; b.events.hashchange(); await settle();
      const name = target.slice(1);
      assert.equal(b.element("view-title").textContent, {
        dashboard:"Dashboard", signals:"Evidence & Signals", investigations:"Security investigations"}[name]);
      for (const panel of ["dashboard", "signals", "investigations"])
        assert.equal(b.element(panel + "-panel").hidden, panel !== name);
      assert.equal(b.element("process-panel").hidden, name !== "signals");
    }
    b.navigate("#investigations");
    assert.equal(b.state.authorizeUrl, "/cases/?utilityId=utility-demo-001");
  }
});

test("shared session opens Signals without browser tokens and keeps auth through a real investigation-list 503", async () => {
  const b = await browser({sharedSession:true, callback:false, investigations:true, realInvestigations:true});
  assert.equal(b.element("view-title").textContent, "Evidence & Signals");
  assert.match(b.element("view-description").textContent, /does not run an assessment/);
  assert.equal(b.element("view-description").hidden, false);
  assert.equal(b.element("signals-panel").hidden, false);
  assert.equal(b.element("process-panel").hidden, false);
  assert.equal(b.element("signals-tab").attributes["aria-current"], "location");
  assert.equal(b.element("sign-in").hidden, true);
  assert.equal(b.element("sign-out").hidden, false);
  assert.match(b.element("investigation-status").textContent, /unavailable/i);
  assert.match(b.element("cyber-status").textContent, /Signed in/);
  assert.equal(b.element("cyber-sign-in").hidden, true);
  assert.equal(b.element("cyber-sign-out").hidden, true);
  assert.equal(b.state.calls.some(call => call.path.includes("/oauth2/")), false);
  const calls = b.state.calls.filter(call => call.path.startsWith("/api/") || call.path.startsWith("/cyber-review/api/"));
  assert(calls.length >= 3);
  for (const {options} of calls) {
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.headers.Authorization, undefined);
  }
  b.navigate("#investigations");
  assert.equal(b.element("evidence-auth").hidden, false);
  assert.equal(b.state.calls.filter(call => call.path === "/auth/session").length, 1);
});

test("authenticated reader denial preserves global sign-out and explains missing permission without another login", async () => {
  const b = await browser({sharedSession:true, callback:false, evidenceDenied:true});
  assert.equal(b.element("sign-in").hidden, true);
  assert.equal(b.element("sign-out").hidden, false);
  assert.match(b.element("workspace-auth-status").textContent, /Signed in/);
  assert.match(b.element("signals-notice").textContent, /Evidence.Reader/);
  assert.equal(b.element("signals-cards").children.length, 0);
  assert.equal(b.element("signals-coverage-state").textContent, "Access denied");
  await b.element("sign-out").events.click();
  const logout = b.state.calls.find(call => call.path === "/auth/logout");
  assert.equal(logout.options.method, "POST");
  assert.equal(logout.options.headers["X-WaterGuard-CSRF"], "x".repeat(43));
  assert.equal(logout.options.headers.Authorization, undefined);
  assert.equal(b.state.authorizeUrl, "/");
  assert.equal(b.element("sign-in").hidden, false);
  assert.equal(b.element("workspace-auth-status").textContent,
    "Sign in to WaterGuard to view your utility's monitoring information and cases.");
});

test("reader denial clears previously loaded concerns without clearing the shared sign-in", async () => {
  const options = {sharedSession:true, callback:false};
  const b = await browser(options);
  assert.equal(b.element("signals-cards").children.length, 1);
  options.evidenceDenied = true;
  await b.element("signals-load").events.click();
  assert.equal(b.element("signals-cards").children.length, 0);
  assert.match(b.element("signals-count").textContent, /health is unknown/);
  assert.equal(b.element("sign-out").hidden, false);
  assert.equal(b.element("sign-in").hidden, true);
});

test("shared session routes investigation deep links to Cases and reports unconfirmed sign-out on its current page", async () => {
  const legacy = await browser({sharedSession:true, callback:false, investigations:true, hash:"#investigations"});
  assert.equal(legacy.state.authorizeUrl, "/cases/?utilityId=utility-demo-001");
  assert.equal(legacy.state.calls.some(call => call.path === "/auth/session"), false);
  const b = await browser({sharedSession:true, callback:false, investigations:true, logoutFailure:true});
  await b.element("sign-out").events.click();
  assert.equal(b.element("sign-out").hidden, false);
  assert.match(b.element("notice").textContent, /revocation is not confirmed/);
  const signedOut = await browser({sharedSession:true, callback:false, signedOut:true, hash:"#process"});
  assert.equal(signedOut.element("view-title").textContent, "Process overview");
  await signedOut.element("sign-in").events.click();
  assert.equal(signedOut.state.authorizeUrl, "/auth/login?returnTo=%2F%23process");
  signedOut.location.hash = "#signals"; signedOut.events.hashchange();
  assert.equal(signedOut.element("view-title").textContent, "Evidence & Signals");
  assert.match(signedOut.element("view-description").textContent, /does not run an assessment/);
  assert.equal(signedOut.element("view-description").hidden, false);
});

test("investigation-only root callback needs no Evidence.Read session or evidence query", async () => {
  const b = await browser({investigations:true, callbackKind:"investigations"});
  const token = b.state.calls.find(call => call.path.includes("/oauth2/v2.0/token"));
  assert.equal(token.options.body.get("scope"), b.config.investigations.scope);
  assert.equal(token.options.body.get("redirect_uri"), b.config.origin + "/");
  assert.equal(b.element("view-title").textContent, "Security investigations");
  assert.equal(b.element("cyber-open").disabled, false);
  assert.equal(b.element("cyber-submit").disabled, true);
  assert.equal(b.state.calls.some(call => call.path.startsWith("/api/utilities/")), false);
});

test("the dashboard deep link enables its own existing scope and no extra permission or redirect URI", async () => {
  const b = await browser({investigations:true, callback:false, hash:"#investigations"});
  assert.equal(b.element("investigations-panel").hidden, false);
  await b.element("cyber-sign-in").events.click();
  const authorization = new URL(b.state.authorizeUrl);
  assert.equal(authorization.searchParams.get("scope"), b.config.investigations.scope);
  assert.equal(authorization.searchParams.get("redirect_uri"), b.config.origin + "/");
  assert.match(authorization.searchParams.get("state"), /^investigations\./);
  assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
  assert.equal(b.state.calls.length, 1);
});

test("reader access never implies investigation rights and foreign scopes or expired callbacks stop admission", async () => {
  const denied = await browser({investigations:true, cyberDenied:true});
  assert.equal(denied.element("cyber-open").disabled, true);
  assert.match(denied.element("cyber-status").textContent, /No explicit cyber-review assignment/);
  assert.equal(denied.element("refresh").disabled, false);
  for (const options of [{transactionAge:600001}, {transactionAge:-1000}, {storedState:"foreign-state"},
    {investigationScope:"https://graph.microsoft.com/Perception.Read.All"}]) {
    const b = await browser({investigations:true, callbackKind:"investigations", ...options});
    assert.equal(b.state.calls.some(call => call.path.includes("/oauth2/v2.0/token")), false);
    assert.equal(b.state.calls.some(call => call.path.startsWith("/cyber-review/api/")), false);
    assert.equal(b.element("cyber-open").disabled, true);
  }
});

test("dashboard navigation preserves unsaved reports, while logout and expiry clear pending investigation data", async () => {
  const b = await browser({investigations:true});
  b.navigate("#investigations");
  b.element("cyber-markdown").value = "Fixture unsaved source; not live";
  b.element("cyber-submit-form").events.input();
  b.element("process-tab").events.click();
  b.navigate("#investigations");
  assert.equal(b.element("cyber-markdown").value, "Fixture unsaved source; not live");
  let warned = false;
  b.events.beforeunload({preventDefault() { warned = true; }});
  assert.equal(warned, true);
  b.element("sign-out").events.click();
  assert.equal(b.element("cyber-markdown").value, "");
  assert.equal(b.element("cyber-open").disabled, true);
  const pending = await browser({investigations:true, callbackKind:"investigations"});
  pending.state.cyberPending = true;
  pending.element("cyber-case-id").value = "a0000000-0000-4000-8000-000000000001";
  pending.element("cyber-open-form").events.submit({preventDefault() {}});
  await settle();
  pending.state.clock += 3600001; pending.intervals.get(1000)();
  pending.state.cyberResolve(); await settle(); await settle();
  assert.equal(pending.element("cyber-report").textContent, "");
  assert.equal(pending.element("cyber-open").disabled, true);
  assert.match(pending.element("cyber-status").textContent, /Sign in with an assigned investigation role/);
});

test("logout cancels token exchange or access lookup without reviving either dashboard session", async () => {
  for (const options of [{tokenPending:true}, {accessPending:true}]) {
    const b = await browser({investigations:true, ...options});
    b.element("sign-out").events.click();
    (b.state.tokenResolve || b.state.accessResolve)(); await settle(); await settle();
    assert.equal(b.element("sign-in").hidden, false);
    assert.equal(b.element("cyber-open").disabled, true);
    assert.equal(b.state.calls.some(call => call.path.startsWith("/api/utilities/")), false);
  }
  const b = await browser({investigations:true, discard:false});
  b.element("cyber-markdown").value = "Fixture unsaved content";
  b.element("cyber-submit-form").events.input();
  b.element("cyber-sign-out").events.click();
  assert.equal(b.element("cyber-markdown").value, "Fixture unsaved content");
  assert.equal(b.element("cyber-open").disabled, false);
});

test("Signals shows plain-English preliminary concerns with expandable evidence and honest delivery state", async () => {
  const b = await browser();
  assert.equal(b.element("view-title").textContent, "Evidence & Signals");
  const cards = b.element("signals-cards").children;
  assert.equal(cards.length, 1);
  assert.equal(cards[0].children[1].textContent, b.state.signalsPacket.concerns[0].summary);
  assert.match(cards[0].children[3].textContent, /not proof of recipient delivery/);
  assert.match(cards[0].children[4].children[0].textContent, /Supporting observations/);
  assert.equal(b.state.calls.filter(c => c.path.includes("/signals?")).length, 1);
  assert.equal(b.state.calls.some(c => c.path.includes("/signals") && c.options.method === "POST"), false);
  b.state.signalsPacket.concerns[0].notificationSummary = "Email service reported failure; automatic resend is held for review.";
  await b.element("signals-load").events.click();
  assert.match(b.element("signals-cards").children[0].children[3].textContent, /failure; automatic resend is held/);
});

test("Signals keeps missing visibility separate from an empty concern list and never renders a healthy fallback", async () => {
  const b = await browser();
  b.state.signalsPacket.concerns = [];
  b.state.signalsPacket.visibility = {status:"paused", summary:"Monitoring paused: independent source reviews are required."};
  b.element("signals-tab").events.click(); await settle(); await settle();
  assert.equal(b.element("signals-coverage-state").textContent, "Monitoring paused");
  assert.match(b.element("signals-visibility").textContent, /paused/);
  assert.equal(b.element("signals-count").textContent, "No concerns recorded in this window.");
  b.state.signalsError = "Private monitoring state unavailable.";
  await b.element("signals-load").events.click();
  assert.match(b.element("signals-notice").textContent, /unavailable/);
  assert.equal(b.element("signals-cards").children.length, 0);
});

test("monitoring coverage never turns an empty concern query into a healthy or current-state claim", async () => {
  const b = await browser();
  b.state.signalsPacket.concerns = [];
  for (const [status, label] of [
    ["context-unavailable", "Context unavailable"], ["stale", "Stale monitoring status"],
    ["not-evaluated", "Not evaluated"], ["insufficient-evidence", "Insufficient evidence"],
    ["available", "Evaluation recorded"], ["no-new-evidence", "No new evidence evaluated"],
    ["unrecognized-status", "Unknown monitoring status"],
  ]) {
    b.state.signalsPacket.visibility = {status, summary:`Reported ${status}; worker warning retained verbatim.`};
    await b.element("signals-load").events.click();
    assert.equal(b.element("signals-coverage-state").textContent, label);
    assert.equal(b.element("signals-visibility").textContent, b.state.signalsPacket.visibility.summary);
    assert.equal(b.element("signals-count").textContent, "No concerns recorded in this window.");
    assert.equal(b.element("signals-scope").textContent, "Utility: utility-demo-001. Concern window: past 15 minutes.");
    assert.equal(b.element("signals-updated").textContent, `Status returned at ${b.state.signalsPacket.generatedAt}.`);
    assert.equal(b.element("signals-notice").hidden, true);
  }
  b.state.signalsPacket.windowMinutes = 30;
  b.element("window").value = "30"; b.element("window").events.change();
  await settle(); await settle();
  assert.match(b.element("signals-scope").textContent, /past 30 minutes/);
  assert.equal(b.element("refresh").textContent, "Refresh monitoring & concerns");
  b.element("process-tab").events.click();
  assert.equal(b.element("refresh").textContent, "Refresh evidence");
});

test("unqueried, loading and failed monitoring reads are not presented as zero concerns", async () => {
  const signedOut = await browser({sharedSession:true, callback:false, signedOut:true});
  signedOut.element("window").value = "30"; signedOut.element("window").events.change();
  await settle();
  assert.equal(signedOut.state.calls.some(call => call.path.includes("/signals?")), false);
  assert.equal(signedOut.element("signals-coverage-state").textContent, "Not checked");
  assert.equal(signedOut.element("signals-count").textContent, "No concern query for this session/window.");
  const b = await browser();
  b.state.signalsPending = true;
  const pending = b.element("signals-load").events.click();
  assert.equal(b.element("signals-coverage-state").textContent, "Loading monitoring status...");
  assert.equal(b.element("signals-count").textContent, "Loading concerns...");
  assert.equal(b.element("signals-cards").children.length, 0);
  assert.equal(b.element("signals-updated").textContent, "");
  b.state.signalsResolve(); await pending;
  b.state.signalsPending = false;
  b.state.signalsError = "Private monitoring state unavailable.";
  await b.element("signals-load").events.click();
  assert.equal(b.element("signals-coverage-state").textContent, "Monitoring status unavailable");
  assert.equal(b.element("signals-count").textContent, "Could not load concerns.");
  assert.equal(b.element("signals-updated").textContent, "");
  assert.equal(b.element("signals-cards").children.length, 0);
  assert.equal(b.element("signals-notice").hidden, false);
  assert.match(b.element("signals-notice").textContent, /unavailable/);
  assert.equal(b.state.calls.filter(call => call.path.includes("/signals?")).length, 3);
});

test("Signals late results cannot revive after logout, window selection or token expiry", async () => {
  for (const action of ["logout", "window", "expire"]) {
    const b = await browser(); b.state.signalsPending = true;
    b.element("signals-tab").events.click(); await settle();
    assert.ok(b.state.signalsResolve);
    if (action === "logout") b.element("sign-out").events.click();
    if (action === "window") { b.element("window").value = "30"; b.element("window").events.change(); }
    if (action === "expire") { b.state.clock = now + 3600001; b.intervals.get(1000)(); }
    b.state.signalsResolve(); await settle(); await settle();
    assert.equal(b.element("signals-cards").children.length, 0);
  }
});

for (const selectedView of ["dashboard", "signals"]) test(`top picker preserves ${selectedView} and clears late old-utility data and run context`, async () => {
  const b = await browser({sharedSession:true, callback:false, hash:"#"+selectedView,
    runId:"11111111-2222-4333-8444-555555555555"});
  assert.equal(b.element("utility-select").value, "utility-demo-001");
  assert.equal(b.element("utility-select").disabled, false);
  b.state.historyPending = b.state.signalsPending = true;
  const reading = b.element(selectedView === "dashboard" ? "operations-refresh" : "signals-load").events.click();
  const release = selectedView === "dashboard" ? b.state.historyResolve : b.state.signalsResolve;
  assert.ok(release);
  b.element("utility-select").value = "utility-sync"; b.element("utility-select").events.change();
  assert.equal(b.state.authorizeUrl, "/utilities/utility-sync/#"+selectedView);
  assert.equal(b.element("signals-cards").children.length, 0);
  assert.equal(b.element("operations-concerns").textContent, "Unavailable");
  release(); await reading; await settle();
  assert.equal(b.element("signals-cards").children.length, 0);
  assert.equal(b.element("operations-concerns").textContent, "Unavailable");
  assert.equal(b.element("utility-select").disabled, true);
});

test("details reader denial cancels a late dashboard-history read without clearing shared sign-out", async () => {
  const options = {sharedSession:true, callback:false, hash:"#dashboard"};
  const b = await browser(options); b.state.historyPending = true; options.evidenceDenied = true;
  const loading = b.element("operations-refresh").events.click();
  b.element("signals-tab").events.click(); await settle(); await settle();
  b.state.historyResolve(); await loading; await settle();
  assert.equal(b.element("operations-concerns").textContent, "Unavailable");
  assert.match(b.element("operations-status").textContent, /Access denied/);
  assert.equal(b.element("sign-out").hidden, false);
});
test("Dashboard is a distinct summary on default/reload, while Signals links and back navigation show scoped details", async () => {
  for (const hash of ["", "#dashboard"]) {
    const b = await browser({sharedSession:true, callback:false, hash});
    assert.equal(b.element("view-title").textContent, "Dashboard");
    assert.equal(b.element("dashboard-panel").hidden, false);
    assert.equal(b.element("signals-panel").hidden, true);
    assert.equal(b.element("process-panel").hidden, true);
    assert.equal(b.element("evidence-toolbar").hidden, true);
    assert.ok(b.state.calls.some(c => c.path.endsWith("/monitoring-cases")));
    assert.equal(b.state.calls.some(c => /\/signals\?/.test(c.path)), false);
    assert.ok(b.state.calls.some(c => c.path.endsWith("/evidence?windowMinutes=60")));
    b.location.hash = "#signals"; b.events.hashchange(); await settle(); await settle();
    assert.equal(b.element("view-title").textContent, "Evidence & Signals");
    assert.equal(b.element("dashboard-panel").hidden, true);
    assert.equal(b.element("signals-panel").hidden, false);
    assert.equal(b.element("process-panel").hidden, false);
    b.location.hash = "#dashboard"; b.events.hashchange(); await settle();
    assert.equal(b.element("dashboard-panel").hidden, false);
    assert.equal(b.element("signals-panel").hidden, true);
    assert.equal(b.element("evidence-navigation").hidden, true);
  }
});
test("legacy selected-run links still open details and do not imply Dashboard history is run-filtered", async () => {
  const b = await browser({sharedSession:true, callback:false, hash:"",
    runId:"11111111-2222-4333-8444-555555555555"});
  assert.equal(b.element("view-title").textContent, "Evidence & Signals");
  assert.equal(b.element("synthetic-filter").hidden, false);
  b.navigate("#dashboard"); await settle();
  assert.equal(b.element("view-title").textContent, "Dashboard");
  assert.equal(b.element("synthetic-filter").hidden, true);
  assert.ok(b.state.calls.filter(call => call.path.includes("/monitoring-cases"))
    .every(call => !call.path.includes("runId")));
  b.location.hash = ""; b.events.hashchange(); await settle();
  assert.equal(b.element("view-title").textContent, "Evidence & Signals");
  assert.equal(b.element("synthetic-filter").hidden, false);
});
test("Signals validator rejects foreign utility/window/workspace and nonconcern cards", () => {
  const workspace = "11111111-1111-4111-8111-111111111111";
  for (const mutate of [
    p => {p.utilityId = "utility-02";}, p => {p.windowMinutes = 60;},
    p => {p.concerns[0].evidence[0].provenance.workspaceId = "foreign";},
    p => {p.concerns[0].severity = "none";}]) {
    const packet = signalsPacket(); mutate(packet);
    assert.throws(() => view.validateSignals(packet, 15, workspace));
  }
});

test("contextual evidence navigation retains every unique view, reveals More tools and hides on primary destinations", async () => {
  const b = await browser();
  const titles = {process:"Process overview", security:"Security & activity",
    iq:"IQ assets & history", knowledge:"Document review", case:"Case drafts"};
  const calls = b.state.calls.length;
  for (const panel of ["case", "knowledge", "iq", "security", "process"]) {
    b.element(`${panel}-tab`).events.click();
    assert.equal(b.element("view-title").textContent, titles[panel]);
    assert.equal(b.element("evidence-navigation").hidden, false);
    assert.equal(b.element("evidence-tools").open, ["iq", "knowledge", "case"].includes(panel));
    assert.ok(b.element("view-description").textContent.length > 0);
    for (const other of Object.keys(titles)) {
      assert.equal(b.element(`${other}-panel`).hidden, other !== panel);
      assert.equal(b.element(`${other}-tab`).attributes["aria-pressed"], String(other === panel));
      assert.equal(b.element(`${other}-tab`).attributes["aria-current"], other === panel ? "location" : "false");
    }
  }
  assert.equal(b.state.calls.length, calls, "navigation must not query or write data");
  b.location.hash = ""; b.events.hashchange();
  assert.equal(b.element("view-title").textContent, "Dashboard");
  assert.equal(b.element("evidence-navigation").hidden, true);
});

function iqPacket() {
  const workspaceId = "11111111-1111-4111-8111-111111111111";
  const citation = {kind:"process", eventId:"22222222-2222-4222-8222-222222222222",
    sourceAssetId:"plc-01", observedAt:new Date(now).toISOString(), ingestedAt:new Date(now).toISOString(),
    freshness:"fresh", delivery:"timely",
    provenance:{service:"AzureMonitor", workspaceId, table:"TargetEvidence_CL", recordId:"22222222-2222-4222-8222-222222222222"}};
  return {schemaVersion:"1", utilityId:"utility-demo-001", generatedAt:new Date(now).toISOString(),
    asset:{id:"tank-01", label:"<script>Candidate tank</script>", type:"Tank"},
    context:{version:"1.0.0", contentSha256:"b".repeat(64), validFrom:"2026-11-19T00:00:00Z",
      approvalVerified:false, activeVersionVerified:false, source:"CosmosDB/target/context", submittedReviewState:"review-required"},
    relationshipApprovalVerified:false, tagMappings:[{name:"TankLevelPct", entity:"tank-01", register:0, scale:100, unit:"percent"}],
    relationships:[{source:"pump-01", type:"fills", target:"tank-01"}], citations:[citation],
    history:[{...citation, tag:"TankLevelPct", value:62.4, unit:"percent", simulation:true, mappingStatus:"review-required"}],
    sourceErrors:[], status:"queried", limitations:["Fixture only; not live acceptance."],
    queryPlan:{workspaceId, windowMinutes:15, perFamilyLimit:250, ingestionScan:"P1D",
      kql:{process:"fixture bounded KQL", audit:"fixture bounded KQL", health:"fixture bounded KQL", hosts:"fixture bounded KQL"}}};
}

function securityPacket() {
  const workspaceId = "11111111-1111-4111-8111-111111111111", eventId = "a".repeat(64);
  return {schemaVersion:"1", utilityId:"utility-demo-001", workspaceId, windowMinutes:15,
    generatedAt:new Date(now).toISOString(), status:"partial", sourceErrors:["vpn"],
    records:[{eventId, family:"firewall", kind:"firewall-diagnostic", sourceKind:"AzureNetworkDiagnostic",
      sourceAssetId:"/fixture-owned-firewall", observedAt:new Date(now).toISOString(), ingestedAt:new Date(now).toISOString(),
      freshness:"fresh", delivery:"timely",
      payload:{category:"AzureFirewallNetworkRule", action:"Deny", sourceIp:"", operation:"",
        message:"<script>untrusted diagnostic</script>"},
      provenance:{service:"AzureMonitor", workspaceId, table:"AzureDiagnostics", recordId:eventId}}],
    coverage:[{source:"firewall", status:"records-returned", returnedRecords:1, limitReached:false},
      {source:"vpn", status:"unavailable", returnedRecords:0, limitReached:false},
      ...["windows", "linux", "hmi"].map(source => ({
        source, status:"no-records-in-window", returnedRecords:0, limitReached:false}))],
    limitations:["Fixture only; not live evidence."]};
}

test("security results reject cross-workspace, wrong window, fabricated health and foreign table contracts", () => {
  const body = securityPacket(), workspace = body.workspaceId;
  assert.equal(view.validateSecurity(body, "15", workspace), body);
  assert.throws(() => view.validateSecurity(body, "30", workspace));
  assert.throws(() => view.validateSecurity(body, "15", "foreign-workspace"));
  const wrongCoverage = structuredClone(body); wrongCoverage.coverage[1].status = "healthy";
  assert.throws(() => view.validateSecurity(wrongCoverage, "15", workspace));
  const wrongTable = structuredClone(body); wrongTable.records[0].provenance.table = "SecurityAlert";
  assert.throws(() => view.validateSecurity(wrongTable, "15", workspace));
});

test("network queries are explicit, safely render partial evidence and never hide HMI activity", async () => {
  const b = await browser();
  assert.equal(b.state.calls.filter(call => call.path.includes("/security?")).length, 0);
  const activity = b.element("activity-rows").children;
  await b.element("security-load").events.click();
  assert.match(b.element("security-notice").textContent, /PARTIAL.*vpn/);
  assert.equal(b.element("security-rows").children.length, 1);
  const row = b.element("security-rows").children[0];
  assert.match(row.children[2].textContent, /<script>untrusted diagnostic<\/script>/);
  assert.equal(row.children[2].innerHTML, undefined);
  assert.equal(b.element("activity-rows").children, activity);
  b.element("security-family").value = "vpn"; b.element("security-family").events.change();
  assert.equal(b.element("security-rows").children.length, 0);
  assert.match(b.element("security-count").textContent, /0 displayed \/ 1 returned/);
  b.element("sign-out").events.click();
  assert.equal(b.element("security-rows").children.length, 0);
  assert.equal(b.element("security-load").disabled, true);
});

test("integrated source filter keeps HMI audit selectable alongside network diagnostics", async () => {
  const b = await browser(), body = b.state.securityPacket;
  const eventId = "22222222-2222-4222-8222-222222222222";
  body.records.push({...body.records[0], eventId, family:"hmi", kind:"hmi-audit", sourceKind:"HmiAudit",
    sourceAssetId:"hmi-01", payload:{path:"/setpoint", result:200, action:{tag:"PumpLowSetpoint", value:50}},
    provenance:{...body.records[0].provenance, table:"TargetEvidence_CL", recordId:eventId}});
  Object.assign(body.coverage.find(item => item.source === "hmi"), {status:"records-returned", returnedRecords:1});
  await b.element("security-load").events.click();
  assert.equal(b.element("security-rows").children.length, 2);
  b.element("security-family").value = "hmi"; b.element("security-family").events.change();
  assert.equal(b.element("security-rows").children.length, 1);
  assert.match(b.element("security-rows").children[0].children[2].textContent, /PumpLowSetpoint/);
});

test("old network responses cannot repopulate after logout or selected-window change", async () => {
  for (const action of ["logout", "window"]) {
    const b = await browser(); b.state.securityPending = true;
    const pending = b.element("security-load").events.click();
    await settle();
    if (action === "logout") b.element("sign-out").events.click();
    else { b.element("window").value = "30"; b.element("window").events.change(); }
    b.state.securityResolve(); await pending;
    assert.equal(b.element("security-rows").children.length, 0);
    assert.doesNotMatch(b.element("security-notice").textContent, /Queried at/);
  }
});

test("document review uploads transient source and displays literal results only as text", async () => {
  const b = await browser();
  b.element("knowledge-file").files = [new File(["tank-01"], "procedure.txt")];
  b.element("knowledge-id").value = "review"; b.element("knowledge-version").value = "1.0.0";
  await b.element("knowledge-extract").events.click();
  const call = b.state.calls.find(c => c.path.endsWith("/knowledge-candidates"));
  assert.equal(call.options.body.get("documentId"), "review");
  assert.equal(call.options.credentials, "omit");
  assert.equal(b.element("knowledge-search").disabled, false);
  b.element("knowledge-query").value = "<script>";
  b.element("knowledge-search").events.click();
  assert.match(b.element("knowledge-results").textContent, /<script>untrusted/);
  b.element("knowledge-file").events.change();
  assert.equal(b.element("knowledge-results").textContent, "");
  assert.equal(b.element("knowledge-search").disabled, true);
});

test("document late results cannot revive after sign-out", async () => {
  const b = await browser();
  b.element("knowledge-file").files = [new File(["tank-01"], "procedure.txt")];
  b.state.knowledgePending = true;
  const pending = b.element("knowledge-extract").events.click();
  await settle();
  b.element("sign-out").events.click();
  b.state.knowledgeResolve(); await pending;
  assert.equal(b.element("knowledge-search").disabled, true);
  assert.equal(b.element("knowledge-summary").textContent, "");
});

test("IQ UI queries explicit asset/version and renders cited candidate data as text without writes", async () => {
  const b = await browser();
  b.element("iq-asset").value = "tank-01"; b.element("iq-version").value = "1.0.0";
  await b.element("iq-load").events.click();
  const call = b.state.calls.find(c => c.path.includes("/iq/assets/"));
  assert.equal(call.path, "/api/utilities/utility-demo-001/iq/assets/tank-01?contextVersion=1.0.0&windowMinutes=15");
  assert.equal(call.options.credentials, "omit");
  assert.equal(call.options.redirect, "error");
  assert.equal(b.element("iq-result").hidden, false);
  assert.match(b.element("iq-heading").textContent, /<script>Candidate tank<\/script>/);
  assert.match(b.element("iq-history").children[0].children[1].textContent, /62.4 percent/);
  assert.match(b.element("iq-context").textContent, /not verified/);
  b.element("iq-version").events.input();
  assert.equal(b.element("iq-result").hidden, true);
  assert.equal(b.element("iq-history").children.length, 0);
});

test("IQ unavailable backend shows failure without candidate or sample fallback", async () => {
  const b = await browser();
  b.state.iqError = "IQ context backend is not configured; no seed or fixture fallback";
  await b.element("iq-load").events.click();
  assert.equal(b.element("iq-result").hidden, true);
  assert.match(b.element("iq-notice").textContent, /unavailable.*not configured/);
});

test("IQ late response cannot restore after edit, window change, sign-out or session expiry", async () => {
  for (const action of ["edit", "window", "signout", "expiry"]) {
    const b = await browser();
    b.element("iq-asset").value = "tank-01"; b.element("iq-version").value = "1.0.0";
    b.state.iqPending = true;
    const pending = b.element("iq-load").events.click();
    await settle();
    if (action === "edit") b.element("iq-asset").events.input();
    if (action === "window") { b.element("window").value = "30"; b.element("window").events.change(); }
    if (action === "signout") b.element("sign-out").events.click();
    if (action === "expiry") b.state.clock += 3601000;
    b.state.iqResolve(); await pending;
    assert.equal(b.element("iq-result").hidden, true);
    assert.equal(b.element("iq-history").children.length, 0);
  }
});

test("IQ validator rejects authority expansion, foreign scope and uncited or altered history", () => {
  const workspace = iqPacket().queryPlan.workspaceId;
  assert.equal(view.validateIQ(iqPacket(), "tank-01", "1.0.0", "15", workspace).history.length, 1);
  for (const change of [
    body => { body.context.approvalVerified = true; },
    body => { body.queryPlan.workspaceId = "other"; },
    body => { body.history[0].provenance.recordId = "uncited"; body.citations = []; },
    body => { body.history[0].observedAt = "2026-11-27T00:00:00Z"; },
    body => { body.history[0].mappingStatus = "approved"; },
    body => { body.history.push(structuredClone(body.history[0])); }
  ]) {
    const body = iqPacket(); change(body);
    assert.throws(() => view.validateIQ(body, "tank-01", "1.0.0", "15", workspace));
  }
});

function draftPacket(references) {
  return {contentSha256:"a".repeat(64), draft:{
    schemaVersion:"1", utilityId:"utility-demo-001", caseId:"22222222-2222-4222-8222-222222222222",
    state:"draft", humanReview:"required", sourceAuthenticityVerified:false, perceptionFindingVerified:false,
    externalSharingAuthorized:false, delivery:"not-performed", assetRelationships:"review-required",
    utilityImpactAssessment:"not-performed",
    citations:references.map(reference => ({provenance:{service:"AzureMonitor", ...reference}, freshness:"fresh", delivery:"timely"}))
  }};
}
function impactPacket(references) {
  const packet = draftPacket(references);
  packet.draft.schemaVersion = "2";
  packet.draft.citations.forEach(c => Object.assign(c, {
    kind:"process", eventId:c.provenance.recordId, sourceAssetId:"plc-01", observedAt:new Date(now).toISOString()
  }));
  const observations = packet.draft.citations.flatMap(c => [
    {tag:"TankLevelPct", value:9, unit:"percent", demoBounds:{minimum:10, maximum:95}},
    {tag:"ClResidual", value:0.1, unit:"mg/L", demoBounds:{minimum:0.2, maximum:4}}
  ].map(values => ({...values, eventId:c.eventId, provenance:c.provenance, sourceAssetId:c.sourceAssetId,
    observedAt:c.observedAt, freshness:c.freshness, delivery:c.delivery, condition:"below-demo-bound",
    simulation:true, candidateEntityId:"tank-01", mappingStatus:"review-required"})));
  packet.draft.utilityImpactAssessment = {
    schemaVersion:"1", state:"draft", method:"deterministic-demo-bounds-v1", humanReview:"required",
    confirmedUtilityImpact:false, cyberCausation:"not-established", drinkingWaterSafety:"not-assessed", equipmentHealth:"not-assessed",
    processCoverage:"available-for-review", observations, limitations:["Fixture only; not live acceptance."],
    context:{utilityId:"utility-demo-001", version:"1.0.0", contentSha256:"b".repeat(64),
      submittedReviewState:"review-required", approvalVerified:false, sourceAuthenticityVerified:false}
  };
  return packet;
}
async function selectCase(b, count = 1) {
  b.body.records = Array.from({length:count}, (_, i) => ({
    kind:"hmi-audit", sourceKind:"HmiAudit", sourceAssetId:"hmi-01",
    observedAt:new Date(now).toISOString(), freshness:"fresh", delivery:"timely", eventId:`fixture-event-${i}`,
    payload:{actor:"fixture-private-actor", session:"fixture-private-session"},
    provenance:{workspaceId:"11111111-1111-4111-8111-111111111111", table:"TargetEvidence_CL", recordId:`fixture-event-${i}`}
  }));
  b.element("process-tab").events.click();
  await b.element("refresh").events.click();
  b.element("case-title").value = "<script>Unreviewed title</script>";
  b.element("case-summary").value = "Unreviewed analyst claim";
  b.element("case-title").events.input();
  const checkbox = b.element("case-source-rows").children[0].children[0].children[0];
  checkbox.checked = true; checkbox.events.change();
  return checkbox;
}

test("real dashboard initialization reads only cloud API and sign-out prevents stale request revival", async () => {
  const b = await browser();
  b.element("process-tab").events.click();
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
  b.element("process-tab").events.click();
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
  b.element("process-tab").events.click();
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

test("case workspace requests references only and displays a minimized unreviewed packet as text", async () => {
  const b = await browser();
  await selectCase(b);
  assert.equal(b.element("case-prepare").disabled, false);
  await b.element("case-prepare").events.click();
  const call = b.state.calls.find(c => c.path.endsWith("/case-drafts"));
  assert.equal(call.options.method, "POST");
  assert.equal(call.options.credentials, "omit");
  assert.deepEqual(Object.keys(JSON.parse(call.options.body)).sort(), ["citations", "summary", "title", "windowMinutes"]);
  assert.equal(call.options.body.includes("fixture-private-actor"), false);
  assert.equal(b.element("case-result").hidden, false);
  assert.match(b.element("case-json").textContent, /<script>Unreviewed title<\/script>/);
  assert.equal(b.element("case-json").textContent.includes("fixture-private-session"), false);
  assert.match(b.element("case-notice").textContent, /not saved, reviewed or delivered/);
  assert.equal(b.element("case-download").disabled, false);
  b.element("case-download").events.click();
  const downloaded = JSON.parse(await b.state.downloadBlob.text());
  assert.equal(downloaded.draft.state, "draft");
  assert.equal(downloaded.draft.delivery, "not-performed");
  assert.equal(b.state.revokedUrl, "blob:fixture-local-only");
  assert.match(b.element("case-notice").textContent, /not case submission/);
  b.element("case-summary").events.input();
  assert.equal(b.element("case-result").hidden, true);
  assert.equal(b.element("case-download").disabled, true);
});

test("draft response cannot revive after sign-out, expiry, selection edits or window changes", async () => {
  for (const action of ["sign-out", "expiry", "edit", "window"]) {
    const b = await browser();
    await selectCase(b);
    b.state.draftPending = true;
    const pending = b.element("case-prepare").events.click();
    await settle();
    const calls = b.state.calls.length;
    b.intervals.get(30000)();
    assert.equal(b.state.calls.length, calls, "Automatic refresh must not interrupt draft preparation");
    if (action === "sign-out") b.element("sign-out").events.click();
    else if (action === "expiry") b.state.clock += 3601000;
    else if (action === "edit") b.element("case-title").events.input();
    else { b.element("window").value = "30"; b.element("window").events.change(); await settle(); }
    b.state.draftResolve(); await pending;
    assert.equal(b.element("case-result").hidden, true);
    assert.equal(b.element("case-download").disabled, true);
    assert.equal(b.element("case-json").textContent, "");
    if (action === "sign-out" || action === "expiry") assert.equal(b.element("case-title").value, "");
  }
});

test("case selection is bounded, partial evidence cannot prepare and failed requery is explicit", async () => {
  const b = await browser();
  await selectCase(b, 101);
  for (const tr of b.element("case-source-rows").children) {
    const checkbox = tr.children[0].children[0];
    checkbox.checked = true; checkbox.events.change();
  }
  assert.match(b.element("case-selection-count").textContent, /^100 of/);
  assert.equal(b.element("case-source-rows").children[100].children[0].children[0].checked, false);
  b.state.draftError = "Selected evidence is no longer in this window";
  await b.element("case-prepare").events.click();
  assert.match(b.element("case-notice").textContent, /No draft prepared.*no longer/);
  assert.equal(b.element("case-download").disabled, true);
  b.body.sourceErrors = ["hosts"];
  await b.element("refresh").events.click();
  assert.equal(b.element("case-prepare").disabled, true);
});

test("case packet rejects changed selection, duplicate citations and unsupported approval claims", () => {
  const reference = {workspaceId:"fixture-workspace", table:"Syslog", recordId:"a".repeat(64)};
  assert.equal(view.validateDraft(draftPacket([reference]), [reference]).draft.state, "draft");
  for (const field of ["sourceAuthenticityVerified", "perceptionFindingVerified", "externalSharingAuthorized"]) {
    const packet = draftPacket([reference]); packet.draft[field] = true;
    assert.throws(() => view.validateDraft(packet, [reference]));
  }
  assert.throws(() => view.validateDraft(draftPacket([{...reference, workspaceId:"other"}]), [reference]));
  assert.throws(() => view.validateDraft(draftPacket([reference, reference]), [reference, reference]));
  const packet = draftPacket([reference]); packet.draft.citations[0].payload = {actor:"not-minimized"};
  assert.throws(() => view.validateDraft(packet, [reference]));
});

test("impact option displays candidate conditions, not approved harm, and invalidates on option changes", async () => {
  const b = await browser();
  await selectCase(b);
  b.element("case-impact").checked = true;
  b.element("case-impact").events.change();
  await b.element("case-prepare").events.click();
  const call = b.state.calls.find(c => c.path.endsWith("/case-drafts"));
  assert.equal(JSON.parse(call.options.body).includeImpact, true);
  assert.equal(b.element("impact-result").hidden, false);
  assert.match(b.element("impact-context").textContent, /review required.*approval not verified/);
  assert.match(b.element("impact-coverage").textContent, /not an equipment-health or water-safety verdict/);
  assert.equal(b.element("impact-rows").children.length, 2);
  assert.match(b.element("impact-rows").children[0].children[1].textContent, /below-demo-bound.*10-95/);
  b.element("case-download").events.click();
  const saved = JSON.parse(await b.state.downloadBlob.text());
  assert.equal(saved.draft.schemaVersion, "2");
  assert.equal(saved.draft.utilityImpactAssessment.confirmedUtilityImpact, false);
  b.element("case-impact").checked = false; b.element("case-impact").events.change();
  assert.equal(b.element("impact-result").hidden, true);
  assert.equal(b.element("impact-rows").children.length, 0);
  assert.equal(b.element("case-download").disabled, true);
});

test("impact packet rejects foreign process references, approval, invented coverage and duplicated observations", () => {
  const reference = {workspaceId:"fixture-workspace", table:"TargetEvidence_CL", recordId:"fixture-record"};
  assert.equal(view.validateDraft(impactPacket([reference]), [reference], true).draft.schemaVersion, "2");
  assert.throws(() => view.validateDraft(impactPacket([reference]), [reference], false));
  for (const mutation of ["approval", "harm", "reference", "coverage", "duplicate", "missing-mapping"]) {
    const packet = impactPacket([reference]), assessment = packet.draft.utilityImpactAssessment;
    if (mutation === "approval") assessment.context.approvalVerified = true;
    else if (mutation === "harm") assessment.confirmedUtilityImpact = true;
    else if (mutation === "reference") assessment.observations[0].provenance.workspaceId = "foreign";
    else if (mutation === "coverage") assessment.processCoverage = "historical-or-delayed-only";
    else if (mutation === "duplicate") assessment.observations[1] = assessment.observations[0];
    else assessment.observations[0].mappingStatus = "missing-mapping";
    assert.throws(() => view.validateDraft(packet, [reference], true));
  }
  const packet = impactPacket([reference]), assessment = packet.draft.utilityImpactAssessment;
  for (const c of packet.draft.citations) { c.freshness = "stale"; c.delivery = "delayed"; }
  for (const observation of assessment.observations) { observation.freshness = "stale"; observation.delivery = "delayed"; }
  assessment.processCoverage = "historical-or-delayed-only";
  assert.equal(view.validateDraft(packet, [reference], true).draft.utilityImpactAssessment.processCoverage, "historical-or-delayed-only");
});
