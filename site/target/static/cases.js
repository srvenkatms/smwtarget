"use strict";
const CasesWorkspace = (() => {
  const readable = typeof module !== "undefined" ? require("./case_readable.js") : CaseReadable;
  const utilities = ["utility-demo-001", "utility-sync"];
  const guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  const sources = ["monitoring", "native-report", "hmi-failed-signins"];
  function target(search, hash = "") {
    const query = new URLSearchParams(search), keys = [...query.keys()];
    if (hash || keys.some(key => !["utilityId", "source", "caseId"].includes(key))
        || keys.some(key => query.getAll(key).length !== 1)
        || keys.length && !utilities.includes(query.get("utilityId"))
        || (query.has("source") || query.has("caseId")) && (keys.length !== 3
          || !sources.includes(query.get("source")) || !guid.test(query.get("caseId"))
          || query.get("utilityId") !== utilities[0] && query.get("source") !== "monitoring"))
      throw new Error("Choose one admitted utility and an exact saved case source/reference.");
    return {utility: query.get("utilityId") || "", source: query.get("source") || "", id: query.get("caseId") || ""};
  }
  function plant(value, utility) {
    if (value?.schemaVersion !== "1" || value.utilityId !== utility || !Number.isSafeInteger(value.revision)
        || value.revision < 0 || !Array.isArray(value.cases) || value.cases.length > 128
        || value.caseCount !== value.cases.length || value.coverage?.completeForRetainedDocument !== true
        || value.coverage.truncated !== false || new Set(value.cases.map(item => item.id)).size !== value.cases.length
        || value.cases.some(item => !guid.test(item.id) || typeof item.issueType !== "string"
          || item.issueType.length > 131 || !["low", "medium", "high", "critical"].includes(item.severity)
          || ![item.firstObservedAt, item.lastObservedAt].every(time => Number.isFinite(Date.parse(time)))
          || typeof item.followupStatus !== "string" || item.followupStatus.length > 128
          || !["recorded", "not-recorded"].includes(item.humanReview) || item.incidentResolution !== "not-established"))
      throw new Error("Retained cases differ from the selected utility or bounded source.");
    return value.cases.map(item => ({...item, utilityId: utility, sourceKind: "monitoring",
      title: item.issueType, updatedAt: item.lastObservedAt, state: item.followupStatus}));
  }
  const key = item => item.sourceKind + "/" + item.id;
  const sourceLabel = item => item.sourceKind === "monitoring" ? "Plant monitoring"
    : item.sourceKind === "native-report" ? "Native investigation report" : "HMI sign-in investigation";
  const utc = readable.time;
  function create(document, api, panels, actions) {
    const el = name => document.getElementById("cases-" + name);
    const node = (tag, text) => { const result = document.createElement(tag); result.textContent = text; return result; };
    let epoch = 0, utility = "", records = [], assignments = [], nativeAccess = null, connected = false;
    let selected = "", fallback = null, busy = false, filter = "all", available = {plant: false, security: false};
    const note = text => { el("status").textContent = text; };
    function leave() {
      if (Object.values(panels).some(panel => panel.isBusy())) {
        note("Wait for the selected case request to finish before changing cases or utility."); return false;
      }
      if ([panels.followup, panels.advisory].some(panel => panel.hasUnsavedChanges())
          && !actions.confirmDiscard("Changing selection clears unsaved review edits or a held outcome. Continue?")) return false;
      return panels.native.prepareSelection();
    }
    function clearSelection() {
      selected = ""; fallback = null; panels.followup.clear(); panels.advisory.clear();
      el("detail").replaceChildren(); el("detail").hidden = true;
      document.getElementById("monitoring-followup").hidden = true;
      document.getElementById("advisory-panel").hidden = true;
      el("native").hidden = true;
    }
    function clear() {
      epoch++; connected = busy = false; utility = ""; records = []; nativeAccess = null; assignments = [];
      clearSelection(); panels.native.clear();
      el("list").replaceChildren(); el("count").textContent = "";
      el("plant-status").textContent = el("security-status").textContent = "";
      el("utility").replaceChildren(); el("utility").disabled = el("refresh").disabled = el("filter").disabled = true;
      el("signin").hidden = false; el("signout").hidden = true;
    }
    function render() {
      el("list").replaceChildren();
      if (el("filter").value === "both") {
        el("count").textContent = "Combined classification unavailable: these sources do not publish authoritative combined-case scope.";
        return;
      }
      const filter = el("filter").value;
      if (filter === "all" ? !available.plant && !available.security : !available[filter]) {
        el("count").textContent = "Source inventory unavailable. No case count established."; return;
      }
      const visible = records.filter(item => el("filter").value === "all"
        || (el("filter").value === "plant") === (item.sourceKind === "monitoring"));
      el("count").textContent = `${visible.length} retained source records shown.${
        available.plant && available.security ? "" : " Other source coverage is unavailable."}`;
      for (const item of visible) {
        const button = node("button", `${readable.title(item.title)} - ${readable.status(item.state)} - ${sourceLabel(item)}`);
        button.type = "button"; button.className = "secondary";
        button.setAttribute("aria-pressed", String(selected === key(item)));
        const ticket = epoch;
        button.addEventListener("click", () => { if (ticket === epoch && connected && !busy) void select(item); });
        el("list").append(button);
      }
    }
    function detail(item) {
      const view = el("detail"); view.replaceChildren(); view.hidden = false;
      const retained = records.some(record => key(record) === key(item));
      view.append(node("h2", "Selected case"));
      fallback = node("div", "");
      readable.render(document, fallback, {utilityId: utility, caseId: item.id, status: item.state,
        case: {title: item.title, firstObservedAt: item.firstObservedAt || item.activityStart,
          lastObservedAt: item.lastObservedAt || item.activityEnd}}, {
        statusLabel: item.state ? readable.status(item.state) : "Source details unavailable",
        reviewSummary: item.humanReview === "not-recorded" ? "No human review is recorded in this inventory."
          : item.humanReview === "recorded" ? "Human review is marked recorded; its exact saved decision is unavailable here."
          : "The human review decision is not provided by this inventory.",
        incidentDetails: (retained ? "Authorized selected source inventory only."
          : "Selected reference only; authorized inventory evidence is unavailable for this reference.")
          + " Detailed findings are not loaded or are unavailable; any source restriction or error is shown separately. No investigation was started.",
      });
      view.append(fallback);
      const technical = node("details", "");
      technical.append(node("summary", "Supporting source reference and timeline"),
        node("p", readable.title(item.title)), node("p", sourceLabel(item)), node("p", item.id));
      view.append(technical);
      if (item.state) technical.append(node("p", "Recorded status: " + readable.status(item.state)));
      if (item.updatedAt) technical.append(node("p", "Source updated: " + utc(item.updatedAt)));
      technical.append(node("p", "Source provenance is not case classification. Processing or human review does not establish resolution."));
      if (item.waitingOn?.length) {
        technical.append(node("h3", "What needs attention"));
        for (const text of item.waitingOn) technical.append(node("p", readable.prose(text)));
      }
      if (item.stages?.length || item.timeline?.length) {
        const history = node("details", ""); history.append(node("summary", "Saved findings and timeline"));
        for (const stage of item.stages || [])
          history.append(node("p", `${stage.label}: ${readable.status(stage.status)}. ${readable.prose(stage.summary || stage.outcome)}`));
        for (const event of item.timeline || [])
          history.append(node("p", `${event.at ? utc(event.at) : "Time not recorded"} - ${readable.prose(event.label)}: ${readable.prose(event.detail)}`));
        technical.append(history);
      }
      view.focus();
    }
    async function select(item) {
      if (!connected || busy || item.utilityId !== utility || !leave()) return;
      clearSelection(); selected = key(item); detail(item); render();
      actions.navigate({utility, source: item.sourceKind, id: item.id});
      const permissions = assignments.find(item => item.utilityId === utility)?.permissions || [];
      if (item.sourceKind === "monitoring") {
        if (utility === "utility-sync") {
          document.getElementById("advisory-panel").hidden = false;
          await panels.advisory.load(item.id, permissions, item);
        } else {
          document.getElementById("monitoring-followup").hidden = false;
          panels.followup.connect(utility, permissions, item.id, item);
          if (!permissions.includes("view"))
            note("Saved follow-up unavailable: configuration-view permission is separate from case inventory access.");
          else await panels.followup.load();
        }
      } else {
        el("native").hidden = false;
        if (!panels.native.openCase(item.sourceKind, item.id))
          note("Saved investigation unavailable for this source or assignment.");
      }
    }
    async function load(requested = null) {
      if (!connected || !leave()) return;
      const next = el("utility").value;
      if (!requested) actions.navigate({utility: next, source: "", id: ""});
      epoch++; const ticket = epoch;
      utility = next; records = []; available = {plant: false, security: false};
      clearSelection(); panels.native.clear();
      if (utility) {
        const base = utility === "utility-sync" ? "/utilities/utility-sync/" : "/";
        for (const link of document.querySelectorAll(".primary-nav a")) {
          const page = link.getAttribute("data-primary-page");
          if (["dashboard", "evidence"].includes(page)) link.href = base + (page === "dashboard" ? "#dashboard" : "#signals");
          else if (page === "cases") link.href = "/cases/?utilityId=" + utility;
          else if (link.getAttribute("href")?.startsWith("/administration/simulation"))
            link.href = "/administration/simulation?utilityId=" + utility;
        }
      }
      el("list").replaceChildren(); el("count").textContent = ""; busy = !!utility;
      el("refresh").disabled = el("filter").disabled = true;
      for (const kind of ["plant", "security"]) el(kind + "-status").textContent = utility ? "Reading " + kind + " source..." : "";
      if (!utility) { note("Choose a utility to read its saved cases."); return; }
      note("Reading saved sources. No investigation or action is started.");
      const requests = [
        api(`/api/utilities/${utility}/monitoring-cases`).then(value => plant(value, utility)),
        utility !== "utility-demo-001" ? Promise.reject(new Error("Security source is not available for this utility."))
          : !nativeAccess ? Promise.reject(new Error("Separate investigation-view permission is unavailable."))
          : api(`/cyber-review/api/utilities/${utility}/investigations`).then(value => InvestigationsPanel.validate(value).cases),
      ];
      const results = await Promise.allSettled(requests);
      if (ticket !== epoch || !connected) return;
      results.forEach((result, index) => {
        const kind = index ? "security" : "plant";
        if (result.status === "fulfilled") {
          available[kind] = true;
          records.push(...result.value);
          el(kind + "-status").textContent = `${kind === "plant" ? "Plant monitoring" : "Security investigation"} source: ${result.value.length} retained records.`;
        } else el(kind + "-status").textContent = `${kind} source unavailable: ${result.reason.message}`;
      });
      if (utility === "utility-demo-001" && nativeAccess) await panels.native.connect(nativeAccess);
      if (ticket !== epoch || !connected) return;
      records.sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt) || key(a).localeCompare(key(b)));
      busy = false; el("refresh").disabled = el("filter").disabled = false;
      render(); note("Choose a saved case to read its evidence and permitted next steps.");
      if (requested?.id) {
        const item = records.find(item => key(item) === requested.source + "/" + requested.id)
          || {utilityId: utility, sourceKind: requested.source, id: requested.id};
        await select(item);
      }
    }
    function connect(grants, investigationAccess, configurationAssignments, requested) {
      clear();
      assignments = configurationAssignments;
      nativeAccess = investigationAccess;
      const scopes = new Set([...grants, ...assignments.map(item => item.utilityId),
        ...(nativeAccess ? ["utility-demo-001"] : [])].filter(value => utilities.includes(value)));
      const blank = node("option", "Choose a utility"); blank.value = "";
      el("utility").replaceChildren(blank, ...[...scopes].map(value => {
        const option = node("option", value); option.value = value; return option;
      }));
      connected = true; el("utility").disabled = false; filter = el("filter").value = "all";
      el("signin").hidden = true; el("signout").hidden = false;
      if (!scopes.size) {
        el("utility").disabled = true;
        note("No admitted case utility is assigned in the available sources."); return;
      }
      if (requested.utility && !scopes.has(requested.utility)) {
        note("This utility is not assigned in the available sources. No other utility was selected."); return;
      }
      el("utility").value = requested.utility;
      return load(requested);
    }
    el("utility").addEventListener("change", () => {
      if (!leave()) { el("utility").value = utility; return; }
      actions.navigate({utility: el("utility").value, source: "", id: ""});
      void load();
    });
    el("refresh").addEventListener("click", () => { void load(); });
    el("filter").addEventListener("change", () => {
      if (!leave()) { el("filter").value = filter; return; }
      filter = el("filter").value;
      actions.navigate({utility, source: "", id: ""});
      clearSelection(); render();
    });
    clear();
    return {clear, connect, briefingAvailable: (scope, source, id, available) => {
      if (scope === utility && selected === source + "/" + id && fallback) fallback.hidden = !!available;
    }, sourceSelected: (source, id) => {
      if (!connected || utility !== "utility-demo-001" || !sources.includes(source) || !guid.test(id)) return;
      const item = records.find(item => key(item) === source + "/" + id)
        || {utilityId: utility, sourceKind: source, id};
      selected = key(item); detail(item); render();
      actions.navigate({utility, source, id});
    }};
  }
  return {create, target, plant};
})();
if (typeof module !== "undefined") module.exports = CasesWorkspace;
if (typeof document !== "undefined") (async () => {
  const el = name => document.getElementById("cases-" + name);
  const note = text => { el("status").textContent = text; };
  async function api(path, body, signal = AbortSignal.timeout(30000)) {
    const response = await fetch(path, WaterGuardSession.options({cache: "no-store", redirect: "error", signal,
      ...(body ? {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)} : {})}));
    const value = await response.json();
    if (!response.ok) throw Object.assign(new Error(value.error || `Private portal HTTP ${response.status}`), {status: response.status});
    return value;
  }
  let bootEpoch = 0, expiration = null;
  let workspace;
  const briefingChanged = (...args) => workspace?.briefingAvailable(...args);
  const native = CyberReviewPanel.create(document, api, {externalInventory: true, globalSession: true,
    onBriefing: briefingChanged,
    signIn: WaterGuardSession.signIn, signOut: WaterGuardSession.signOut, confirmDiscard: text => window.confirm(text),
    onCaseSelected: (source, id) => workspace.sourceSelected(source, id)});
  const panels = {native, followup: MonitoringFollowup.create(document, api, "/administration", briefingChanged),
    advisory: AdvisoryReview.create(document, api, briefingChanged)};
  workspace = CasesWorkspace.create(document, api, panels, {
    confirmDiscard: text => window.confirm(text),
    navigate: item => {
      const query = new URLSearchParams();
      if (item.utility) query.set("utilityId", item.utility);
      if (item.source) { query.set("source", item.source); query.set("caseId", item.id); }
      history.replaceState(null, "", "/cases/" + (query.size ? "?" + query : ""));
    },
  });
  el("signin").addEventListener("click", WaterGuardSession.signIn);
  el("signout").addEventListener("click", async () => {
    if (Object.values(panels).some(panel => panel.hasUnsavedChanges())
        && !window.confirm("Discard unsaved case edits and sign out?")) return;
    try { await WaterGuardSession.signOut(); workspace.clear(); }
    catch (error) { note(error.message); }
  });
  window.addEventListener("beforeunload", event => {
    if (Object.values(panels).some(panel => panel.isBusy() || panel.hasUnsavedChanges())) {
      event.preventDefault(); event.returnValue = "";
    }
  });
  for (const name of ["waterguard-signed-out", "waterguard-session-unavailable"])
    window.addEventListener(name, () => {
      bootEpoch++; clearTimeout(expiration); workspace.clear();
      note("Session unavailable. Sign in to read authorized cases.");
    });
  try {
    const ticket = bootEpoch;
    const requested = CasesWorkspace.target(window.location.search, window.location.hash);
    const config = await api("/portal-config");
    if (ticket !== bootEpoch) return;
    if (config.authMode !== "server-session") throw new Error("This workspace requires the configured shared WaterGuard sign-in.");
    el("signin").disabled = false;
    const session = await WaterGuardSession.connect();
    if (ticket !== bootEpoch) return;
    if (!session) { note("Sign in to read assigned cases. Each source checks its own permissions."); return; }
    expiration = setTimeout(() => {
      bootEpoch++; workspace.clear();
      note("Session expired. Sign in and read saved state; action outcomes are not assumed.");
    }, Math.max(0, session.expiresAt - Date.now()));
    const results = await Promise.allSettled([
      api("/api/utilities"), api("/cyber-review/api/access"), api("/administration/api/configuration/utilities"),
    ]);
    if (ticket !== bootEpoch) return;
    const reader = results[0].status === "fulfilled" ? results[0].value.utilities : [];
    const access = results[1].status === "fulfilled" ? results[1].value : null;
    const assignments = results[2].status === "fulfilled" ? results[2].value.utilities : [];
    if (!Array.isArray(reader) || reader.length > 32 || reader.some(item => !["utility-demo-001", "utility-sync"].includes(item.utilityId))
        || access && (access.utilityId !== "utility-demo-001" || !Array.isArray(access.permissions) || !access.permissions.includes("view"))
        || !Array.isArray(assignments) || assignments.length > 32
        || assignments.some(item => typeof item.utilityId !== "string" || !Array.isArray(item.permissions)))
      throw new Error("Utility assignments differ from the admitted source contracts.");
    await workspace.connect(reader.map(item => item.utilityId), access, assignments, requested);
    if (!reader.length && !access && !assignments.length)
      note("Case assignments unavailable: " + results.filter(item => item.status === "rejected").map(item => item.reason.message).join("; "));
  } catch (error) { workspace.clear(); el("signin").disabled = false; note(error.message); }
})();
