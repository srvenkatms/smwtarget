"use strict";
const UtilityAdministration = (() => {
  class Selection {
    constructor() { this.utility = ""; this.generation = 0; }
    select(utility) { this.utility = utility; this.generation += 1; return this.ticket(); }
    ticket() { return {utility: this.utility, generation: this.generation}; }
    accepts(ticket) { return ticket.utility === this.utility && ticket.generation === this.generation; }
  }
  function validateResult(value, utility, publicationScope = "local-development") {
    if (!value || value.utilityId !== utility || value.draft?.utilityId !== utility
        || !Number.isSafeInteger(value.revision) || value.revision < 1
        || value.publicationScope !== publicationScope || value.runtimeActivation !== "not-connected"
        || !Array.isArray(value.history) || !Array.isArray(value.audit)
        || typeof value.approved !== "boolean"
        || value.published && value.published.utilityId !== utility)
      throw new Error("Configuration response differs from the selected scope.");
    return value;
  }
  function initial(utility) {
    return {schemaVersion: "1", utilityId: utility, displayName: utility, simulation: true, contextVersion: "1.0.0",
      assets: [], relationships: [], playbooks: [],
      monitoring: {enabled: false, intervalSeconds: 60, trendMinutes: 15, freshnessSeconds: 300, maintenanceNote: ""},
      notifications: {channel: "email", recipients: [], acknowledgementMinutes: 15}};
  }
  function validateDraft(value, utility) {
    const keys = object => object && Object.keys(object).sort().join(",");
    if (!value || value.schemaVersion !== "1" || value.utilityId !== utility || value.simulation !== true
        || keys(value) !== "assets,contextVersion,displayName,monitoring,notifications,playbooks,relationships,schemaVersion,simulation,utilityId"
        || typeof value.displayName !== "string" || typeof value.contextVersion !== "string"
        || !Array.isArray(value.assets) || !Array.isArray(value.relationships) || !Array.isArray(value.playbooks)
        || keys(value.monitoring) !== "enabled,freshnessSeconds,intervalSeconds,maintenanceNote,trendMinutes"
        || typeof value.monitoring.enabled !== "boolean"
        || !["intervalSeconds", "trendMinutes", "freshnessSeconds"].every(key => Number.isInteger(value.monitoring[key]))
        || typeof value.monitoring.maintenanceNote !== "string"
        || keys(value.notifications) !== "acknowledgementMinutes,channel,recipients"
        || value.notifications.channel !== "email" || !Array.isArray(value.notifications.recipients)
        || !value.notifications.recipients.every(item => typeof item === "string")
        || !Number.isInteger(value.notifications.acknowledgementMinutes))
      throw new Error("Invalid configuration editor document; server validation is also required.");
    return value;
  }
  return {Selection, validateResult, validateDraft, initial};
})();
if (typeof module !== "undefined") module.exports = UtilityAdministration;
if (typeof document !== "undefined") (() => {
  const el = id => document.getElementById(id);
  const basePath = document.body?.dataset.adminBase || "";
  const selection = new UtilityAdministration.Selection();
  let config, token = "", expiry = 0, assignments = [], current = null, dirty = false, busy = false, loaded = false;
  let selectedController;
  const note = message => { el("status").textContent = message; };
  const permissions = () => assignments.find(item => item.utilityId === selection.utility)?.permissions || [];
  function buttons() {
    const allowed = permissions(), editing = token && loaded && allowed.includes("edit") && !busy;
    el("editor").disabled = !editing;
    el("reload").disabled = !token || !selection.utility || busy;
    el("approve").disabled = !current || dirty || busy || !config?.actions?.includes("approve") || !allowed.includes("approve") || current.approved;
    el("publish").disabled = !current || dirty || busy || !config?.actions?.includes("publish") || !allowed.includes("publish") || !current.approved;
    el("restore").disabled = !current || busy || !config?.actions?.includes("restore") || !allowed.includes("edit") || !current.history.length;
    el("history-version").disabled = !current || busy || !current.history.length;
  }
  function clearFields() {
    current = null; dirty = false; loaded = false;
    el("configuration").reset();
    el("version").textContent = "No configuration loaded.";
    el("history").textContent = "No history loaded.";
    el("history-version").replaceChildren();
    buttons();
  }
  function clearSession() {
    token = ""; expiry = 0; assignments = [];
    selection.select(""); selectedController?.abort(); clearFields();
    el("utility").replaceChildren(); el("utility").disabled = true;
    el("sign-in").hidden = false; el("sign-out").hidden = true;
  }
  function populate(value) {
    UtilityAdministration.validateDraft(value, selection.utility);
    el("display-name").value = value.displayName;
    el("context-version").value = value.contextVersion;
    el("enabled").checked = value.monitoring.enabled;
    el("interval").value = value.monitoring.intervalSeconds;
    el("trend").value = value.monitoring.trendMinutes;
    el("freshness").value = value.monitoring.freshnessSeconds;
    el("maintenance").value = value.monitoring.maintenanceNote;
    for (const key of ["assets", "relationships", "playbooks"])
      el(key).value = JSON.stringify(value[key], null, 2);
    el("recipients").value = value.notifications.recipients.join("\n");
    el("acknowledgement").value = value.notifications.acknowledgementMinutes;
  }
  function formValue() {
    return {schemaVersion: "1", utilityId: selection.utility, displayName: el("display-name").value,
      simulation: true, contextVersion: el("context-version").value,
      assets: JSON.parse(el("assets").value), relationships: JSON.parse(el("relationships").value),
      playbooks: JSON.parse(el("playbooks").value),
      monitoring: {enabled: el("enabled").checked, intervalSeconds: Number(el("interval").value),
        trendMinutes: Number(el("trend").value), freshnessSeconds: Number(el("freshness").value),
        maintenanceNote: el("maintenance").value},
      notifications: {channel: "email", recipients: el("recipients").value.split(/\r?\n/).map(x => x.trim()).filter(Boolean),
        acknowledgementMinutes: Number(el("acknowledgement").value)}};
  }
  function render(value) {
    current = UtilityAdministration.validateResult(value, selection.utility, config.publicationScope); dirty = false;
    populate(value.draft);
    loaded = true;
    el("version").textContent = `${value.utilityId} / revision ${value.revision} / ${value.publicationScope} / ${value.approved ? "approved draft" : "review required"} / published version ${value.publishedVersion ?? "none"} / runtime NOT CONNECTED`;
    el("history").textContent = JSON.stringify({versions: value.history, audit: value.audit}, null, 2);
    el("history-version").replaceChildren(...value.history.map(item => {
      const option = document.createElement("option"); option.value = item.version;
      option.textContent = `Version ${item.version} - ${item.recorded_at}`; return option;
    }));
    buttons();
  }
  async function api(path, body, signal) {
    if (!token || Date.now() >= expiry) { clearSession(); throw new Error("Session expired. Sign in again."); }
    const response = await fetch(path, {method: body ? "POST" : "GET",
      headers: {Authorization: `Bearer ${token}`, ...(body ? {"Content-Type": "application/json"} : {})},
      body: body ? JSON.stringify(body) : undefined, credentials: "omit", cache: "no-store",
      redirect: "error", signal: signal || AbortSignal.timeout(20000)});
    if (response.status === 401) { clearSession(); throw new Error("Authentication rejected. Sign in again."); }
    if (Date.now() >= expiry) { clearSession(); throw new Error("Session expired during request."); }
    const value = await response.json();
    if (!response.ok) {
      const error = new Error(value.error || `Request failed (${response.status}).`);
      error.status = response.status; throw error;
    }
    return value;
  }
  const path = utility => `${basePath}/api/configuration/utilities/${encodeURIComponent(utility)}`;
  async function load() {
    const ticket = selection.select(el("utility").value);
    selectedController?.abort(); selectedController = new AbortController();
    clearFields();
    if (!ticket.utility) return;
    note(`Loading ${ticket.utility}...`);
    try {
      const value = await api(path(ticket.utility), undefined,
        AbortSignal.any([selectedController.signal, AbortSignal.timeout(20000)]));
      if (!selection.accepts(ticket)) return;
      render(value); note(`Loaded saved configuration (${config.publicationScope}); monitoring is not activated.`);
    } catch (error) {
      if (!selection.accepts(ticket)) return;
      if (error.status === 404) {
        populate(UtilityAdministration.initial(ticket.utility));
        loaded = true; buttons();
        note(`Assigned utility has no draft. Edit and save to register it (${config.publicationScope}).`);
      } else {
        clearFields();
        note(error.message);
        // A failed read must never become an apparent new-utility draft.
        el("editor").disabled = true;
      }
    }
  }
  async function mutate(action, configuration) {
    if (busy) return;
    const ticket = selection.ticket();
    busy = true; buttons(); el("utility").disabled = true;
    try {
      const body = {expectedRevision: current?.revision || 0};
      if (configuration) body.configuration = configuration;
      const value = await api(`${path(ticket.utility)}/${action}`, body);
      if (!selection.accepts(ticket)) return;
      render(value); note(`${action} completed for ${ticket.utility}; no runtime activation.`);
    } catch (error) {
      if (selection.accepts(ticket)) {
        dirty = true;
        note(`${error.message} Reload and verify the saved state before retrying; no automatic retry.`);
      }
    } finally { busy = false; el("utility").disabled = !token; buttons(); }
  }
  const base64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  async function signIn() {
    try {
      if (!config || !window.isSecureContext) throw new Error("Secure configuration unavailable.");
      const verifier = base64(crypto.getRandomValues(new Uint8Array(32)));
      const state = base64(crypto.getRandomValues(new Uint8Array(32)));
      const challenge = base64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
      sessionStorage.setItem("target-admin-pkce", JSON.stringify({verifier, state, createdAt: Date.now()}));
      const query = new URLSearchParams({client_id: config.clientId, response_type: "code",
        redirect_uri: config.redirectUri, response_mode: "query", scope: config.scope,
        code_challenge: challenge, code_challenge_method: "S256", state});
      window.location.assign(`https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/authorize?${query}`);
    } catch (error) { note(error.message); }
  }
  async function initialize() {
    const callback = new URLSearchParams(window.location.search);
    if (window.location.search) history.replaceState(null, "", window.location.pathname);
    try {
      const result = await fetch(`${basePath}/admin-config`, {cache: "no-store", credentials: "omit", redirect: "error",
        signal: AbortSignal.timeout(20000)});
      if (!result.ok) throw new Error("Administration configuration unavailable.");
      config = await result.json();
      if (config.tenantId !== "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf"
          || config.origin !== window.location.origin || config.runtimeActivation !== "not-connected"
          || !["local-development", "cloud-draft"].includes(config.publicationScope)
          || config.basePath !== basePath || config.redirectUri !== config.origin + basePath + "/"
          || !/^[a-f0-9-]{36}$/.test(config.clientId)
          || !/^api:\/\/[a-f0-9-]{36}\/Configuration\.Manage$/.test(config.scope))
        throw new Error("Unexpected administration scope/origin.");
      el("sign-in").disabled = false;
      if (callback.has("error")) throw new Error("Entra sign-in did not complete.");
      if (!callback.has("code")) { note("Sign in with an explicitly assigned configuration administrator."); return; }
      const raw = sessionStorage.getItem("target-admin-pkce"); sessionStorage.removeItem("target-admin-pkce");
      const pending = raw ? JSON.parse(raw) : null, age = Date.now() - pending?.createdAt;
      if (!pending || pending.state !== callback.get("state") || !Number.isFinite(age) || age < 0 || age > 600000)
        throw new Error("Expired or mismatched sign-in transaction.");
      const exchanged = await fetch(`https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/token`,
        {method: "POST", credentials: "omit", redirect: "error", signal: AbortSignal.timeout(20000),
          headers: {"Content-Type": "application/x-www-form-urlencoded"},
          body: new URLSearchParams({client_id: config.clientId, grant_type: "authorization_code",
            code: callback.get("code"), redirect_uri: config.redirectUri, scope: config.scope, code_verifier: pending.verifier})});
      if (!exchanged.ok) throw new Error("Token exchange failed; configuration scope/role consent is not assumed.");
      const access = await exchanged.json();
      if (typeof access.access_token !== "string" || access.token_type !== "Bearer"
          || !Number.isFinite(access.expires_in) || access.expires_in <= 0)
        throw new Error("Invalid token exchange response.");
      token = access.access_token; expiry = Date.now() + Math.min(access.expires_in, 3600) * 1000;
      const body = await api(`${basePath}/api/configuration/utilities`);
      if (!Array.isArray(body.utilities) || body.utilities.some(item => !/^[a-z][a-z0-9-]{1,63}$/.test(item.utilityId)
          || !Array.isArray(item.permissions))) throw new Error("Invalid utility assignments.");
      assignments = body.utilities;
      el("utility").replaceChildren(...assignments.map(item => {
        const option = document.createElement("option"); option.value = item.utilityId;
        option.textContent = item.utilityId; return option;
      }));
      el("utility").disabled = false; el("sign-in").hidden = true; el("sign-out").hidden = false;
      await load();
    } catch (error) { clearSession(); note(error.message); }
  }
  el("sign-in").addEventListener("click", signIn);
  el("sign-out").addEventListener("click", () => { clearSession(); note("Local session cleared; other Microsoft sessions unchanged."); });
  el("utility").addEventListener("change", load);
  el("reload").addEventListener("click", load);
  el("configuration").addEventListener("input", () => { dirty = true; buttons(); });
  el("configuration").addEventListener("submit", event => {
    event.preventDefault();
    try { mutate(current ? "save" : "create", formValue()); } catch (error) { note(error.message); }
  });
  el("approve").addEventListener("click", () => mutate("approve"));
  el("publish").addEventListener("click", () => mutate("publish"));
  el("restore").addEventListener("click", async () => {
    const ticket = selection.ticket();
    try {
      const value = await api(`${path(ticket.utility)}/versions/${encodeURIComponent(el("history-version").value)}`);
      if (!selection.accepts(ticket)) return;
      if (value.utilityId !== ticket.utility || value.configuration?.utilityId !== ticket.utility)
        throw new Error("Restored configuration differs from selected utility.");
      await mutate("restore", value.configuration);
    } catch (error) { if (selection.accepts(ticket)) note(error.message); }
  });
  el("import").addEventListener("click", () => el("import-file").click());
  el("import-file").addEventListener("change", async () => {
    const ticket = selection.ticket(), file = el("import-file").files[0];
    try {
      if (!file || file.size > 65536) throw new Error("Select a JSON configuration up to 64 KiB.");
      const value = JSON.parse(await file.text());
      if (!selection.accepts(ticket)) return;
      populate(value); dirty = true; buttons();
      note("Imported into editor only. Save and review required; no active version changed.");
    } catch (error) { if (selection.accepts(ticket)) note(error.message); }
    finally { el("import-file").value = ""; }
  });
  el("export").addEventListener("click", () => {
    try {
      const url = URL.createObjectURL(new Blob([JSON.stringify(formValue())], {type: "application/json"}));
      const link = document.createElement("a"); link.href = url; link.download = `${selection.utility}-draft.json`;
      link.click(); URL.revokeObjectURL(url);
    } catch (error) { note(error.message); }
  });
  initialize();
})();
