"use strict";
const EvidenceView = (() => {
  function processState(snapshot, now = Date.now()) {
    const record = snapshot && snapshot.process;
    if (!record) return {state: "unavailable", animate: false, payload: null};
    const age = (now - Date.parse(record.observedAt)) / 1000;
    const fresh = Number.isFinite(age) && age >= -60 && age <= 300;
    const health = snapshot.health.find(h => h.kind === "process");
    const failed = health && ["unavailable", "collection-error"].includes(health.status);
    const state = failed ? health.status : !fresh ? "stale" : record.delivery === "delayed" ? "delayed" : "fresh";
    return {state, animate: state === "fresh" && record.payload.PumpState === 1,
            payload: record.payload, observedAt: record.observedAt};
  }
  function validate(body) {
    if (!body || body.schemaVersion !== "1" || body.utilityId !== "utility-demo-001"
        || !Array.isArray(body.records) || body.records.length > 1000
        || !Array.isArray(body.health) || !Array.isArray(body.coverage)
        || !Array.isArray(body.sourceErrors)) throw new Error("Unexpected scoped evidence response");
    return body;
  }
  function healthState(feed, now = Date.now()) {
    if (feed.status !== "fresh") return feed.status;
    const age = (now - Date.parse(feed.lastObservedAt)) / 1000;
    return Number.isFinite(age) && age >= -60 && age <= (feed.kind === "heartbeat" ? 900 : 300) ? "fresh" : "stale";
  }
  function referenceKey(reference) {
    return JSON.stringify([reference.workspaceId, reference.table, reference.recordId]);
  }
  function validateImpact(assessment, citations) {
    const context = assessment && assessment.context;
    const process = new Map(citations.filter(c => c.kind === "process").map(c => [referenceKey(c.provenance), c]));
    if (!assessment || assessment.schemaVersion !== "1" || assessment.state !== "draft"
        || assessment.method !== "deterministic-demo-bounds-v1" || assessment.humanReview !== "required"
        || assessment.confirmedUtilityImpact !== false || assessment.cyberCausation !== "not-established"
        || assessment.drinkingWaterSafety !== "not-assessed" || assessment.equipmentHealth !== "not-assessed"
        || !context || context.utilityId !== "utility-demo-001" || context.submittedReviewState !== "review-required"
        || context.approvalVerified !== false || context.sourceAuthenticityVerified !== false
        || !/^\d+\.\d+\.\d+$/.test(context.version) || !/^[a-f0-9]{64}$/.test(context.contentSha256)
        || !["available-for-review", "historical-or-delayed-only", "no-process-evidence"].includes(assessment.processCoverage)
        || !Array.isArray(assessment.observations) || assessment.observations.length !== process.size * 2
        || !Array.isArray(assessment.limitations) || !assessment.limitations.every(item => typeof item === "string"))
      throw new Error("Unexpected or approved impact assessment response");
    const seen = new Set();
    for (const item of assessment.observations) {
      const citation = process.get(referenceKey(item.provenance));
      const key = JSON.stringify([referenceKey(item.provenance), item.tag]);
      if (!citation || seen.has(key) || item.eventId !== citation.eventId || item.sourceAssetId !== citation.sourceAssetId
          || item.observedAt !== citation.observedAt || item.freshness !== citation.freshness || item.delivery !== citation.delivery
          || !["TankLevelPct", "ClResidual"].includes(item.tag) || !Number.isFinite(item.value)
          || !Number.isFinite(item.demoBounds?.minimum) || !Number.isFinite(item.demoBounds?.maximum)
          || item.demoBounds.minimum > item.demoBounds.maximum
          || item.unit !== (item.tag === "TankLevelPct" ? "percent" : "mg/L") || item.simulation !== true
          || !["below-demo-bound", "within-demo-bounds", "above-demo-bound"].includes(item.condition)
          || !["review-required", "missing-mapping", "outside-context-validity"].includes(item.mappingStatus)
          || (item.mappingStatus === "review-required" ? typeof item.candidateEntityId !== "string" : item.candidateEntityId !== null))
        throw new Error("Impact observation is outside cited process evidence");
      seen.add(key);
    }
    const coverage = assessment.observations.some(item => item.freshness === "fresh" && item.delivery === "timely")
      ? "available-for-review" : assessment.observations.length ? "historical-or-delayed-only" : "no-process-evidence";
    if (assessment.processCoverage !== coverage) throw new Error("Impact coverage contradicts cited observations");
    return assessment;
  }
  function validateDraft(packet, references, includeImpact = false) {
    const draft = packet && packet.draft;
    const expected = new Set(references.map(referenceKey));
    if (!draft || typeof packet.contentSha256 !== "string" || !/^[a-f0-9]{64}$/.test(packet.contentSha256)
        || draft.schemaVersion !== (includeImpact ? "2" : "1") || draft.utilityId !== "utility-demo-001"
        || draft.state !== "draft" || draft.humanReview !== "required"
        || draft.sourceAuthenticityVerified !== false || draft.perceptionFindingVerified !== false
        || draft.externalSharingAuthorized !== false || draft.delivery !== "not-performed"
        || draft.assetRelationships !== "review-required"
        || !includeImpact && draft.utilityImpactAssessment !== "not-performed"
        || !Array.isArray(draft.citations) || !draft.citations.length
        || draft.citations.length > 100 || draft.citations.length !== expected.size
        || expected.size !== references.length
        || new Set(draft.citations.map(c => referenceKey(c.provenance))).size !== expected.size
        || draft.citations.some(c => !expected.has(referenceKey(c.provenance)) || "payload" in c))
      throw new Error("Unexpected or out-of-selection case draft response");
    if (includeImpact) validateImpact(draft.utilityImpactAssessment, draft.citations);
    return packet;
  }
  return {processState, validate, healthState, referenceKey, validateDraft, validateImpact};
})();
if (typeof module !== "undefined") module.exports = EvidenceView;

if (typeof document !== "undefined") {
  const el = id => document.getElementById(id);
  let config, accessToken = null, tokenExpires = 0, snapshot = null, inFlight = false, generation = 0;
  let selected = new Map(), draftPacket = null, caseRevision = 0, caseInFlight = false;
  const note = text => { el("notice").textContent = text; };
  function clear() {
    generation++;
    accessToken = null; tokenExpires = 0; snapshot = null;
    el("sign-in").hidden = false; el("sign-out").hidden = true; el("refresh").disabled = true;
    el("activity-rows").replaceChildren(); el("health-rows").replaceChildren(); el("coverage").replaceChildren();
    el("record-count").textContent = "No authorized query.";
    selected.clear(); clearDraft(); el("case-source-rows").replaceChildren();
    el("case-title").value = ""; el("case-summary").value = ""; syncCaseButtons();
    el("case-impact").checked = false;
    renderProcess();
  }
  function clearDraft() {
    caseRevision++; draftPacket = null;
    el("case-result").hidden = true; el("case-json").textContent = ""; el("case-hash").textContent = "";
    el("case-download").disabled = true;
    el("impact-result").hidden = true; el("impact-rows").replaceChildren();
    el("impact-context").textContent = ""; el("impact-coverage").textContent = ""; el("impact-limitations").textContent = "";
    el("case-notice").textContent = "No draft prepared. Human review and source verification remain required.";
  }
  function renderImpact(assessment) {
    if (!assessment || typeof assessment !== "object") return;
    el("impact-result").hidden = false;
    el("impact-context").textContent = `Candidate context ${assessment.context.version} / review required / SHA-256 ${assessment.context.contentSha256} / approval not verified`;
    el("impact-coverage").textContent = `Process coverage: ${assessment.processCoverage}. Within demo bounds is not an equipment-health or water-safety verdict.`;
    el("impact-rows").replaceChildren(...assessment.observations.map(item => row([
      `${item.tag}: ${item.value} ${item.unit} / observed ${item.observedAt}`,
      `${item.condition} / demo bounds ${item.demoBounds.minimum}-${item.demoBounds.maximum}`,
      `${item.candidateEntityId || "--"} / ${item.mappingStatus}`,
      `${item.freshness} / ${item.delivery}`, `${item.provenance.table} / ${item.provenance.recordId}`
    ])));
    el("impact-limitations").textContent = assessment.limitations.join(" ");
  }
  function syncCaseButtons() {
    el("case-selection-count").textContent = `${selected.size} of at most 100 source references selected.`;
    el("case-prepare").disabled = !accessToken || Date.now() >= tokenExpires || !snapshot
      || snapshot.sourceErrors.length > 0 || inFlight || caseInFlight || !selected.size
      || !el("case-title").value.trim() || !el("case-summary").value.trim();
    el("case-download").disabled = !draftPacket || !accessToken || Date.now() >= tokenExpires;
  }
  function renderCaseSources() {
    clearDraft();
    const records = snapshot ? snapshot.records : [];
    const available = new Set(records.map(r => EvidenceView.referenceKey(r.provenance)));
    selected = new Map([...selected].filter(([key]) => available.has(key)));
    el("case-source-rows").replaceChildren(...records.map(record => {
      const reference = Object.fromEntries(["workspaceId", "table", "recordId"].map(name => [name, record.provenance[name]]));
      const key = EvidenceView.referenceKey(reference);
      const tr = row(["", record.observedAt, `${record.sourceAssetId} / ${record.kind}`,
        `${reference.table} / ${reference.recordId}`, `${record.freshness} / ${record.delivery}`]);
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox"; checkbox.checked = selected.has(key);
      checkbox.disabled = !accessToken || snapshot.sourceErrors.length > 0;
      checkbox.setAttribute("aria-label", `Select ${record.kind} evidence ${record.eventId}`);
      checkbox.addEventListener("change", () => {
        if (checkbox.checked && selected.size >= 100 && !selected.has(key)) {
          checkbox.checked = false;
          el("case-notice").textContent = "Select at most 100 source references.";
          return;
        }
        if (checkbox.checked) selected.set(key, reference); else selected.delete(key);
        clearDraft(); syncCaseButtons();
      });
      tr.children[0].append(checkbox);
      return tr;
    }));
    syncCaseButtons();
  }
  async function prepareCase() {
    syncCaseButtons();
    if (el("case-prepare").disabled) return;
    const revision = caseRevision, admittedGeneration = generation;
    const references = [...selected.values()];
    const includeImpact = el("case-impact").checked;
    caseInFlight = true; syncCaseButtons();
    try {
      const response = await fetch("/api/utilities/utility-demo-001/case-drafts", {
        method: "POST", headers: {Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json"},
        body: JSON.stringify({windowMinutes: el("window").value, title: el("case-title").value,
          summary: el("case-summary").value, citations: references, ...(includeImpact ? {includeImpact:true} : {})}),
        cache: "no-store", credentials: "omit", redirect: "error", signal: AbortSignal.timeout(95000)
      });
      if (generation !== admittedGeneration || !accessToken || revision !== caseRevision) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during draft preparation. Sign in again."); return; }
      if (response.status === 401 || response.status === 403) {
        clear(); note("Case preparation authorization rejected. Sign in with an assigned Target account."); return;
      }
      const packet = await response.json();
      if (generation !== admittedGeneration || !accessToken || revision !== caseRevision) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during draft preparation. Sign in again."); return; }
      if (!response.ok) throw new Error(packet.error || `Draft preparation unavailable (HTTP ${response.status}).`);
      draftPacket = EvidenceView.validateDraft(packet, references, includeImpact);
      el("case-json").textContent = JSON.stringify(draftPacket, null, 2);
      el("case-hash").textContent = `Server packet SHA-256: ${draftPacket.contentSha256}`;
      el("case-result").hidden = false;
      if (includeImpact) renderImpact(draftPacket.draft.utilityImpactAssessment);
      el("case-notice").textContent = "DRAFT ONLY / source references re-queried / not saved, reviewed or delivered / Perception unavailable.";
    } catch (error) {
      if (generation !== admittedGeneration || revision !== caseRevision) return;
      clearDraft(); el("case-notice").textContent = `No draft prepared: ${error.message}`;
    } finally {
      caseInFlight = false; syncCaseButtons();
    }
  }
  function downloadCase() {
    syncCaseButtons();
    if (el("case-download").disabled) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(draftPacket, null, 2) + "\n"], {type: "application/json"}));
    const link = document.createElement("a");
    link.href = url; link.download = `target-draft-${draftPacket.draft.caseId}.json`;
    link.click(); URL.revokeObjectURL(url);
    el("case-notice").textContent = "Local download requested. This is not case submission, human approval or external delivery.";
  }
  function renderProcess() {
    const value = EvidenceView.processState(snapshot);
    document.body.classList.toggle("stale", value.state !== "fresh");
    el("diagram").classList.toggle("running", value.animate);
    const p = value.payload;
    el("tank-value").textContent = p ? `${p.TankLevelPct.toFixed(2)} %` : "--";
    el("chlorine-value").textContent = p ? `${p.ClResidual.toFixed(2)} mg/L` : "--";
    el("pump-value").textContent = p ? p.PumpState === 1 ? "ON" : "OFF" : "--";
    el("dose-value").textContent = p ? `${p.DoseRate.toFixed(2)} mg/L` : "--";
    el("tank-label").textContent = p ? `${p.TankLevelPct.toFixed(1)} %` : "--";
    const height = p ? Math.max(0, Math.min(100, p.TankLevelPct)) * 2.05 : 0;
    el("water").setAttribute("height", String(height)); el("water").setAttribute("y", String(285 - height));
    el("process-time").textContent = p ? `${value.state.toUpperCase()} / observed ${value.observedAt} / simulated process / replay status unknown`
      : "No cloud observation. Animations remain stopped.";
    if (snapshot) el("health-rows").replaceChildren(...snapshot.health.map(h =>
      row([`${h.kind} / ${h.assetId}`, EvidenceView.healthState(h), h.lastObservedAt || "--"])));
  }
  function row(values, payloadColumn = -1) {
    const tr = document.createElement("tr");
    values.forEach((value, index) => {
      const td = document.createElement("td");
      if (index === payloadColumn) {
        const pre = document.createElement("pre"); pre.textContent = value; td.append(pre);
      } else td.textContent = value;
      tr.append(td);
    });
    return tr;
  }
  function render(body) {
    snapshot = body; renderProcess();
    renderCaseSources();
    el("coverage").replaceChildren(...body.coverage.map(c => {
      const div = document.createElement("div"); div.className = "coverage-item";
      const title = document.createElement("strong"); title.textContent = `${c.source}: ${c.status}`;
      const p = document.createElement("p"); p.textContent = c.note; div.append(title, p); return div;
    }));
    const events = body.records.filter(r => r.kind !== "process" && r.kind !== "hmi-health");
    el("activity-rows").replaceChildren(...events.slice(0, 100).map(r => row([
      r.observedAt, `${r.sourceKind} / ${r.kind} / ${r.sourceAssetId}`,
      `${JSON.stringify(r.payload)}\nEvidence: ${r.provenance.table} / ${r.eventId}`,
      `${r.delivery} / ${r.freshness} / replay unknown`
    ], 2)));
    el("record-count").textContent = `${events.length} activity records returned; showing at most 100. Each source query returns at most 250; this is not complete history.`;
  }
  async function refresh() {
    if (!accessToken || inFlight) return;
    if (Date.now() >= tokenExpires) { clear(); note("Session expired. Sign in again."); return; }
    const admittedGeneration = generation;
    const requestedWindow = el("window").value;
    inFlight = true; el("refresh").disabled = true;
    clearDraft(); syncCaseButtons();
    try {
      const response = await fetch(`/api/utilities/utility-demo-001/evidence?windowMinutes=${requestedWindow}`,
        {headers: {Authorization: `Bearer ${accessToken}`}, cache: "no-store", credentials: "omit", redirect: "error",
         signal: AbortSignal.timeout(95000)});
      if (generation !== admittedGeneration || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during query. Sign in again."); return; }
      if (response.status === 401 || response.status === 403) {
        clear(); throw new Error("Reader authorization rejected. Sign in with an assigned Target account.");
      }
      const body = await response.json();
      if (generation !== admittedGeneration || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during query. Sign in again."); return; }
      if (requestedWindow !== el("window").value) return;
      if (!response.ok && !(response.status === 503 && Array.isArray(body.sourceErrors)))
        throw new Error(`Evidence query unavailable (HTTP ${response.status}).`);
      render(EvidenceView.validate(body));
      note(body.sourceErrors.length ? `PARTIAL / failed sources: ${body.sourceErrors.join(", ")}. Not a healthy verdict.`
        : `Queried cloud evidence at ${body.generatedAt}. Check freshness and coverage; no agent findings inferred.`);
    } catch (error) {
      if (generation !== admittedGeneration) return;
      snapshot = null; renderProcess(); renderCaseSources();
      note(`${error.message} Previous activity, if visible, is historical; process animation stopped.`);
    } finally {
      inFlight = false; el("refresh").disabled = !accessToken;
      syncCaseButtons();
      if (accessToken && requestedWindow !== el("window").value) refresh();
    }
  }
  const base64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  async function signIn() {
    try {
      if (!config || !window.isSecureContext) throw new Error("Secure portal configuration is unavailable.");
      const verifier = base64(crypto.getRandomValues(new Uint8Array(32)));
      const state = base64(crypto.getRandomValues(new Uint8Array(32)));
      const challenge = base64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
      sessionStorage.setItem("target-evidence-pkce", JSON.stringify({verifier, state, createdAt: Date.now()}));
      const query = new URLSearchParams({client_id: config.clientId, response_type: "code",
        redirect_uri: config.origin + "/", response_mode: "query", scope: config.scope,
        code_challenge: challenge, code_challenge_method: "S256", state});
      window.location.assign(`https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/authorize?${query}`);
    } catch (error) { note(`Sign-in failed: ${error.message}`); }
  }
  async function initialize() {
    const callback = new URLSearchParams(window.location.search);
    if (window.location.search) history.replaceState(null, "", window.location.pathname);
    try {
      const response = await fetch("/portal-config", {cache: "no-store", credentials: "omit", redirect: "error"});
      if (!response.ok) throw new Error("Portal configuration unavailable.");
      config = await response.json();
      if (config.tenantId !== "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf"
          || config.origin !== window.location.origin) throw new Error("Unexpected Target tenant/origin.");
      if (callback.has("error")) throw new Error("Entra sign-in did not complete; no access granted.");
      if (callback.has("code")) {
        const stored = sessionStorage.getItem("target-evidence-pkce");
        sessionStorage.removeItem("target-evidence-pkce");
        const pending = stored ? JSON.parse(stored) : null;
        if (!pending || pending.state !== callback.get("state") || Date.now() - pending.createdAt > 600000)
          throw new Error("Expired or mismatched sign-in transaction.");
        const result = await fetch(`https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/token`,
          {method: "POST", credentials: "omit", redirect: "error", signal: AbortSignal.timeout(20000),
           headers: {"Content-Type": "application/x-www-form-urlencoded"},
           body: new URLSearchParams({client_id: config.clientId, grant_type: "authorization_code",
             code: callback.get("code"), redirect_uri: config.origin + "/", scope: config.scope,
             code_verifier: pending.verifier})});
        if (!result.ok) throw new Error("Entra token exchange failed; check approved SPA registration/consent.");
        const token = await result.json();
        if (typeof token.access_token !== "string" || token.token_type !== "Bearer"
            || !Number.isFinite(token.expires_in) || token.expires_in <= 0)
          throw new Error("Invalid token exchange response.");
        accessToken = token.access_token;
        tokenExpires = Date.now() + Math.min(token.expires_in, 3600) * 1000;
        el("sign-in").hidden = true; el("sign-out").hidden = false; await refresh();
      }
    } catch (error) { clear(); note(error.message); }
  }
  el("sign-in").addEventListener("click", signIn);
  el("sign-out").addEventListener("click", () => { clear(); note("Signed out of this view. Other Microsoft sessions were not signed out."); });
  el("refresh").addEventListener("click", refresh);
  el("case-prepare").addEventListener("click", prepareCase);
  el("case-download").addEventListener("click", downloadCase);
  for (const field of ["case-title", "case-summary"]) el(field).addEventListener("input", () => {
    clearDraft(); syncCaseButtons();
  });
  el("case-impact").addEventListener("change", () => { clearDraft(); syncCaseButtons(); });
  el("window").addEventListener("change", () => {
    snapshot = null; renderProcess(); renderCaseSources(); note("Querying the selected window; prior activity is historical."); refresh();
  });
  for (const panel of ["process", "security", "case"]) el(`${panel}-tab`).addEventListener("click", () => {
    for (const other of ["process", "security", "case"]) {
      el(`${other}-panel`).hidden = other !== panel;
      el(`${other}-tab`).setAttribute("aria-pressed", String(other === panel));
    }
  });
  setInterval(() => {
    if (accessToken && Date.now() >= tokenExpires) { clear(); note("Session expired. Sign in again."); }
    renderProcess(); syncCaseButtons();
  }, 1000);
  setInterval(() => { if (!caseInFlight) refresh(); }, 30000);
  initialize();
}
