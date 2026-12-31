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
  function validateSecurity(body, minutes, workspace) {
    const families = ["firewall", "hmi", "linux", "vpn", "windows"];
    const kinds = {windows:"windows-event", linux:"syslog", firewall:"firewall-diagnostic", vpn:"vpn-diagnostic", hmi:"hmi-audit"};
    const tables = {windows:"Event", linux:"Syslog", firewall:"AzureDiagnostics", vpn:"AzureDiagnostics", hmi:"TargetEvidence_CL"};
    if (!body || body.schemaVersion !== "1" || body.utilityId !== "utility-demo-001"
        || body.workspaceId !== workspace || body.windowMinutes !== Number(minutes)
        || !Number.isFinite(Date.parse(body.generatedAt))
        || !Array.isArray(body.records) || body.records.length > 1250
        || !Array.isArray(body.sourceErrors) || new Set(body.sourceErrors).size !== body.sourceErrors.length
        || !body.sourceErrors.every(family => families.includes(family))
        || body.status !== (body.sourceErrors.length ? "partial" : "queried")
        || !Array.isArray(body.coverage) || body.coverage.length !== 5
        || body.coverage.map(item => item.source).sort().join(",") !== families.join(",")
        || !Array.isArray(body.limitations) || !body.limitations.every(item => typeof item === "string"))
      throw new Error("Unexpected scoped security response");
    for (const record of body.records) {
      const network = ["firewall", "vpn"].includes(record.family);
      const validId = record.family === "hmi" ? /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i : /^[a-f0-9]{64}$/;
      if (!families.includes(record.family) || record.kind !== kinds[record.family]
          || body.sourceErrors.includes(record.family) || !validId.test(record.eventId)
          || record.sourceKind !== (network ? "AzureNetworkDiagnostic" : record.family === "hmi" ? "HmiAudit" : "AzureMonitorHost")
          || typeof record.sourceAssetId !== "string"
          || !Number.isFinite(Date.parse(record.observedAt)) || !Number.isFinite(Date.parse(record.ingestedAt))
          || !["fresh", "stale"].includes(record.freshness) || !["timely", "delayed"].includes(record.delivery)
          || !record.payload || typeof record.payload !== "object" || Array.isArray(record.payload)
          || network && (Object.keys(record.payload).sort().join(",") !== "action,category,message,operation,sourceIp"
              || !Object.values(record.payload).every(value => typeof value === "string" && value.length <= 4096))
          || record.provenance?.service !== "AzureMonitor" || record.provenance.workspaceId !== workspace
          || record.provenance.table !== tables[record.family] || record.provenance.recordId !== record.eventId)
        throw new Error("Invalid security evidence");
    }
    for (const coverage of body.coverage) {
      const count = body.records.filter(record => record.family === coverage.source).length;
      const status = body.sourceErrors.includes(coverage.source) ? "unavailable" : count ? "records-returned" : "no-records-in-window";
      if (count > 250 || coverage.returnedRecords !== count || coverage.status !== status
          || coverage.limitReached !== (count === 250))
        throw new Error("Security source coverage contradicts evidence");
    }
    return body;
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
  function validateIQ(body, asset, version, minutes, workspace) {
    const context = body && body.context, plan = body && body.queryPlan;
    if (!body || body.schemaVersion !== "1" || body.utilityId !== "utility-demo-001"
        || body.asset?.id !== asset || typeof body.asset.label !== "string" || body.asset.label.length > 200
        || !["Tank", "Pump", "Controller", "HMI", "Gateway"].includes(body.asset.type)
        || context?.version !== version || !/^[a-f0-9]{64}$/.test(context.contentSha256)
        || !Number.isFinite(Date.parse(context.validFrom)) || !Number.isFinite(Date.parse(body.generatedAt))
        || context.approvalVerified !== false || context.activeVersionVerified !== false
        || !["review-required", "approved"].includes(context.submittedReviewState)
        || context.source !== "CosmosDB/target/context" || body.relationshipApprovalVerified !== false
        || plan?.windowMinutes !== Number(minutes) || plan.workspaceId !== workspace || plan.perFamilyLimit !== 250
        || plan.ingestionScan !== "P1D" || !plan.kql || Object.keys(plan.kql).sort().join(",") !== "audit,health,hosts,process"
        || !Object.values(plan.kql).every(text => typeof text === "string" && text.length <= 16000)
        || !Array.isArray(body.history) || body.history.length > 750
        || !Array.isArray(body.citations) || body.citations.length > 1000
        || !Array.isArray(body.tagMappings) || body.tagMappings.length > 64
        || !Array.isArray(body.relationships) || body.relationships.length > 128
        || !Array.isArray(body.sourceErrors) || !body.sourceErrors.every(item => ["process", "audit", "health", "hosts"].includes(item))
        || body.status !== (body.sourceErrors.length ? "partial" : "queried")
        || !Array.isArray(body.limitations) || !body.limitations.every(item => typeof item === "string"))
      throw new Error("Unexpected or approved IQ context/history response");
    const units = {TankLevelPct:"percent", ClResidual:"mg/L", PumpState:"boolean"};
    const mappings = new Map(body.tagMappings.map(tag => [tag.name, tag]));
    const refs = new Map(body.citations.map(c => [referenceKey(c.provenance), c]));
    if (mappings.size !== body.tagMappings.length || refs.size !== body.citations.length
        || body.tagMappings.some(tag => tag.entity !== asset || tag.unit !== units[tag.name])
        || body.citations.some(c => c.provenance.workspaceId !== workspace))
      throw new Error("IQ mapping or citation differs from the requested scope");
    const seen = new Set();
    for (const point of body.history) {
      const key = referenceKey(point.provenance), cited = refs.get(key), identity = JSON.stringify([key, point.tag]);
      const mappingStatus = Date.parse(point.observedAt) >= Date.parse(context.validFrom)
        ? "review-required" : "outside-context-validity";
      if (!cited || seen.has(identity) || cited.kind !== "process" || !mappings.has(point.tag)
          || point.eventId !== cited.eventId || point.sourceAssetId !== cited.sourceAssetId
          || point.observedAt !== cited.observedAt || point.ingestedAt !== cited.ingestedAt
          || point.freshness !== cited.freshness || point.delivery !== cited.delivery
          || !Number.isFinite(point.value) || point.unit !== units[point.tag] || point.simulation !== true
          || point.mappingStatus !== mappingStatus)
        throw new Error("IQ history is outside cited candidate evidence");
      seen.add(identity);
    }
    return body;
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
  function validateSignals(packet, minutes, workspace) {
    if (!packet || packet.schemaVersion !== "1" || packet.utilityId !== "utility-demo-001"
        || packet.windowMinutes !== minutes || ![15, 30, 60].includes(minutes)
        || !Number.isFinite(Date.parse(packet.generatedAt))
        || !packet.visibility || typeof packet.visibility.summary !== "string"
        || !Array.isArray(packet.concerns) || packet.concerns.length > 128)
      throw new Error("Signals response differs from the authorized utility or window.");
    for (const concern of packet.concerns) {
      if (!concern || typeof concern.id !== "string" || typeof concern.summary !== "string"
          || concern.summary.length > 2000 || !["low", "medium", "high", "critical"].includes(concern.severity)
          || !Number.isFinite(Date.parse(concern.firstSeenAt)) || !Number.isFinite(Date.parse(concern.lastSeenAt))
          || !Array.isArray(concern.evidence) || concern.evidence.length > 512
          || typeof concern.notificationStatus !== "string"
          || concern.notificationSummary !== undefined
             && (typeof concern.notificationSummary !== "string" || concern.notificationSummary.length > 400))
        throw new Error("Invalid preliminary concern.");
      for (const evidence of concern.evidence)
        if (!evidence || evidence.provenance?.workspaceId !== workspace
            || evidence.provenance.table !== "TargetEvidence_CL" || typeof evidence.provenance.recordId !== "string"
            || typeof evidence.assetId !== "string" || typeof evidence.tag !== "string"
            || !Number.isFinite(Date.parse(evidence.observedAt)))
          throw new Error("Concern citation differs from admitted process evidence.");
    }
    return packet;
  }
  return {processState, validate, healthState, validateSecurity, referenceKey, validateDraft, validateImpact, validateIQ, validateSignals};
})();
if (typeof module !== "undefined") module.exports = EvidenceView;

if (typeof document !== "undefined") {
  const el = id => document.getElementById(id);
  let config, accessToken = null, tokenExpires = 0, snapshot = null, inFlight = false, generation = 0;
  let selected = new Map(), draftPacket = null, caseRevision = 0, caseInFlight = false;
  let iqRevision = 0, iqInFlight = false;
  let knowledgeRevision = 0, knowledgeBusy = false, knowledgeCandidate = null;
  let securityRevision = 0, securityBusy = false, securitySnapshot = null;
  let signalsRevision = 0, signalsBusy = false, activeView = "signals";
  let sharedSession = false;
  let syntheticRun = new URLSearchParams(window.location.search).get("runId") || "";
  const runQuery = () => syntheticRun ? `&runId=${encodeURIComponent(syntheticRun)}` : "";
  el("synthetic-filter").hidden = !syntheticRun;
  el("synthetic-filter-id").textContent = syntheticRun;
  let evidenceAuth = null, investigationsAuth = null, investigations = null, investigationSession = null;
  const note = text => {
    el("notice").textContent = text;
    el("notice").hidden = !text || activeView === "investigations" && !sharedSession;
  };
  const portalFetch = (path, options) => fetch(path, sharedSession ? WaterGuardSession.options(options) : options);
  const utilityNavigation = UtilityNavigation.create(document, el("utility-select"),
    el("utility-selection-status"), "utility-demo-001", () => {
      if (investigations?.hasUnsavedChanges() && !window.confirm("Discard unsaved investigation edits and switch utility?"))
        return false;
      clear(); clearInvestigations(); return true;
    }, path => window.location.assign(path));
  const historyPanel = MonitoringHistory.create(document, "utility-demo-001", async path => {
    const response = await portalFetch(path, {headers:{Authorization:`Bearer ${accessToken}`},
      cache:"no-store", credentials:"omit", redirect:"error", signal:AbortSignal.timeout(30000)});
    const value = await response.json();
    if (!response.ok) throw new Error(value.error || "Retained Monitoring history could not be read.");
    return value;
  }, () => !!accessToken && Date.now() < tokenExpires);
  async function loadUtilityNavigation() {
    const admitted = generation;
    try {
      const response = await portalFetch("/api/utilities", {headers:{Authorization:`Bearer ${accessToken}`},
        cache:"no-store", credentials:"omit", redirect:"error", signal:AbortSignal.timeout(20000)});
      const value = await response.json();
      if (admitted !== generation || !accessToken || Date.now() >= tokenExpires) return;
      if (!response.ok) throw new Error(value.error || "Assigned utilities unavailable.");
      utilityNavigation.set(value);
    } catch (error) {
      if (admitted === generation) utilityNavigation.clear(error.message);
    }
  }
  function evidenceDenied() {
    if (!sharedSession) { clear(); return "Reader authorization rejected. Sign in with an assigned WaterGuard account."; }
    return "Signed in to WaterGuard, but evidence access was denied. Evidence.Reader and assigned utility access are required; signing in again does not grant permission.";
  }
  function clear() {
    generation++;
    evidenceAuth?.clear();
    accessToken = null; tokenExpires = 0; snapshot = null;
    el("sign-in").hidden = false; el("sign-out").hidden = true; el("refresh").disabled = true;
    el("workspace-auth-status").textContent = "Sign in to WaterGuard to view your utility's monitoring information and cases.";
    el("activity-rows").replaceChildren(); el("health-rows").replaceChildren(); el("coverage").replaceChildren();
    el("synthetic-evidence-rows").replaceChildren(); el("synthetic-evidence").hidden = true;
    el("record-count").textContent = "No authorized query.";
    selected.clear(); clearDraft(); el("case-source-rows").replaceChildren();
    el("case-title").value = ""; el("case-summary").value = ""; syncCaseButtons();
    el("case-impact").checked = false;
    clearIQ(); syncIQ();
    clearSecurity();
    clearSignals();
    utilityNavigation.clear(); historyPanel.clear();
    clearKnowledge(); el("knowledge-file").value = "";
    renderProcess();
  }
  function clearIQ() {
    iqRevision++;
    el("iq-result").hidden = true;
    for (const field of ["iq-heading", "iq-context", "iq-count", "iq-limitations", "iq-kql", "iq-citations"])
      el(field).textContent = "";
    for (const field of ["iq-mappings", "iq-relationships", "iq-history"]) el(field).replaceChildren();
    el("iq-notice").textContent = "No IQ lookup. Configured Cosmos context required; no seed fallback.";
  }
  function syncIQ() {
    el("refresh").disabled = !accessToken || Date.now() >= tokenExpires || inFlight || signalsBusy;
    el("iq-load").disabled = !accessToken || Date.now() >= tokenExpires || iqInFlight;
    el("knowledge-extract").disabled = !accessToken || Date.now() >= tokenExpires || knowledgeBusy;
    el("security-load").disabled = !accessToken || Date.now() >= tokenExpires || securityBusy;
    el("signals-load").disabled = !accessToken || Date.now() >= tokenExpires || signalsBusy;
  }
  function clearSignals() {
    signalsRevision++;
    el("signals-cards").replaceChildren();
    el("signals-scope").textContent = `Utility: utility-demo-001. Concern window: past ${el("window").value} minutes.`;
    el("signals-count").textContent = "No concern query for this session/window.";
    el("signals-coverage-state").textContent = "Not checked";
    el("signals-visibility").textContent = "Monitoring status has not been read for this session/window.";
    el("signals-updated").textContent = "";
    el("signals-notice").hidden = false;
    el("signals-notice").textContent = "Not queried for this session/window.";
  }
  async function loadSignals() {
    syncIQ();
    if (el("signals-load").disabled) return;
    clearSignals();
    const revision = signalsRevision, admittedGeneration = generation, minutes = el("window").value;
    signalsBusy = true; syncIQ();
    void historyPanel.load();
    el("signals-notice").textContent = "Reading saved monitoring status and concerns...";
    el("signals-coverage-state").textContent = "Loading monitoring status...";
    el("signals-count").textContent = "Loading concerns...";
    try {
      const response = await portalFetch(`/api/utilities/utility-demo-001/signals?windowMinutes=${encodeURIComponent(minutes)}${runQuery()}`, {
        headers:{Authorization:`Bearer ${accessToken}`}, cache:"no-store", credentials:"omit", redirect:"error",
        signal:AbortSignal.timeout(30000)});
      const body = await response.json();
      if (revision !== signalsRevision || admittedGeneration !== generation || minutes !== el("window").value
          || !accessToken || Date.now() >= tokenExpires) return;
      if (response.status === 401 || response.status === 403) {
        clearSignals();
        historyPanel.clear("Access denied; retained Monitoring history is unavailable.");
        const message = evidenceDenied();
        note(message); el("signals-notice").textContent = message;
        el("signals-coverage-state").textContent = "Access denied";
        el("signals-visibility").textContent = "Monitoring coverage is unknown for this session.";
        el("signals-count").textContent = "Concerns unavailable; utility health is unknown.";
        return;
      }
      if (!response.ok) throw new Error(body.error || "Signals unavailable; monitoring coverage is unknown.");
      EvidenceView.validateSignals(body, Number(minutes), config.workspaceId);
      if (syntheticRun && body.syntheticRunId !== syntheticRun) throw new Error("Signals differ from the selected synthetic run.");
      const coverageLabels = {
        available: "Evaluation recorded",
        "no-new-evidence": "No new evidence evaluated",
        paused: "Monitoring paused",
        disabled: "Monitoring disabled",
        "not-evaluated": "Not evaluated",
        "context-unavailable": "Context unavailable",
        "insufficient-evidence": "Insufficient evidence",
        stale: "Stale monitoring status",
        "catch-up-gap": "Gap in monitoring coverage",
        "backlog-full": "Assessment backlog full",
        "assessment-expired": "Assessment expired",
        "assessment-retry-pending": "Assessment retry pending",
        "daily-assessment-cap-reached": "Daily assessment limit reached",
      };
      el("signals-coverage-state").textContent = Object.hasOwn(coverageLabels, body.visibility.status)
        ? coverageLabels[body.visibility.status] : "Unknown monitoring status";
      el("signals-visibility").textContent = body.visibility.summary;
      el("signals-updated").textContent = `Status returned at ${body.generatedAt}.`;
      el("signals-count").textContent = body.concerns.length
        ? `${body.concerns.length} potential concern${body.concerns.length === 1 ? "" : "s"} recorded in this window. Human review required.`
        : "No concerns recorded in this window.";
      el("signals-cards").replaceChildren(...body.concerns.map(concern => {
        const card = document.createElement("article"); card.className = "card signal-concern";
        card.setAttribute("data-severity", concern.severity);
        const title = document.createElement("h2"); title.textContent = `${concern.severity.toUpperCase()} - Potential concern${syntheticRun ? " / SYNTHETIC RUN" : ""}`;
        const summary = document.createElement("p"); summary.className = "signal-summary"; summary.textContent = concern.summary;
        const timing = document.createElement("p");
        timing.textContent = `First seen ${concern.firstSeenAt}; last supported update ${concern.lastSeenAt}. Case ${concern.id}.`;
        const notification = document.createElement("p");
        notification.textContent = `Notification: ${concern.notificationStatus}. ${concern.notificationSummary || "Submission is not proof of recipient delivery."}`;
        const details = document.createElement("details"), label = document.createElement("summary");
        label.textContent = `Supporting observations (${concern.evidence.length})`; details.append(label);
        for (const evidence of concern.evidence) {
          const item = document.createElement("p");
          item.textContent = `${evidence.assetId} / ${evidence.tag}, observed ${evidence.observedAt}. `
            + `Source ${evidence.provenance.table} / ${evidence.provenance.recordId}.`;
          details.append(item);
        }
        card.append(title, summary, timing, notification, details); return card;
      }));
      el("signals-notice").textContent = body.correlation || "";
      el("signals-notice").hidden = !body.correlation;
    } catch (error) {
      if (revision === signalsRevision && admittedGeneration === generation && minutes === el("window").value
          && accessToken && Date.now() < tokenExpires) {
        el("signals-notice").textContent = error.message;
        el("signals-coverage-state").textContent = "Monitoring status unavailable";
        el("signals-visibility").textContent = "Monitoring coverage could not be read.";
        el("signals-count").textContent = "Could not load concerns.";
      }
    } finally { signalsBusy = false; syncIQ(); }
  }
  function clearSecurity() {
    securityRevision++; securitySnapshot = null;
    el("security-rows").replaceChildren(); el("security-coverage").replaceChildren();
    el("security-count").textContent = "No current security query.";
    el("security-limitations").textContent = "";
    el("security-notice").textContent = "Not queried for this session/window. Security logs do not refresh automatically.";
  }
  function renderSecurity() {
    if (!securitySnapshot) return;
    const family = el("security-family").value;
    const records = securitySnapshot.records.filter(record => family === "all" || record.family === family);
    el("security-rows").replaceChildren(...records.map(record => row([
      `${record.observedAt} / ${record.ingestedAt}`,
      `${record.family} / ${record.sourceAssetId} / ${record.payload.category || record.kind}`,
      JSON.stringify(record.payload),
      `${record.provenance.table} / ${record.eventId} / ${record.delivery} / ${record.freshness} at query time`
    ])));
    el("security-coverage").replaceChildren(...securitySnapshot.coverage.map(coverage => {
      const paragraph = document.createElement("p");
      paragraph.textContent = `${coverage.source}: ${coverage.status}; ${coverage.returnedRecords} returned${coverage.limitReached ? "; 250-row limit reached" : ""}.`;
      return paragraph;
    }));
    el("security-count").textContent = `${records.length} displayed / ${securitySnapshot.records.length} returned security records. Not complete history or unique connections.`;
    el("security-limitations").textContent = securitySnapshot.limitations.join(" ");
  }
  async function loadSecurity() {
    syncIQ();
    if (el("security-load").disabled) return;
    clearSecurity();
    const revision = securityRevision, admittedGeneration = generation, minutes = el("window").value;
    securityBusy = true; syncIQ();
    el("security-notice").textContent = "Querying five owned security feeds...";
    try {
      const response = await portalFetch(`/api/utilities/utility-demo-001/security?windowMinutes=${encodeURIComponent(minutes)}`, {
        headers:{Authorization:`Bearer ${accessToken}`}, cache:"no-store", credentials:"omit", redirect:"error",
        signal:AbortSignal.timeout(125000)
      });
      if (generation !== admittedGeneration || revision !== securityRevision || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during security lookup."); return; }
      if (response.status === 401 || response.status === 403) { clearSecurity(); note(evidenceDenied()); return; }
      const body = await response.json();
      if (generation !== admittedGeneration || revision !== securityRevision || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during security lookup."); return; }
      if (!response.ok && !(response.status === 503 && Array.isArray(body.sourceErrors)))
        throw new Error(body.error || `Security query failed (HTTP ${response.status}).`);
      securitySnapshot = EvidenceView.validateSecurity(body, minutes, config.workspaceId);
      renderSecurity();
      el("security-notice").textContent = `${body.status === "partial" ? `PARTIAL / unavailable: ${body.sourceErrors.join(", ")}. ` : ""}Queried at ${body.generatedAt}. Historical snapshot; no automatic refresh or attack/health verdict.`;
    } catch (error) {
      if (generation !== admittedGeneration || revision !== securityRevision) return;
      clearSecurity(); el("security-notice").textContent = `Security evidence unavailable: ${error.message}`;
    } finally {
      securityBusy = false; syncIQ();
    }
  }
  function clearKnowledge() {
    knowledgeRevision++; knowledgeCandidate = null;
    for (const id of ["knowledge-summary", "knowledge-references", "knowledge-results"]) el(id).textContent = "";
    el("knowledge-search").disabled = true;
    el("knowledge-notice").textContent = "No current document candidate. Nothing is published or saved.";
  }
  async function extractKnowledge() {
    syncIQ();
    if (el("knowledge-extract").disabled) return;
    clearKnowledge();
    const revision = knowledgeRevision, admittedGeneration = generation;
    knowledgeBusy = true; syncIQ();
    try {
      const file = el("knowledge-file").files?.[0];
      if (!file || file.size < 1 || file.size > 128 * 1024) throw new Error("Select a document up to 128 KiB.");
      const form = new FormData();
      form.append("document", file);
      form.append("documentId", el("knowledge-id").value);
      form.append("version", el("knowledge-version").value);
      const response = await portalFetch("/api/utilities/utility-demo-001/knowledge-candidates", {
        method:"POST", headers:{Authorization:`Bearer ${accessToken}`}, body:form,
        cache:"no-store", credentials:"omit", redirect:"error", signal:AbortSignal.timeout(60000)
      });
      if (revision !== knowledgeRevision || admittedGeneration !== generation || !accessToken) return;
      if (Date.now() >= tokenExpires || response.status === 401 || response.status === 403) {
        clearKnowledge(); note(evidenceDenied()); return;
      }
      const candidate = await response.json();
      if (revision !== knowledgeRevision || admittedGeneration !== generation || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Document review session expired."); return; }
      if (!response.ok) throw new Error(candidate.error || `Extraction failed (HTTP ${response.status}).`);
      if (candidate.utilityId !== "utility-demo-001" || candidate.reviewState !== "review-required"
          || candidate.approvalVerified !== false || candidate.publicationAuthorized !== false
          || !Array.isArray(candidate.chunks) || candidate.chunks.length > 256
          || !Array.isArray(candidate.references) || candidate.references.length > 10000)
        throw new Error("Unexpected or approved document response.");
      knowledgeCandidate = candidate;
      el("knowledge-search").disabled = false;
      el("knowledge-summary").textContent = `${candidate.chunks.length} cited chunks / ${candidate.references.length} exact entity/tag references / source SHA-256 ${candidate.sourceSha256} / candidate SHA-256 ${candidate.candidateSha256}`;
      el("knowledge-references").textContent = JSON.stringify(candidate.references, null, 2);
      el("knowledge-notice").textContent = "Extracted for review only. No entities inferred, approvals established or stores written.";
    } catch (error) {
      if (revision !== knowledgeRevision || admittedGeneration !== generation) return;
      clearKnowledge(); el("knowledge-notice").textContent = `Extraction unavailable: ${error.message}`;
    } finally { knowledgeBusy = false; syncIQ(); }
  }
  function searchKnowledge() {
    const query = el("knowledge-query").value;
    el("knowledge-results").textContent = "";
    if (!knowledgeCandidate || !query.trim()) return;
    const text = knowledgeCandidate.chunks.map(chunk => chunk.content).join("");
    const indexes = new Set();
    const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    for (const match of text.matchAll(new RegExp(escaped, "gi"))) {
      for (let i = Math.floor(match.index / 2000); i <= Math.floor((match.index + match[0].length - 1) / 2000); i++)
        indexes.add(i);
      if (indexes.size > 10) break;
    }
    const chunks = [...indexes].sort((a,b) => a-b).slice(0,10).map(i => knowledgeCandidate.chunks[i]);
    el("knowledge-results").textContent = chunks.length ? JSON.stringify(chunks, null, 2) : "No literal matches.";
  }
  function renderIQ(body) {
    el("iq-heading").textContent = `${body.asset.label} / ${body.asset.id} / ${body.asset.type}`;
    el("iq-context").textContent = `Cosmos context ${body.context.version} / SHA-256 ${body.context.contentSha256} / submitted ${body.context.submittedReviewState} / approval and active version not verified`;
    el("iq-mappings").replaceChildren(...body.tagMappings.map(tag => row([tag.name, `${tag.register} / ${tag.scale}`, tag.unit])));
    el("iq-relationships").replaceChildren(...body.relationships.map(link => row([link.source, link.type, link.target])));
    el("iq-history").replaceChildren(...body.history.map(point => row([
      point.observedAt, `${point.tag}: ${point.value} ${point.unit}`,
      `${point.mappingStatus} / ${point.freshness} at query / ${point.delivery}`,
      `${point.provenance.table} / ${point.provenance.recordId}`
    ])));
    el("iq-count").textContent = `${body.history.length} mapped samples and ${body.citations.length} minimized source citations returned. Each KQL family is capped at 250.`;
    el("iq-limitations").textContent = body.limitations.join(" ");
    el("iq-citations").textContent = JSON.stringify(body.citations, null, 2);
    el("iq-kql").textContent = JSON.stringify(body.queryPlan, null, 2);
    el("iq-result").hidden = false;
    el("iq-notice").textContent = body.sourceErrors.length
      ? `PARTIAL IQ / failed KQL sources: ${body.sourceErrors.join(", ")}. Not a complete or healthy verdict.`
      : `Queried at ${body.generatedAt}. Relationships are candidates, not approved impact or cyber findings.`;
  }
  async function loadIQ() {
    syncIQ();
    if (el("iq-load").disabled) return;
    clearIQ();
    const revision = iqRevision, admittedGeneration = generation;
    const asset = el("iq-asset").value, version = el("iq-version").value, minutes = el("window").value;
    iqInFlight = true; syncIQ();
    try {
      const query = new URLSearchParams({contextVersion:version, windowMinutes:minutes});
      const response = await portalFetch(`/api/utilities/utility-demo-001/iq/assets/${encodeURIComponent(asset)}?${query}`, {
        headers:{Authorization:`Bearer ${accessToken}`}, cache:"no-store", credentials:"omit", redirect:"error",
        signal:AbortSignal.timeout(95000)
      });
      if (generation !== admittedGeneration || revision !== iqRevision || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during IQ lookup."); return; }
      if (response.status === 401 || response.status === 403) { clearIQ(); note(evidenceDenied()); return; }
      const body = await response.json();
      if (generation !== admittedGeneration || revision !== iqRevision || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during IQ lookup."); return; }
      if (!response.ok && !(response.status === 503 && Array.isArray(body.sourceErrors)))
        throw new Error(body.error || `IQ lookup failed (HTTP ${response.status}).`);
      renderIQ(EvidenceView.validateIQ(body, asset, version, minutes, config.workspaceId));
    } catch (error) {
      if (generation !== admittedGeneration || revision !== iqRevision) return;
      clearIQ(); el("iq-notice").textContent = `IQ unavailable: ${error.message}`;
    } finally {
      iqInFlight = false; syncIQ();
    }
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
      const response = await portalFetch("/api/utilities/utility-demo-001/case-drafts", {
        method: "POST", headers: {Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json"},
        body: JSON.stringify({windowMinutes: el("window").value, title: el("case-title").value,
          summary: el("case-summary").value, citations: references, ...(includeImpact ? {includeImpact:true} : {})}),
        cache: "no-store", credentials: "omit", redirect: "error", signal: AbortSignal.timeout(95000)
      });
      if (generation !== admittedGeneration || !accessToken || revision !== caseRevision) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during draft preparation. Sign in again."); return; }
      if (response.status === 401 || response.status === 403) {
        clearDraft(); note(evidenceDenied()); return;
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
    const synthetic = body.records.filter(record => record.payload.SyntheticRunId);
    el("synthetic-evidence").hidden = !synthetic.length && !syntheticRun;
    el("synthetic-evidence-rows").replaceChildren(...synthetic.map(record => row([
      record.observedAt, `${record.payload.SyntheticRunId} / ${record.payload.SyntheticScenario} / ${record.kind}`,
      `${JSON.stringify(record.payload)}\n${record.provenance.table} / ${record.eventId}`,
      `${record.delivery} / ${record.freshness}`
    ], 2)));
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
      const response = await portalFetch(`/api/utilities/utility-demo-001/evidence?windowMinutes=${requestedWindow}${runQuery()}`,
        {headers: {Authorization: `Bearer ${accessToken}`}, cache: "no-store", credentials: "omit", redirect: "error",
         signal: AbortSignal.timeout(95000)});
      if (generation !== admittedGeneration || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during query. Sign in again."); return; }
      if (response.status === 401 || response.status === 403) {
        snapshot = null; renderProcess(); clearDraft(); clearIQ();
        el("synthetic-evidence-rows").replaceChildren(); el("synthetic-evidence").hidden = true;
        note(evidenceDenied()); return;
      }
      const body = await response.json();
      if (generation !== admittedGeneration || !accessToken) return;
      if (Date.now() >= tokenExpires) { clear(); note("Session expired during query. Sign in again."); return; }
      if (requestedWindow !== el("window").value) return;
      if (!response.ok && !(response.status === 503 && Array.isArray(body.sourceErrors)))
        throw new Error(`Evidence query unavailable (HTTP ${response.status}).`);
      if (syntheticRun && body.syntheticRunId !== syntheticRun) throw new Error("Evidence differs from the selected synthetic run.");
      render(EvidenceView.validate(body));
      note(body.sourceErrors.length ? `PARTIAL / failed sources: ${body.sourceErrors.join(", ")}. Not a healthy verdict.`
        : `Queried cloud evidence at ${body.generatedAt}. Check freshness and coverage; no agent findings inferred.`);
    } catch (error) {
      if (generation !== admittedGeneration) return;
      snapshot = null; renderProcess(); renderCaseSources();
      el("synthetic-evidence-rows").replaceChildren(); el("synthetic-evidence").hidden = true;
      note(`${error.message} Previous activity, if visible, is historical; process animation stopped.`);
    } finally {
      inFlight = false; el("refresh").disabled = !accessToken;
      syncCaseButtons();
      if (accessToken && requestedWindow !== el("window").value) refresh();
    }
  }
  async function signIn() {
    try {
      if (sharedSession) { WaterGuardSession.signIn(); return; }
      if (!evidenceAuth) throw new Error("Portal configuration unavailable.");
      await evidenceAuth.signIn();
    }
    catch (error) { note(`Sign-in failed: ${error.message}`); }
  }
  function clearInvestigations() {
    investigationSession = null; investigationsAuth?.clear(); investigations?.clear();
  }
  async function investigationApi(path, body) {
    const admitted = investigationSession;
    if (!admitted || Date.now() >= admitted.expiresAt) {
      clearInvestigations(); throw new Error("Investigation session expired. Sign in again.");
    }
    const response = await portalFetch(path, {method: body ? "POST" : "GET",
      headers: {Authorization: `Bearer ${admitted.token}`, ...(body ? {"Content-Type": "application/json"} : {})},
      body: body ? JSON.stringify(body) : undefined, credentials: "omit", cache: "no-store",
      redirect: "error", signal: AbortSignal.timeout(20000)});
    if (investigationSession !== admitted) throw new Error("Investigation session changed.");
    if (Date.now() >= admitted.expiresAt || response.status === 401 && !sharedSession) {
      clearInvestigations(); throw new Error("Investigation authentication expired or rejected. Sign in again.");
    }
    const value = await response.json();
    if (investigationSession !== admitted || Date.now() >= admitted.expiresAt) {
      clearInvestigations(); throw new Error("Investigation session expired during request.");
    }
    if (!response.ok) {
      const error = new Error(value.error || `Investigation request failed (${response.status}).`);
      error.status = response.status; throw error;
    }
    return value;
  }
  async function initialize() {
    const callback = new URLSearchParams(window.location.search);
    if (window.location.search) history.replaceState(null, "", window.location.pathname
      + (syntheticRun ? "?" + new URLSearchParams({runId: syntheticRun}) : "") + window.location.hash);
    try {
      const response = await fetch("/portal-config", {cache: "no-store", credentials: "omit", redirect: "error"});
      if (!response.ok) throw new Error("Portal configuration unavailable.");
      config = await response.json();
      if (config.tenantId !== "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf"
          || config.origin !== window.location.origin) throw new Error("Unexpected WaterGuard tenant/origin.");
      sharedSession = config.authMode === "server-session";
      if (sharedSession) {
        el("evidence-auth").hidden = false;
        el("sign-out").textContent = "Sign out of WaterGuard";
      }
      if (!sharedSession) evidenceAuth = TargetDelegatedAuth.create({...config,
        scope: config.investigations ? `${config.scope} ${config.investigations.scope}` : config.scope}, "evidence");
      if (config.investigations) {
        if (config.investigations.scope !== config.scope.replace(/\/Evidence\.Read$/, "/Configuration.Manage")
            || typeof CyberReviewPanel === "undefined")
          throw new Error("Investigation scope or workspace unavailable.");
        if (!sharedSession)
          investigationsAuth = TargetDelegatedAuth.create({...config, scope: config.investigations.scope}, "investigations");
        investigations = CyberReviewPanel.create(document, investigationApi, {
          globalSession: sharedSession,
          signIn: async () => {
            try { if (sharedSession) WaterGuardSession.signIn(); else await investigationsAuth.signIn(); }
            catch (error) { el("cyber-status").textContent = `Investigation sign-in failed: ${error.message}`; }
          },
          signOut: () => {
            if (investigations.hasUnsavedChanges() && !window.confirm("Discard unsaved investigation edits and sign out?")) return;
            clearInvestigations();
          },
          confirmDiscard: message => window.confirm(message),
        });
        views.investigations = ["Security investigations", "Review genuine investigation reports, source evidence and linked plant-impact status. No automatic investigation or equipment action."];
        el("investigations-tab").addEventListener("click", () => showView("investigations"));
        window.addEventListener("beforeunload", event => {
          if (investigations.hasUnsavedChanges()) { event.preventDefault(); event.returnValue = ""; }
        });
        if (["#investigations", "#security-review"].includes(window.location.hash)) showView("investigations");
      }
      if (sharedSession) {
        const session = await WaterGuardSession.connect();
        if (!session) {
          note("");
          return;
        }
        accessToken = "server-session"; tokenExpires = session.expiresAt;
        investigationSession = {token: accessToken, expiresAt: tokenExpires};
        el("sign-in").hidden = true; el("sign-out").hidden = false;
        el("workspace-auth-status").textContent = "Signed in to WaterGuard. Each workspace checks its own permissions.";
        note("");
        const admittedGeneration = generation;
        await loadUtilityNavigation();
        if (admittedGeneration !== generation || !accessToken || Date.now() >= tokenExpires) return;
        if (investigations) void investigations.connect();
        if (activeView === "signals") await loadSignals();
        else if (activeView !== "investigations") await refresh();
        syncIQ();
        return;
      }
      if (callback.get("state")?.startsWith("investigations.")) {
        if (!investigationsAuth) throw new Error("Investigations are not enabled.");
        showView("investigations");
        try {
          investigationSession = await investigationsAuth.complete(callback);
          el("workspace-auth-status").textContent = "Signed in for investigations only; evidence access is separate in legacy sign-in mode.";
          await investigations.connect();
        } catch (error) { clearInvestigations(); el("cyber-status").textContent = error.message; }
        return;
      }
      if (callback.has("error")) throw new Error("Entra sign-in did not complete; no access granted.");
      if (callback.has("code")) {
        const session = await evidenceAuth.complete(callback);
        accessToken = session.token; tokenExpires = session.expiresAt;
        if (investigations) { investigationSession = session; await investigations.connect(); }
        if (accessToken !== session.token || Date.now() >= session.expiresAt) return;
        el("sign-in").hidden = true; el("sign-out").hidden = false; await refresh();
        if (accessToken !== session.token || Date.now() >= session.expiresAt) return;
        el("workspace-auth-status").textContent = "Signed in for evidence; investigation access is checked separately.";
        await loadUtilityNavigation();
        if (accessToken !== session.token || Date.now() >= session.expiresAt) return;
        if (activeView === "signals") await loadSignals();
        syncIQ();
      }
    } catch (error) { clear(); note(error.message); }
  }
  el("sign-in").addEventListener("click", signIn);
  el("sign-out").addEventListener("click", async () => {
    if (investigations?.hasUnsavedChanges() && !window.confirm("Discard unsaved investigation edits and sign out?")) return;
    if (sharedSession) {
      try { await WaterGuardSession.signOut(); }
      catch (error) { note(error.message); return; }
    }
    clear(); clearInvestigations(); note(sharedSession
      ? "Signed out of WaterGuard. Other Microsoft sessions were not signed out."
      : "This dashboard session is cleared. Other WaterGuard pages and Microsoft sessions are unchanged.");
  });
  el("refresh").addEventListener("click", () => activeView === "signals" ? loadSignals() : refresh());
  el("synthetic-filter-clear").addEventListener("click", () => {
    syntheticRun = ""; el("synthetic-filter").hidden = true; snapshot = null;
    history.replaceState(null, "", window.location.pathname + window.location.hash);
    generation++; clearSignals();
    el("synthetic-evidence-rows").replaceChildren(); el("synthetic-evidence").hidden = true;
    if (activeView === "signals") loadSignals(); else refresh();
  });
  el("signals-load").addEventListener("click", loadSignals);
  el("iq-load").addEventListener("click", loadIQ);
  el("security-load").addEventListener("click", loadSecurity);
  el("security-family").addEventListener("change", renderSecurity);
  el("knowledge-extract").addEventListener("click", extractKnowledge);
  el("knowledge-search").addEventListener("click", searchKnowledge);
  for (const id of ["knowledge-id", "knowledge-version", "knowledge-file"])
    el(id).addEventListener(id === "knowledge-file" ? "change" : "input", clearKnowledge);
  el("knowledge-query").addEventListener("input", () => { el("knowledge-results").textContent = ""; });
  for (const field of ["iq-asset", "iq-version"]) el(field).addEventListener("input", clearIQ);
  el("case-prepare").addEventListener("click", prepareCase);
  el("case-download").addEventListener("click", downloadCase);
  for (const field of ["case-title", "case-summary"]) el(field).addEventListener("input", () => {
    clearDraft(); syncCaseButtons();
  });
  el("case-impact").addEventListener("change", () => { clearDraft(); syncCaseButtons(); });
  el("window").addEventListener("change", () => {
    clearSecurity();
    clearSignals();
    snapshot = null; renderProcess(); renderCaseSources(); clearIQ(); note("Querying the selected window; prior activity is historical."); refresh();
    if (activeView === "signals") loadSignals();
  });
  const views = {
    process: ["Process overview", "Collected water-process readings and feed health. Actual OpenPLC, simulated water process."],
    signals: ["Monitoring overview", "Plant monitoring and separately authorized security investigations for utility-demo-001. Refreshing reads saved plant results; it does not run an assessment."],
    security: ["Security & activity", "Five existing feeds: Windows Security, Linux authentication/services, firewall, VPN and HMI actions."],
    iq: ["IQ assets & history", "Versioned asset context and cited history. Candidate relationships require review."],
    knowledge: ["Document review", "Extract and inspect unreviewed document candidates. Nothing is published or saved."],
    case: ["Case drafts", "Prepare a source-cited packet for human review. Drafts are not saved or sent."]
  };
  function showView(panel) {
    activeView = panel;
    for (const other of Object.keys(views)) {
      el(`${other}-panel`).hidden = other !== panel;
      el(`${other}-tab`).setAttribute("aria-pressed", String(other === panel));
      el(`${other}-tab`).setAttribute("aria-current", other === panel ? "location" : "false");
    }
    el("view-title").textContent = views[panel][0];
    el("view-description").textContent = views[panel][1];
    el("view-description").hidden = !views[panel][1];
    el("evidence-auth").hidden = panel === "investigations" && !sharedSession;
    el("signals-history").hidden = panel !== "signals";
    el("evidence-toolbar").hidden = panel === "investigations";
    el("refresh").textContent = panel === "signals" ? "Refresh monitoring & concerns" : "Refresh evidence";
    el("notice").hidden = !el("notice").textContent || panel === "investigations" && !sharedSession;
    window.location.hash = "#" + panel;
    if (panel === "signals") loadSignals();
    else if (["process", "case"].includes(panel) && accessToken && !snapshot) refresh();
  }
  for (const panel of Object.keys(views)) el(`${panel}-tab`).addEventListener("click", () => showView(panel));
  const requestedView = window.location.hash.slice(1);
  if (Object.hasOwn(views, requestedView)) showView(requestedView);
  else if (!requestedView) showView("signals");
  window.addEventListener("hashchange", () => {
    const requested = window.location.hash.slice(1);
    const panel = requested === "security-review" ? "investigations" : requested || "signals";
    if (Object.hasOwn(views, panel) && activeView !== panel) showView(panel);
  });
  window.addEventListener("waterguard-signed-out", () => {
    if (!sharedSession) return;
    clear(); clearInvestigations();
    note("Signed out of WaterGuard in another workspace. Microsoft-wide sign-out is separate.");
  });
  window.addEventListener("waterguard-session-unavailable", () => {
    if (sharedSession) note("WaterGuard session verification is unavailable. Access and sign-out are not confirmed; try the requested action again when service is restored.");
  });
  setInterval(() => {
    if (accessToken && Date.now() >= tokenExpires) { clear(); note("Session expired. Sign in again."); }
    if (investigationSession && Date.now() >= investigationSession.expiresAt) clearInvestigations();
    renderProcess(); syncCaseButtons(); syncIQ();
  }, 1000);
  setInterval(() => { if (!caseInFlight) refresh(); if (activeView === "signals") loadSignals(); }, 30000);
  initialize();
}
