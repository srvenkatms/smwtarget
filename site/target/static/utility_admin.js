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
    if (publicationScope === "cloud-configuration") {
      validateDraft(value.draft, utility);
      if (typeof value.viewerIsDraftAuthor !== "boolean" || typeof value.draftMatchesPublished !== "boolean"
          || value.history.length > 16 || value.history.some(item =>
            !Number.isSafeInteger(item.version) || item.version < 1 || item.version > 16)
          || new Set(value.history.map(item => item.version)).size !== value.history.length
          || (value.publishedVersion === null
            ? value.published !== null || value.history.length !== 0 || value.draftMatchesPublished
            : !Number.isSafeInteger(value.publishedVersion) || !value.published
              || value.publishedVersion !== Math.max(...value.history.map(item => item.version)))
          || value.approved && !/^[a-f0-9-]{36}$/.test(value.approvedBy))
        throw new Error("Published configuration response is invalid.");
      if (Object.hasOwn(value, "approvalMode") && (!value.approved
          || !["poc-self-approval", "role-authorized-self-approval"].includes(value.approvalMode)
          || value.approvedBy !== value.draftAuthor))
        throw new Error("Self-approval response is invalid.");
      if (value.published) validateDraft(value.published, utility);
    }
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
    const {plantContext, ...settings} = value || {};
    if (!value || value.schemaVersion !== "1" || value.utilityId !== utility || value.simulation !== true
        || keys(settings) !== "assets,contextVersion,displayName,monitoring,notifications,playbooks,relationships,schemaVersion,simulation,utilityId"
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
    const ids = new Set(), types = ["Tank", "Pump", "Controller", "HMI", "Gateway"];
    for (const asset of value.assets) {
      if (keys(asset) !== "id,label,limits,type" || !/^[a-z][a-z0-9-]{1,63}$/.test(asset.id)
          || ids.has(asset.id) || typeof asset.label !== "string" || !types.includes(asset.type) || !Array.isArray(asset.limits))
        throw new Error("The settings file contains invalid or duplicate equipment.");
      ids.add(asset.id);
      for (const limit of asset.limits) {
        const info = measurements[limit?.tag];
        if (keys(limit) !== "maximum,minimum,tag,unit" || !info || limit.unit !== info[2]
            || !Number.isFinite(limit.minimum) || !Number.isFinite(limit.maximum)
            || limit.minimum < info[3] || limit.maximum > info[4] || limit.minimum >= limit.maximum)
          throw new Error("The settings file contains an invalid equipment measurement or range.");
      }
    }
    if (value.relationships.some(link => keys(link) !== "source,target,type" || !ids.has(link.source)
        || !ids.has(link.target) || !["controls", "fills", "operates", "observes"].includes(link.type))
        || value.playbooks.some(item => keys(item) !== "documentId,version" || typeof item.documentId !== "string"
          || typeof item.version !== "string"))
      throw new Error("The settings file contains an invalid equipment connection or procedure reference.");
    if (Object.hasOwn(value, "plantContext")) {
      if (keys(plantContext) !== "provenance,validFrom" || typeof plantContext.validFrom !== "string"
          || plantContext.validFrom.length > 80 || !/(Z|\+00:00)$/.test(plantContext.validFrom)
          || !Number.isFinite(Date.parse(plantContext.validFrom))
          || typeof plantContext.provenance !== "string" || !plantContext.provenance.trim()
          || plantContext.provenance.length > 1000 || /[\u0000-\u001f]/.test(plantContext.provenance)
          || value.assets.length === 0)
        throw new Error("Included plant context needs equipment, an actual UTC effective date and a source verification reference.");
      const types = {TankLevelPct: "Tank", ClResidual: "Tank", PumpState: "Pump"}, tags = new Set();
      for (const asset of value.assets) for (const limit of asset.limits) {
        if (types[limit.tag] !== asset.type || tags.has(limit.tag))
          throw new Error("Combined context supports one mapping per simulator tank-level, chlorine-residual or pump-status measurement on matching equipment.");
        tags.add(limit.tag);
      }
    }
    return value;
  }
  const measurements = {
    TankLevelPct: ["Tank water level", "%", "percent", 0, 100],
    ClResidual: ["Chlorine residual", "mg/L", "mg/L", 0, 5],
    FlowPctPerMin: ["Flow rate", "% per minute", "percent/minute", 0, 100],
    PumpLowSetpoint: ["Pump start setting (observed)", "%", "percent", 0, 100],
    PumpHighSetpoint: ["Pump stop setting (observed)", "%", "percent", 0, 100],
    ClDoseSetpoint: ["Chlorine dose setting (observed)", "mg/L", "mg/L", 0, 5],
    PumpOverride: ["Pump override status", "status code", "boolean", 0, 1],
    Mode: ["Operating mode", "status code", "enum", 0, 1],
    PumpState: ["Pump running status", "status code", "boolean", 0, 1],
    DoseRate: ["Chlorine dose rate", "mg/L", "mg/L", 0, 5],
  };
  function createEditors(document, changed, error) {
    const el = id => document.getElementById(id);
    let assets = [], connections = [], procedures = [];
    function node(tag, text = "", className = "") {
      const result = document.createElement(tag); result.textContent = text; result.className = className; return result;
    }
    function field(parent, caption, value = "", type = "text") {
      const label = node("label", caption), input = node("input");
      input.type = type; input.value = value; input.required = true;
      input.setAttribute("aria-label", caption); label.append(input); parent.append(label); return input;
    }
    function select(parent, caption, choices, value) {
      const label = node("label", caption), input = node("select");
      input.required = true; input.setAttribute("aria-label", caption);
      for (const [key, text] of choices) { const option = node("option", text); option.value = key; input.append(option); }
      input.value = value; label.append(input); parent.append(label); return input;
    }
    function button(parent, caption, action) {
      const result = node("button", caption, "secondary"); result.type = "button";
      result.addEventListener("click", action); parent.append(result); return result;
    }
    function updateEmpty() {
      el("equipment-empty").hidden = assets.length > 0;
      el("connections-empty").hidden = connections.length > 0;
      el("procedures-empty").hidden = procedures.length > 0;
      el("add-connection").disabled = assets.length < 2;
    }
    function connectionChoices() {
      return [["", "Choose equipment"], ...assets.map(row => [row.id, row.name.value || "Unnamed equipment"])];
    }
    function refreshConnections() {
      for (const row of connections) for (const input of [row.source, row.target]) {
        const selected = input.value;
        input.replaceChildren(...connectionChoices().map(([value, text]) => {
          const option = node("option", text); option.value = value; return option;
        }));
        input.value = selected;
      }
      updateEmpty();
    }
    function limitRow(asset, value) {
      const box = node("div", "", "limit-row");
      const tag = select(box, "What to check", Object.entries(measurements).map(([key, info]) => [key, info[0]]),
        value?.tag || "TankLevelPct");
      const minimum = field(box, "Lowest normal value", value?.minimum ?? "", "number");
      const maximum = field(box, "Highest normal value", value?.maximum ?? "", "number");
      minimum.step = maximum.step = "any";
      const hint = node("p", "", "help"); box.append(hint);
      const units = () => {
        const [, unit, , low, high] = measurements[tag.value];
        minimum.min = maximum.min = low; minimum.max = maximum.max = high;
        hint.textContent = `Values in ${unit}. Supported range: ${low} to ${high}. These settings never change equipment controls.`;
      };
      units();
      const row = {tag, minimum, maximum, box}; asset.limits.push(row);
      tag.addEventListener("change", () => { minimum.value = maximum.value = ""; units(); changed(); });
      button(box, "Remove measurement", () => {
        asset.limits = asset.limits.filter(item => item !== row); box.remove(); changed();
      });
      asset.list.append(box);
    }
    function addAsset(value) {
      if (assets.length >= 64) { error("You can configure up to 64 pieces of equipment."); return; }
      let id = value?.id;
      if (!id) {
        let next = 1; while (assets.some(row => row.id === `equipment-${next}`)) next += 1;
        id = `equipment-${next}`;
      }
      const box = node("article", "", "equipment-card");
      box.append(node("h3", value?.label || "New equipment"));
      const grid = node("div", "", "grid");
      const name = field(grid, "Equipment name", value?.label || ""); name.maxLength = 200;
      const type = select(grid, "Equipment type", [
        ["Tank", "Water tank"], ["Pump", "Pump"], ["Controller", "PLC / controller"],
        ["HMI", "Operator screen"], ["Gateway", "Site gateway"],
      ], value?.type || "Tank");
      box.append(grid, node("p", "Add the measurements and normal ranges you want to monitor.", "help"));
      const list = node("div", "", "measurements"); box.append(list);
      const row = {id, box, name, type, list, limits: []}; assets.push(row);
      for (const limit of value?.limits || []) limitRow(row, limit);
      button(box, "Add measurement", () => {
        if (row.limits.length >= 16) { error("Use up to 16 measurements per piece of equipment."); return; }
        limitRow(row); changed();
      });
      button(box, "Remove equipment", () => {
        if (connections.some(item => item.source.value === id || item.target.value === id)) {
          error("Remove this equipment's connections before removing the equipment."); return;
        }
        assets = assets.filter(item => item !== row); box.remove(); refreshConnections(); changed();
      });
      name.addEventListener("input", () => {
        box.children[0].textContent = name.value || "New equipment"; refreshConnections();
      });
      el("assets").append(box); refreshConnections();
    }
    function addConnection(value) {
      if (connections.length >= 128) { error("You can configure up to 128 connections."); return; }
      const box = node("div", "", "connection-row grid");
      const source = select(box, "From equipment", connectionChoices(), value?.source || "");
      const type = select(box, "Connection", [["", "Choose a connection"], ["fills", "Fills"],
        ["controls", "Controls"], ["operates", "Operates"], ["observes", "Observes"]], value?.type || "");
      const target = select(box, "To equipment", connectionChoices(), value?.target || "");
      const row = {box, source, type, target}; connections.push(row);
      button(box, "Remove connection", () => {
        connections = connections.filter(item => item !== row); box.remove(); updateEmpty(); changed();
      });
      el("relationships").append(box); updateEmpty();
    }
    function addProcedure(value) {
      if (procedures.length >= 32) { error("You can link up to 32 procedures."); return; }
      const box = node("div", "", "grid procedure-row");
      const reference = field(box, "Procedure reference", value?.documentId || "");
      const version = field(box, "Procedure edition", value?.version || "");
      reference.placeholder = "Reference supplied by your administrator";
      reference.pattern = "[a-z][a-z0-9-]{1,63}"; version.placeholder = "For example, 1.0.0";
      version.pattern = "(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)";
      const row = {box, reference, version}; procedures.push(row);
      button(box, "Remove procedure", () => {
        procedures = procedures.filter(item => item !== row); box.remove(); updateEmpty(); changed();
      });
      el("playbooks").append(box); updateEmpty();
    }
    function clear() {
      assets = []; connections = []; procedures = [];
      for (const id of ["assets", "relationships", "playbooks"]) el(id).replaceChildren();
      updateEmpty();
    }
    function read() {
      const equipment = assets.map(row => {
        if (!row.name.value.trim()) throw new Error("Give each piece of equipment a name.");
        const tags = new Set();
        return {id: row.id, label: row.name.value, type: row.type.value, limits: row.limits.map(limit => {
          const info = measurements[limit.tag.value], low = Number(limit.minimum.value), high = Number(limit.maximum.value);
          if (!info || limit.minimum.value === "" || limit.maximum.value === "" || !Number.isFinite(low)
              || !Number.isFinite(high) || low < info[3] || high > info[4] || low >= high)
            throw new Error(`Check the normal range for ${row.name.value}: enter a lower value below the upper value, within the supported range.`);
          if (tags.has(limit.tag.value)) throw new Error(`Choose each measurement only once for ${row.name.value}.`);
          tags.add(limit.tag.value);
          return {tag: limit.tag.value, unit: info[2], minimum: low, maximum: high};
        })};
      });
      const links = connections.map(row => {
        if (!row.source.value || !row.type.value || !row.target.value)
          throw new Error("Choose both pieces of equipment and a connection, or remove the unfinished connection.");
        return {source: row.source.value, type: row.type.value, target: row.target.value};
      });
      return {assets: equipment, relationships: links,
        playbooks: procedures.map(row => ({documentId: row.reference.value, version: row.version.value}))};
    }
    el("add-equipment").addEventListener("click", () => { addAsset(); changed(); });
    el("add-connection").addEventListener("click", () => { addConnection(); changed(); });
    el("add-procedure").addEventListener("click", () => { addProcedure(); changed(); });
    return {clear, read, load(value) {
      clear(); value.assets.forEach(addAsset); value.relationships.forEach(addConnection); value.playbooks.forEach(addProcedure);
    }};
  }
  return {Selection, validateResult, validateDraft, initial, createEditors, measurements};
})();
if (typeof module !== "undefined") module.exports = UtilityAdministration;
if (typeof document !== "undefined") (() => {
  const el = id => document.getElementById(id);
  const basePath = document.body?.dataset.adminBase || "";
  const selection = new UtilityAdministration.Selection();
  let config, token = "", expiry = 0, assignments = [], current = null, dirty = false, busy = false, loaded = false;
  let sharedSession = false;
  let selectedController;
  const procedurePanel = typeof ProcedureManagement === "undefined" ? null : ProcedureManagement.create(document, api, basePath);
  if (typeof UtilitySetup !== "undefined") UtilitySetup.create(document, window);
  const followupPanel = typeof MonitoringFollowup === "undefined" ? null : MonitoringFollowup.create(document, api, basePath);
  const syntheticPanel = typeof SyntheticData === "undefined" ? null : SyntheticData.create(document, api, basePath);
  const note = message => { el("status").textContent = message; };
  const saveError = error => {
    const message = error.status === 409 && /changed[.;]?\s+reload/i.test(error.message)
      ? "A newer version of these settings is already saved. Copy your edits before reloading."
      : error.message;
    el("save-state").textContent = `Save needs attention: ${message}`;
    note(`${message} Your edits are still on this page. Copy them before reloading to check the saved settings.`);
  };
  const changed = () => {
    dirty = true; el("save-state").textContent = "Unsaved changes";
    el("review-confirmed").checked = false; buttons();
  };
  const editors = UtilityAdministration.createEditors(document, changed, note);
  const permissions = () => assignments.find(item => item.utilityId === selection.utility)?.permissions || [];
  function buttons() {
    const allowed = permissions(), editing = token && loaded && allowed.includes("edit") && !busy;
    el("editor").disabled = !editing;
    el("context-valid-from").required = el("context-provenance").required = el("include-plant-context").checked;
    el("reload").disabled = !token || !selection.utility || busy;
    el("approve").disabled = !current || dirty || busy || !config?.actions?.includes("approve") || !allowed.includes("approve") || current.approved;
    const cloudPublication = config?.publicationScope === "cloud-configuration";
    const ownReviewBlocked = current?.viewerIsDraftAuthor
      && !(cloudPublication && (allowed.includes("approve-own-poc") || allowed.includes("approve-own")));
    if (ownReviewBlocked || cloudPublication && !el("review-confirmed").checked)
      el("approve").disabled = true;
    el("review-confirmed").disabled = !current || dirty || busy || current.approved
      || ownReviewBlocked || !allowed.includes("approve");
    el("publish").disabled = !current || dirty || busy || !config?.actions?.includes("publish") || !allowed.includes("publish") || !current.approved;
    el("restore").disabled = !current || busy || !config?.actions?.includes("restore") || !allowed.includes("edit") || !current.history.length;
    el("history-version").disabled = !current || busy || !current.history.length;
    el("view-version").disabled = !current || busy || !current.history.length;
    el("publication-state").textContent = !current ? "Choose a utility to review its saved settings."
      : config.publicationScope === "cloud-draft"
      ? `${current.utilityId}. Saved settings revision ${current.revision}. Review and publication are not available here.`
      : `${current.utilityId}. Saved settings revision ${current.revision}. ${current.publishedVersion ? `Published version ${current.publishedVersion}. ` : "No published version yet. "}${
        dirty ? "Unsaved edits must be saved before review."
        : current.approved ? current.approvalMode
          ? `Saved draft ${current.approvalMode === "poc-self-approval" ? "POC " : ""}self-approved (not independently reviewed) and ready to publish.`
          : "Saved draft approved and ready to publish."
        : current.draftMatchesPublished ? "The saved draft matches the published version."
        : "Saved draft is awaiting approval."} ${
        current.draft.plantContext ? "Plant context is included; approval and publication cover both."
        : "Plant context is not included; legacy context review/pins are still required."} Publishing does not change deployed runtime activation.`;
    el("review-help").textContent = !current ? ""
      : config.publicationScope === "cloud-draft" ? "Saved drafts do not activate monitoring."
      : current.approved ? "Review recorded. An authorized publisher can publish these saved settings."
      : current.draftMatchesPublished ? "The published copy is unchanged. Edit and save settings to prepare another version."
      : current.viewerIsDraftAuthor && !ownReviewBlocked
        ? `${allowed.includes("approve-own-poc") ? "POC self-review" : "Role-authorized self-review"} is enabled for your account on this utility. Review and confirm the saved version; this is not independent review.`
      : current.viewerIsDraftAuthor ? "Another authorized reviewer must approve changes you saved. Reload saved settings after their review."
      : !allowed.includes("approve") ? "Your account is not assigned to approve this utility."
      : "Review the saved settings above, then confirm the review before approving.";
  }
  function clearFields(procedureMessage) {
    procedurePanel?.clear(procedureMessage);
    followupPanel?.clear();
    syntheticPanel?.clear();
    current = null; dirty = false; loaded = false;
    el("configuration").reset();
    el("include-plant-context").checked = false;
    el("context-valid-from").value = el("context-provenance").value = "";
    editors.clear();
    el("version").textContent = "Choose a utility to get started.";
    el("save-state").textContent = "No settings loaded";
    el("history").replaceChildren();
    el("history-version").replaceChildren();
    el("review-confirmed").checked = false;
    el("published-preview").replaceChildren();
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
    el("include-plant-context").checked = Object.hasOwn(value, "plantContext");
    el("context-valid-from").value = value.plantContext?.validFrom || "";
    el("context-provenance").value = value.plantContext?.provenance || "";
    el("enabled").checked = value.monitoring.enabled;
    el("interval").value = value.monitoring.intervalSeconds;
    el("trend").value = value.monitoring.trendMinutes;
    el("freshness").value = value.monitoring.freshnessSeconds;
    el("maintenance").value = value.monitoring.maintenanceNote;
    for (const [id, label] of [["interval", "seconds"], ["trend", "minutes"], ["freshness", "seconds"]]) {
      const input = el(id), selected = String(value.monitoring[{interval: "intervalSeconds", trend: "trendMinutes", freshness: "freshnessSeconds"}[id]]);
      if (!Array.from(input.options).some(option => option.value === selected)) {
        const option = document.createElement("option"); option.value = selected;
        option.textContent = `${selected} ${label} (saved setting)`; input.append(option);
      }
      input.value = selected;
    }
    editors.load(value);
    el("recipients").value = value.notifications.recipients.join("\n");
    el("acknowledgement").value = value.notifications.acknowledgementMinutes;
  }
  function formValue() {
    const value = {schemaVersion: "1", utilityId: selection.utility, displayName: el("display-name").value,
      simulation: true, contextVersion: el("context-version").value,
      ...editors.read(),
      monitoring: {enabled: el("enabled").checked, intervalSeconds: Number(el("interval").value),
        trendMinutes: Number(el("trend").value), freshnessSeconds: Number(el("freshness").value),
        maintenanceNote: el("maintenance").value},
      notifications: {channel: "email", recipients: el("recipients").value.split(/\r?\n/).map(x => x.trim()).filter(Boolean),
        acknowledgementMinutes: Number(el("acknowledgement").value)}};
    if (el("include-plant-context").checked) {
      if (config?.combinedContextPublication !== true)
        throw new Error("Combined plant-context publication is unavailable in this environment.");
      value.plantContext = {validFrom: el("context-valid-from").value, provenance: el("context-provenance").value};
    }
    return UtilityAdministration.validateDraft(value, selection.utility);
  }
  function render(value) {
    current = UtilityAdministration.validateResult(value, selection.utility, config.publicationScope); dirty = false;
    populate(value.draft);
    loaded = true;
    el("version").textContent = `${value.draft.displayName} (${value.utilityId})`;
    const selected = Array.from(el("utility").options).find(option => option.value === value.utilityId);
    if (selected) selected.textContent = `${value.draft.displayName} (${value.utilityId})`;
    el("save-state").textContent = `Saved - revision ${value.revision}`;
    el("review-confirmed").checked = false;
    el("history").replaceChildren(...value.audit.map(entry => {
      const item = document.createElement("li");
      const action = {create: "Utility settings created", save: "Settings saved", approve: "Draft reviewed",
        "approve-own-poc": "Draft POC self-approved (not independent review)",
        "approve-own": "Draft self-approved under assigned role (not independent review)",
        publish: "Development version published", restore: "Earlier version restored"}[entry.action] || "Settings updated";
      item.textContent = `${action} - ${new Date(entry.recorded_at).toLocaleString()} (revision ${entry.revision})`;
      return item;
    }));
    el("history-version").replaceChildren(...value.history.map(item => {
      const option = document.createElement("option"); option.value = item.version;
      option.textContent = `Version ${item.version} - ${item.recorded_at}${
        item.approvalMode ? ` - ${item.approvalMode === "poc-self-approval" ? "POC " : ""}self-approved` : ""}`; return option;
    }));
    showPublished(value.published, value.publishedVersion);
    buttons();
  }
  function showPublished(value, version) {
    const target = el("published-preview");
    target.replaceChildren();
    if (!value) {
      const empty = document.createElement("p"); empty.textContent = "No published settings yet.";
      target.append(empty); return;
    }
    UtilityAdministration.validateDraft(value, selection.utility);
    const heading = document.createElement("h3"); heading.textContent = `Published version ${version} (read-only)`;
    const list = document.createElement("ul");
    const line = text => { const item = document.createElement("li"); item.textContent = text; list.append(item); };
    const approvalMode = current?.history.find(item => item.version === version)?.approvalMode;
    if (approvalMode)
      line(`Approval: ${approvalMode === "poc-self-approval" ? "POC " : "role-authorized "}self-approved; not independently reviewed.`);
    line(`Utility: ${value.displayName}`);
    for (const asset of value.assets) {
      line(`Equipment: ${asset.label} (${asset.type})`);
      for (const limit of asset.limits)
        line(`${asset.label} - ${UtilityAdministration.measurements[limit.tag][0]}: ${limit.minimum} to ${limit.maximum} ${UtilityAdministration.measurements[limit.tag][1]}`);
    }
    const names = new Map(value.assets.map(asset => [asset.id, asset.label]));
    for (const link of value.relationships)
      line(`${names.get(link.source)} ${link.type} ${names.get(link.target)}`);
    line(`Check every ${value.monitoring.intervalSeconds} seconds; compare ${value.monitoring.trendMinutes} minutes; readings old after ${value.monitoring.freshnessSeconds} seconds.`);
    line(`Handover note: ${value.monitoring.maintenanceNote || "None"}`);
    line(`Intended email recipients: ${value.notifications.recipients.join(", ") || "None"}; acknowledgement within ${value.notifications.acknowledgementMinutes} minutes. No emails are sent.`);
    line(`Context edition: ${value.contextVersion}`);
    if (value.plantContext) {
      line(`Plant context included in this immutable version; mappings valid from ${value.plantContext.validFrom}.`);
      line(`Mapping source checked: ${value.plantContext.provenance}`);
    } else line("Plant context not included; separate legacy review pins are required.");
    for (const procedure of value.playbooks) line(`Procedure: ${procedure.documentId}, edition ${procedure.version}`);
    target.append(heading, list);
  }
  async function api(path, body, signal) {
    if (!token || Date.now() >= expiry) { clearSession(); throw new Error("Session expired. Sign in again."); }
    const options = {method: body ? "POST" : "GET",
      headers: {Authorization: `Bearer ${token}`, ...(body ? {"Content-Type": "application/json"} : {})},
      body: body ? JSON.stringify(body) : undefined, credentials: "omit", cache: "no-store",
      redirect: "error", signal: signal || AbortSignal.timeout(20000)};
    const response = await fetch(path, sharedSession ? WaterGuardSession.options(options) : options);
    if (response.status === 401 && !sharedSession) { clearSession(); throw new Error("Authentication rejected. Sign in again."); }
    if (Date.now() >= expiry) { clearSession(); throw new Error("Session expired during request."); }
    const value = await response.json();
    if (!response.ok) {
      const denied = sharedSession && [401, 403].includes(response.status);
      const error = new Error(denied
        ? "Signed in to WaterGuard, but Administration access is denied. An assigned administrator role and utility grant are required; signing in again does not grant permission."
        : value.error || `Request failed (${response.status}).`);
      error.status = response.status; throw error;
    }
    return value;
  }
  const path = utility => `${basePath}/api/configuration/utilities/${encodeURIComponent(utility)}`;
  async function load() {
    const ticket = selection.select(el("utility").value);
    selectedController?.abort(); selectedController = new AbortController();
    clearFields(ticket.utility ? "Loading the selected utility's procedure access..."
      : "Choose a utility to check operating procedure access.");
    if (!ticket.utility) return;
    note(`Loading ${ticket.utility}...`);
    try {
      const value = await api(path(ticket.utility), undefined,
        AbortSignal.any([selectedController.signal, AbortSignal.timeout(20000)]));
      if (!selection.accepts(ticket)) return;
      render(value); note("Your saved settings are ready to edit.");
    } catch (error) {
      if (!selection.accepts(ticket)) return;
      if (error.status === 404) {
        populate(UtilityAdministration.initial(ticket.utility));
        loaded = true; buttons();
        el("save-state").textContent = "Not saved yet";
        note("Set up this utility below, then choose Save plant settings draft.");
      } else {
        clearFields();
        note(error.message);
        // A failed read must never become an apparent new-utility draft.
        el("editor").disabled = true;
      }
    }
    if (selection.accepts(ticket) && config?.procedureLibraryEnabled)
      await procedurePanel?.connect(ticket.utility, permissions());
    if (loaded && selection.accepts(ticket) && config?.syntheticDataEnabled)
      await syntheticPanel?.connect(ticket.utility, permissions());
    if (loaded && selection.accepts(ticket) && config?.monitoringFollowupEnabled && followupPanel) {
      const target = MonitoringFollowup.target(window.location.hash);
      followupPanel?.connect(ticket.utility, permissions(), target?.utility === ticket.utility ? target.caseId : "");
    }
  }
  async function mutate(action, configuration) {
    if (busy) return;
    if (action === "approve" && current?.draft.plantContext
        && (dirty || !el("review-confirmed").checked)) {
      note("Review both the saved plant context and settings, then confirm the review before approving.");
      return;
    }
    const ticket = selection.ticket();
    busy = true; buttons(); el("utility").disabled = true;
    el("save-state").textContent = action === "approve" ? "Approving saved settings..."
      : action === "publish" ? "Publishing reviewed version..." : "Saving plant settings draft...";
    try {
      const body = {expectedRevision: current?.revision || 0};
      if (configuration) body.configuration = configuration;
      if (action === "approve" && current?.draft.plantContext) body.contextReviewed = true;
      const value = await api(`${path(ticket.utility)}/${action}`, body);
      if (!selection.accepts(ticket)) return;
      render(value); note(action === "save" || action === "create"
        ? "Plant settings draft saved. Review and publication are separate; runtime activation is unchanged."
        : action === "approve" ? "Saved settings approved. An authorized publisher can now publish this version."
        : action === "publish" ? `Version ${value.publishedVersion} published. Deployed runtime activation is unchanged.`
        : "Earlier settings restored as a draft. A new review is required; the published version is unchanged.");
    } catch (error) {
      if (selection.accepts(ticket)) {
        dirty = true;
        saveError(error);
      }
    } finally { busy = false; el("utility").disabled = !token; buttons(); }
  }
  const base64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  async function signIn(returnTo = "") {
    try {
      if (sharedSession) { WaterGuardSession.signIn(); return; }
      if (!config || !window.isSecureContext) throw new Error("Secure configuration unavailable.");
      const verifier = base64(crypto.getRandomValues(new Uint8Array(32)));
      const state = base64(crypto.getRandomValues(new Uint8Array(32)));
      const challenge = base64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
      const fragment = typeof returnTo === "string" && returnTo ? returnTo : window.location.hash;
      sessionStorage.setItem("target-admin-pkce", JSON.stringify({verifier, state, createdAt: Date.now(),
        returnTo: typeof UtilitySetup !== "undefined" && (UtilitySetup.sections.includes(fragment?.slice(1))
          || UtilitySetup.destination(fragment)) ? fragment : ""}));
      const query = new URLSearchParams({client_id: config.clientId, response_type: "code",
        redirect_uri: config.redirectUri, response_mode: "query", scope: config.scope,
        code_challenge: challenge, code_challenge_method: "S256", state});
      window.location.assign(`https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/authorize?${query}`);
    } catch (error) { note(error.message); }
  }
  async function loadAssignments(pending) {
    const destination = typeof UtilitySetup === "undefined" ? null : UtilitySetup.destination(pending.returnTo);
    if (destination) { window.location.replace(destination); return; }
    const body = await api(`${basePath}/api/configuration/utilities`);
    if (!Array.isArray(body.utilities) || body.utilities.some(item => !/^[a-z][a-z0-9-]{1,63}$/.test(item.utilityId)
        || !Array.isArray(item.permissions))) throw new Error("Invalid utility assignments.");
    assignments = body.utilities;
    el("utility").replaceChildren(...assignments.map(item => {
      const option = document.createElement("option"); option.value = item.utilityId;
      option.textContent = item.displayName || item.utilityId.replace(/^utility-/, "Utility "); return option;
    }));
    const followupTarget = followupPanel && MonitoringFollowup.target(pending.returnTo);
    el("utility").value = followupTarget && assignments.some(item => item.utilityId === followupTarget.utility)
      ? followupTarget.utility : assignments[0]?.utilityId || "";
    el("utility").disabled = false; el("sign-in").hidden = true; el("sign-out").hidden = false;
    if (followupTarget) window.location.hash = pending.returnTo;
    await load();
    if ((typeof UtilitySetup !== "undefined" && UtilitySetup.sections.includes(pending.returnTo?.slice(1)))
        || ["#publication", "#procedure-library"].includes(pending.returnTo)
        || config.cyberReviewEnabled && pending.returnTo === "#security-review")
      window.location.hash = pending.returnTo;
  }
  async function initialize() {
    const callback = new URLSearchParams(window.location.search);
    if (window.location.search) history.replaceState(null, "", window.location.pathname + window.location.hash);
    try {
      const result = await fetch(`${basePath}/admin-config`, {cache: "no-store", credentials: "omit", redirect: "error",
        signal: AbortSignal.timeout(20000)});
      if (!result.ok) throw new Error("Administration configuration unavailable.");
      config = await result.json();
      if (config.tenantId !== "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf"
          || config.origin !== window.location.origin || config.runtimeActivation !== "not-connected"
          || !["local-development", "cloud-draft", "cloud-configuration"].includes(config.publicationScope)
          || config.basePath !== basePath || config.redirectUri !== config.origin + basePath + "/"
          || !/^[a-f0-9-]{36}$/.test(config.clientId)
          || !/^api:\/\/[a-f0-9-]{36}\/Configuration\.Manage$/.test(config.scope))
        throw new Error("Unexpected administration scope/origin.");
      el("sign-in").disabled = false;
      sharedSession = config.authMode === "server-session";
      if (sharedSession) {
        el("sign-out").textContent = "Sign out of WaterGuard";
        const session = await WaterGuardSession.connect();
        if (!session) { note("Sign in once to WaterGuard to open assigned workspaces."); return; }
        token = "server-session"; expiry = session.expiresAt;
        el("sign-in").hidden = true; el("sign-out").hidden = false;
        try { await loadAssignments({returnTo: window.location.hash}); }
        catch (error) { note(error.message); procedurePanel?.clear("Operating procedures unavailable: " + error.message); }
        return;
      }
      if (callback.has("error")) throw new Error("Entra sign-in did not complete.");
      if (!callback.has("code")) { note("Sign in to choose a utility and manage its settings."); return; }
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
      await loadAssignments(pending);
    } catch (error) { clearSession(); note(error.message); }
  }
  el("sign-in").addEventListener("click", signIn);
  async function signOut() {
    if (dirty && !window.confirm("Discard unsaved settings and sign out of WaterGuard?")) return;
    if (sharedSession) {
      try { await WaterGuardSession.signOut(); }
      catch (error) { note(error.message); return; }
    }
    clearSession(); note(sharedSession ? "Signed out of WaterGuard; other Microsoft sessions unchanged."
      : "This page session is cleared. Other WaterGuard pages and Microsoft sessions are unchanged.");
  }
  el("sign-out").addEventListener("click", signOut);
  window.addEventListener("waterguard-signed-out", () => {
    if (!sharedSession) return;
    clearSession(); note("Signed out of WaterGuard in another workspace. Copy any unsaved edits before leaving.");
  });
  window.addEventListener("waterguard-session-unavailable", () => {
    if (sharedSession) note("WaterGuard session verification is unavailable. Your edits remain here; access and sign-out are not confirmed.");
  });
  async function reloadWithWarning() {
    if (dirty && !window.confirm("You have unsaved changes. Discard them and load saved settings?")) {
      el("utility").value = selection.utility; return;
    }
    await load();
  }
  el("utility").addEventListener("change", reloadWithWarning);
  el("reload").addEventListener("click", reloadWithWarning);
  el("configuration").addEventListener("input", changed);
  window.addEventListener("beforeunload", event => {
    if (dirty) { event.preventDefault(); event.returnValue = ""; }
  });
  el("configuration").addEventListener("submit", event => {
    event.preventDefault();
    try { mutate(current ? "save" : "create", formValue()); } catch (error) { saveError(error); }
  });
  el("approve").addEventListener("click", () => mutate("approve"));
  el("publish").addEventListener("click", () => mutate("publish"));
  el("review-confirmed").addEventListener("change", buttons);
  el("view-version").addEventListener("click", async () => {
    const ticket = selection.ticket(), version = el("history-version").value;
    try {
      const value = await api(`${path(ticket.utility)}/versions/${encodeURIComponent(version)}`);
      if (!selection.accepts(ticket) || el("history-version").value !== version) return;
      if (value.utilityId !== ticket.utility || value.version !== Number(version)
          || value.publicationScope !== config.publicationScope)
        throw new Error("Published version differs from the selected utility or version.");
      showPublished(value.configuration, value.version);
    } catch (error) { if (selection.accepts(ticket)) note(error.message); }
  });
  el("restore").addEventListener("click", async () => {
    const ticket = selection.ticket(), version = el("history-version").value;
    if (!window.confirm(`Replace the current draft with version ${version}? Copy any unsaved edits first. The published version will not change; a new review is required.`)) return;
    try {
      const value = await api(`${path(ticket.utility)}/versions/${encodeURIComponent(version)}`);
      if (!selection.accepts(ticket)) return;
      if (value.utilityId !== ticket.utility || value.configuration?.utilityId !== ticket.utility
          || value.version !== Number(version) || value.publicationScope !== config.publicationScope)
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
      populate(value); changed();
      note("Backup opened in this form only. Choose Save plant settings draft to save it; review and publication are separate.");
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
