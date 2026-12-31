"use strict";
const InvestigationsPanel = (() => {
  const utility = "utility-demo-001";
  const guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  const states = {
    "needs-attention": "Needs attention", "awaiting-human": "Waiting on a person",
    processing: "Processing", waiting: "Waiting for processing",
    "analysis-completed": "Analysis completed", "report-rejected": "Report rejected",
  };
  const stageKeys = ["monitoring", "impact", "coach", "coordination", "exposure"];
  const string = (value, limit) => typeof value === "string" && value.length <= limit;
  const date = value => typeof value === "string" && Number.isFinite(Date.parse(value));
  const utc = value => new Date(value).toISOString().replace("T", " ").replace(".000Z", " UTC").replace("Z", " UTC");
  function validate(value) {
    if (value?.schemaVersion !== "1" || value.utilityId !== utility || !date(value.generatedAt)
        || typeof value.runtime?.enabled !== "boolean" || typeof value.runtime?.notificationsEnabled !== "boolean"
        || !Array.isArray(value.cases) || value.cases.length > 256
        || !Array.isArray(value.limitations) || !value.limitations.every(item => string(item, 1000)))
      throw new Error("Investigation snapshot differs from the authorized utility.");
    const seen = new Set();
    for (const item of value.cases) {
      const key = item.sourceKind + "/" + item.id;
      if (!guid.test(item.id) || item.utilityId !== utility || seen.has(key)
          || !["native-report", "hmi-failed-signins"].includes(item.sourceKind)
          || !Object.hasOwn(states, item.state) || item.active !== !["analysis-completed", "report-rejected"].includes(item.state)
          || item.incidentResolution !== "not-established" || !string(item.title, 200)
          || !["none", "low", "medium", "high", "critical", "not-assessed"].includes(item.severity)
          || ![item.createdAt, item.updatedAt, item.activityStart, item.activityEnd].every(date)
          || !Array.isArray(item.assetIds) || item.assetIds.length > 64 || !item.assetIds.every(id => string(id, 64))
          || !Array.isArray(item.waitingOn) || item.waitingOn.length > 16 || !item.waitingOn.every(x => string(x, 1000))
          || !Array.isArray(item.stages) || item.stages.length > 5
          || new Set(item.stages.map(stage => stage.key)).size !== item.stages.length
          || item.stages.some(stage => !stageKeys.includes(stage.key) || !string(stage.label, 128)
            || !string(stage.status, 128) || !string(stage.summary, 2000)
            || stage.outcome != null && !string(stage.outcome, 128)
            || typeof stage.configured !== "boolean")
          || !Array.isArray(item.notifications) || item.notifications.length > 256
          || item.notifications.some(entry => !string(entry.kind, 128) || !string(entry.status, 128)
            || entry.serviceStatus !== null && !string(entry.serviceStatus, 128))
          || !Array.isArray(item.timeline) || item.timeline.length > 320
          || item.timeline.some(event => event.at !== null && !date(event.at)
            || !string(event.label, 256) || !string(event.detail, 2000)))
        throw new Error("Invalid investigation identity, history or processing status.");
      seen.add(key);
    }
    return value;
  }
  function filtered(cases, {tab = "active", search = "", state = "", source = "", since = "", until = ""}) {
    const query = search.trim().toLowerCase();
    return cases.filter(item => (tab === "history" || item.active)
      && (!state || item.state === state) && (!source || item.sourceKind === source)
      && (!since || item.createdAt.slice(0, 10) >= since) && (!until || item.createdAt.slice(0, 10) <= until)
      && (!query || [item.id, item.title, item.severity, ...item.assetIds,
        ...item.waitingOn].join(" ").toLowerCase().includes(query)));
  }
  function create(document, api, actions) {
    const el = id => document.getElementById("investigation-" + id);
    const node = (tag, text) => { const result = document.createElement(tag); result.textContent = text; return result; };
    const key = item => item.sourceKind + "/" + item.id;
    let generation = 0, connected = false, busy = false, data = null, selected = null, tab = "active", failed = false;
    function detail(item) {
      const view = el("detail"); view.replaceChildren(); view.hidden = !item;
      if (!item) return;
      view.append(node("h3", item.title || "Untitled recorded case"),
        node("p", `${states[item.state]}. Severity: ${item.severity}. Assets: ${item.assetIds.join(", ") || "not mapped"}.`),
        node("h4", "What happened"),
        node("p", `Source activity: ${utc(item.activityStart)} to ${utc(item.activityEnd)}. Last update: ${utc(item.updatedAt)}.`),
        node("p", "Processing status only. Incident resolution and current plant safety are not established."));
      view.append(node("h4", "What needs attention"));
      if (item.waitingOn.length) {
        const list = node("ul", "");
        for (const action of item.waitingOn) list.append(node("li", action));
        view.append(list);
      } else view.append(node("p", item.active
        ? "Processing is ongoing. No human task is recorded in this snapshot; refresh for later status."
        : "No pending human task is recorded. Analysis completion does not establish incident resolution."));
      const evidence = node("details", "");
      evidence.append(node("summary", "Evidence, processing history and delivery"));
      evidence.append(node("h4", "Recorded findings and progress"));
      for (const stage of item.stages) {
        const section = node("section", "");
        section.className = "investigation-stage";
        section.append(node("strong", stage.label + ": " + stage.status));
        if (stage.summary) section.append(node("p", stage.summary));
        else if (stage.outcome) section.append(node("p", `Validated outcome: ${stage.outcome}. Open case review for complete guidance.`));
        else section.append(node("p", "No current validated finding is available."));
        evidence.append(section);
      }
      if (item.notifications.length) {
        evidence.append(node("h4", "Notifications"));
        for (const entry of item.notifications)
          evidence.append(node("p", `${entry.kind}: ${entry.status}${entry.serviceStatus ? " / service " + entry.serviceStatus : ""}.`));
        evidence.append(node("p", "Service acceptance is not proof of inbox receipt."));
      }
      evidence.append(node("h4", "Case timeline"));
      const timeline = node("ol", ""); timeline.className = "investigation-timeline";
      for (const event of item.timeline) {
        const entry = node("li", "");
        entry.append(node("strong", event.label),
          node("p", event.at ? utc(event.at) : "Timestamp not recorded; position is not event chronology."),
          node("p", event.detail));
        timeline.append(entry);
      }
      evidence.append(timeline, node("p", `Source reference: ${item.id} / ${item.sourceKind}`));
      view.append(evidence, node("h4", "Next step"),
        node("p", "Open the saved evidence for this case. Viewing does not run an agent, approve a report or send a notification; changes require separate permission and confirmation."));
      const button = node("button", item.sourceKind === "native-report"
        ? "View saved report" : "View sign-in evidence and review");
      button.type = "button";
      button.addEventListener("click", () => {
        if (!connected || busy || selected !== key(item) || !data?.cases.includes(item)) return;
        if (item.sourceKind === "native-report") actions.openNative(item.id);
        else actions.openAudit(item.id);
      });
      view.append(button);
    }
    function controls() {
      el("refresh").disabled = !connected || busy;
      el("active").setAttribute("aria-pressed", String(tab === "active"));
      el("history").setAttribute("aria-pressed", String(tab === "history"));
    }
    function render() {
      controls();
      const cases = data?.cases || [];
      el("counts").textContent = data ? `${cases.filter(item => item.active).length} active / ${cases.length} stored investigations. History includes ongoing cases.` : "";
      const since = el("since").value, until = el("until").value;
      const invalid = since && until && since > until;
      const list = invalid ? [] : filtered(cases, {tab, search: el("search").value,
        state: el("state").value, source: el("source").value, since, until});
      el("rows").replaceChildren(...list.map(item => {
        const row = node("tr", ""); row.dataset.state = item.state;
        const title = node("td", ""), button = node("button", item.title || "Untitled recorded case");
        button.type = "button"; button.setAttribute("aria-pressed", String(selected === key(item)));
        button.setAttribute("aria-controls", "investigation-detail");
        button.addEventListener("click", () => {
          if (!connected || busy || !data?.cases.includes(item) || actions.beforeSelectionChange?.() === false) return;
          selected = key(item); render(); el("detail").focus?.();
        });
        title.append(button, node("p", item.sourceKind === "native-report" ? "Imported security report" : "HMI sign-in activity"));
        const status = node("td", states[item.state]);
        status.append(node("p", "Severity: " + item.severity));
        const current = item.stages.find(stage => stage.status === "running");
        status.append(node("p", current ? current.label + " running" : item.waitingOn.join("; ") || "Select for details"));
        row.append(title, status, node("td", item.assetIds.join(", ") || "Not mapped"),
          node("td", utc(item.updatedAt)));
        return row;
      }));
      el("empty").textContent = invalid ? "Start date must not follow end date."
        : !data ? busy ? "Loading recorded cases..." : failed ? "Cases unavailable. No zero-case result is assumed."
          : "Sign in with investigation access to see cases."
        : list.length ? "" : tab === "active" && !["search", "state", "source", "since", "until"].some(name => el(name).value)
          && cases.length ? "No active cases in this saved snapshot. Choose History to see previous processing; incident resolution remains unknown."
        : cases.length ? "No investigations match these filters."
        : "No cases have been admitted. This is not proof of no suspicious activity.";
      el("selection").textContent = list.length && !list.some(item => key(item) === selected)
        ? "Select a case to see what happened, what needs attention and its next step." : "";
      detail(list.find(item => key(item) === selected));
    }
    function clear() {
      generation += 1; connected = busy = failed = false; data = selected = null; tab = "active";
      for (const name of ["search", "state", "source", "since", "until"]) el(name).value = "";
      el("health").textContent = "Sign in to load investigation processing and history.";
      el("status").textContent = ""; render();
    }
    async function refresh() {
      if (!connected || busy || actions.beforeSelectionChange?.() === false) return;
      const ticket = ++generation, previous = selected;
      busy = true; failed = false; data = selected = null; render();
      el("health").textContent = "Refreshing recorded status; no current snapshot is available.";
      el("status").textContent = "Loading admitted investigations...";
      try {
        const value = validate(await api("/cyber-review/api/utilities/" + utility + "/investigations"));
        if (ticket !== generation) return;
        data = value; selected = previous;
        el("health").textContent = `Automatic processing: ${value.runtime.enabled ? "enabled" : "paused"}. `
          + `Notifications: ${value.runtime.notificationsEnabled ? "enabled" : "paused"}. `
          + "This snapshot does not establish fresh telemetry or current plant health."
          + (value.runtime.visibility?.status === "uc01-admission-unavailable" ? " Audit intake is unavailable." : "")
          + (value.limitations.length ? " Source limits: " + value.limitations.join(" ") : "");
        el("status").textContent = `Snapshot read at ${value.generatedAt}. Refresh to retrieve later changes; viewing does not invoke agents.`;
      } catch (error) {
        if (ticket === generation) {
          failed = true;
          el("health").textContent = "Investigation status unavailable; previous results have been cleared.";
          el("status").textContent = error.message;
        }
      } finally { if (ticket === generation) { busy = false; render(); } }
    }
    el("refresh").addEventListener("click", refresh);
    for (const name of ["active", "history"]) el(name).addEventListener("click", () => { tab = name; render(); });
    for (const name of ["search", "since", "until"]) el(name).addEventListener("input", render);
    for (const name of ["state", "source"]) el(name).addEventListener("change", render);
    clear();
    return {clear, refresh, connect: () => { connected = true; return refresh(); }};
  }
  return {create, validate, filtered};
})();
if (typeof module !== "undefined") module.exports = InvestigationsPanel;
