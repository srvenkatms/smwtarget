"use strict";
const OperationsDashboard = (() => {
  const history = typeof module !== "undefined" ? require("./monitoring_history.js") : MonitoringHistory;
  const guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  const pending = ["pending-eligibility", "pending-mon07", "running", "recovery-authorized"];
  function inventory(value, utility) {
    history.validate(value, utility);
    if (!Array.isArray(value.cases) || value.cases.length !== value.caseCount
        || new Set(value.cases.map(row => row.id)).size !== value.cases.length
        || value.cases.some(row => !guid.test(row.id) || typeof row.issueType !== "string"
          || !row.issueType || row.issueType.length > 160
          || !["low", "medium", "high", "critical"].includes(row.severity)
          || !history.formatTime(row.firstObservedAt) || !history.formatTime(row.lastObservedAt)
          || Date.parse(row.firstObservedAt) > Date.parse(row.lastObservedAt)
          || Date.parse(row.lastObservedAt) > Date.parse(value.generatedAt) + 60000
          || typeof row.followupStatus !== "string" || row.followupStatus.length > 128
          || !["recorded", "not-recorded"].includes(row.humanReview)
          || row.incidentResolution !== "not-established"))
      throw new Error("Case inventory differs from the selected utility or retained source.");
    return value;
  }
  function bounded(value, hours) {
    if (![24, 168, 720].includes(hours)) throw new Error("Unsupported retained case window.");
    const end = Date.parse(value.generatedAt), start = end - hours * 3600000;
    return value.cases.filter(row => Date.parse(row.lastObservedAt) >= start && Date.parse(row.lastObservedAt) <= end)
      .sort((a, b) => Date.parse(b.lastObservedAt) - Date.parse(a.lastObservedAt) || a.id.localeCompare(b.id));
  }
  function trend(value) {
    const end = new Date(value.generatedAt); end.setUTCHours(0, 0, 0, 0);
    return Array.from({length:7}, (_, index) => {
      const start = end.getTime() - (6 - index) * 86400000;
      return {day:new Date(start).toISOString().slice(0, 10), count:value.cases.filter(row =>
        Date.parse(row.lastObservedAt) >= start && Date.parse(row.lastObservedAt) < start + 86400000
        && Date.parse(row.lastObservedAt) <= Date.parse(value.generatedAt)).length};
    });
  }
  function evidence(value, utility) {
    if (value?.schemaVersion !== "1" || value.utilityId !== utility || value.windowMinutes !== 60
        || !history.formatTime(value.generatedAt) || !Array.isArray(value.records) || value.records.length > 1000
        || value.records.some(row => row.utilityId !== utility)
        || !Array.isArray(value.health) || value.health.length > 1000
        || !Array.isArray(value.sourceErrors) || !Array.isArray(value.coverage)
        || value.health.some(row => typeof row.kind !== "string" || typeof row.assetId !== "string"
          || !["fresh", "stale", "unavailable", "collection-error", "no-records-in-window"].includes(row.status)
          || row.lastObservedAt !== null && !history.formatTime(row.lastObservedAt)))
      throw new Error("Evidence differs from the selected utility or latest 60-minute read.");
    if (value.process && (!value.records.some(row => row.eventId === value.process.eventId && row.kind === "process")
        || !history.formatTime(value.process.observedAt) || value.process.utilityId !== utility
        || !["TankLevelPct", "ClResidual", "PumpState"].every(key => Number.isFinite(value.process.payload?.[key]))))
      throw new Error("Process observation is not supported by scoped evidence.");
    return value;
  }
  function security(value, utility, hours) {
    const count = number => Number.isInteger(number) && number >= 0 && number <= 500;
    const statuses = ["records-returned", "no-alerts-in-query", "truncated", "not-configured", "unauthorized", "unavailable"];
    if (value?.schemaVersion !== "1" || value.utilityId !== utility || value.windowHours !== hours
        || !history.formatTime(value.generatedAt) || value.generatedAt !== value.windowEnd
        || !history.formatTime(value.windowStart)
        || Date.parse(value.windowEnd) - Date.parse(value.windowStart) !== hours * 3600000
        || !["queried", "partial"].includes(value.status)
        || value.coverage?.status !== "bounded-source-inventory" || value.coverage.perSourceLimit !== 250
        || !Array.isArray(value.coverage.limitations) || value.coverage.limitations.some(item => typeof item !== "string")
        || !Array.isArray(value.sources) || value.sources.length !== 2
        || new Set(value.sources.map(item => item.source)).size !== 2
        || value.sources.some(item => !["sentinel", "defender"].includes(item.source) || !statuses.includes(item.status)
          || typeof item.truncated !== "boolean" || typeof item.timeBasis !== "string"
          || typeof item.provenance?.service !== "string" || typeof item.provenance?.collection !== "string"
          || item.count !== null && (!count(item.count) || item.count > 250)
          || item.observedCount !== null && (!count(item.observedCount) || item.observedCount > 250)
          || ["records-returned", "no-alerts-in-query"].includes(item.status)
            && (item.count !== item.observedCount || item.count === null || item.truncated
              || (item.status === "no-alerts-in-query") !== (item.count === 0))
          || item.status === "truncated" && (item.count !== null || item.observedCount === null || !item.truncated)
          || ["not-configured", "unauthorized", "unavailable"].includes(item.status)
            && (item.count !== null || item.observedCount !== null))
        || !count(value.observedTotal) || !count(value.crossSourceDuplicatesRemoved)
        || value.sources.reduce((sum, source) => sum + (source.observedCount ?? 0), 0)
          - value.crossSourceDuplicatesRemoved !== value.observedTotal
        || (value.status === "queried") !== value.sources.every(item => item.count !== null)
        || (value.status === "queried" ? value.total !== value.observedTotal : value.total !== null))
      throw new Error("Security alerts differ from the authorized utility, window or bounded source contract.");
    return value;
  }
  function create(document, utility, read, current, readSecurity = null) {
    const el = name => document.getElementById("operations-" + name);
    const node = (tag, text) => { const item = document.createElement(tag); item.textContent = text; return item; };
    const row = cells => { const item = node("tr", ""); item.append(...cells.map(cell => {
      const td = node("td", ""); td.append(typeof cell === "string" ? node("span", cell) : cell); return td;
    })); return item; };
    const shortTime = value => new Date(value).toISOString().slice(11, 16) + " UTC";
    const windowLabel = hours => hours === 24 ? "Last 24 h" : `Last ${hours / 24} days`;
    let epoch = 0, securityEpoch = 0, busy = false, saved = null, filter = "all";
    function clear(message = "Sign in") {
      epoch++; securityEpoch++; busy = false; saved = null;
      for (const name of ["concerns", "high", "review", "pending", "fresh", "tank", "chlorine", "pump"])
        el(name).textContent = "--";
      for (const name of ["cases", "feeds", "agents", "trend"]) el(name).replaceChildren();
      for (const name of ["tank", "chlorine", "pump"]) el(name + "-note").textContent = "No authorized observation.";
      el("cases-status").textContent = "Not queried";
      el("coverage").textContent = "Coverage not established. No rows is not a health verdict.";
      el("evidence-status").textContent = "Not queried.";
      el("evidence-coverage").textContent = "Source coverage not queried. Missing data is not a health verdict.";
      el("process-status").textContent = "Not queried";
      el("process-coverage").textContent = "Latest 60-minute evidence read, independent of the case / security window. No outflow tag or individual pump schedule is available.";
      el("security-count").textContent = "--";
      el("security-count-note").textContent = "Separately authorized, bounded alert inventory.";
      el("security-status").textContent = message;
      el("security-sources").replaceChildren();
      el("security-coverage").replaceChildren();
      el("status").textContent = message; el("refresh").disabled = true;
    }
    function renderCases() {
      if (!saved || !current()) return;
      const cases = bounded(saved, Number(el("window").value));
      el("concerns").textContent = String(cases.length);
      el("high").textContent = String(cases.filter(item => ["high", "critical"].includes(item.severity)).length);
      el("review").textContent = String(cases.filter(item => item.followupStatus === "awaiting-human-review"
        && item.humanReview === "not-recorded").length);
      el("pending").textContent = String(cases.filter(item => pending.includes(item.followupStatus)).length);
      el("cases").replaceChildren();
      el("cases-status").textContent = filter === "security"
        ? "Open Cases for security cases"
        : filter === "combined" ? "No verified cyber-physical classification"
          : cases.length ? `${cases.length} plant concerns`
            : "No concerns in window";
      if (["all", "plant"].includes(filter)) for (const item of cases) {
        const link = node("a", "Case " + item.id.slice(0, 8) + "..." + item.id.slice(-4));
        link.href = "/cases/?" + new URLSearchParams({utilityId:utility, source:"monitoring", caseId:item.id});
        link.setAttribute("aria-label", "Open retained Monitoring case " + item.id);
        link.title = item.id;
        const severity = node("span", item.severity); severity.className = "operations-pill";
        severity.setAttribute("data-severity", item.severity);
        el("cases").append(row([link, history.issueLabel(item.issueType) + " / " + history.formatTime(item.lastObservedAt),
          "Plant monitoring", severity, history.statusLabel(item.followupStatus) + (item.humanReview === "recorded" ? " / human review recorded" : ""),
          "Not available"]));
      }
      const start = new Date(Date.parse(saved.generatedAt) - Number(el("window").value) * 3600000).toISOString();
      el("coverage").textContent = `Filtered by last observed time: ${history.formatTime(start)} through ${
        history.formatTime(saved.generatedAt)}. ${saved.caseCount} cases in the retained document (maximum 128); ${
        saved.coverage.firstObservedAt ? "earliest retained observation " + history.formatTime(saved.coverage.firstObservedAt) + "." : "no retained observations."
        } Partial source coverage; prior archival/deletion and incident resolution are unknown. No concerns is not a health verdict. Dashboard ignores any selected simulation run.`;
      el("agents").replaceChildren(row(["Monitoring follow-up", cases[0]?.followupStatus || "No recorded state", "Unknown"]),
        ...["Historical plant assessment", "Operator Coach", "Response Coordinator", "Exposure Assessor"].map(name =>
          row([name, "Not available", "Unknown"])));
      const days = trend(saved), max = Math.max(1, ...days.map(day => day.count));
      el("trend").replaceChildren(...days.map(day => {
        const column = node("div", ""); column.className = "operations-trend-column";
        const bar = node("div", ""); bar.className = "operations-trend-bar"; bar.style.height = (day.count / max * 70) + "px";
        const dayLabel = new Intl.DateTimeFormat("en", {weekday:"short", timeZone:"UTC"})
          .format(new Date(day.day + "T00:00:00Z"));
        column.append(node("span", String(day.count)), bar, node("span", dayLabel));
        column.setAttribute("aria-label", `${day.day} UTC: ${day.count} retained plant cases`); return column;
      }));
    }
    function renderEvidence(value) {
      el("evidence-status").textContent = "Last 60 min | " + (value.sourceErrors.length ? "Partial" : shortTime(value.generatedAt));
      el("evidence-coverage").textContent = `Latest 60-minute read at ${history.formatTime(value.generatedAt)}.${
        value.sourceErrors.length ? " Partial; unavailable sources: " + value.sourceErrors.join(", ") + "." : ""
        } Independent of retained case window; source limits may omit records.`;
      el("feeds").replaceChildren(...value.health.map(item => {
        const source = node("details", "");
        const name = item.assetId.split("/").at(-1) || item.assetId;
        source.append(node("summary", item.kind + " / " + name), node("p", item.assetId));
        source.title = item.assetId;
        return row([source, item.status.replaceAll("-", " "), history.formatTime(item.lastObservedAt) || "No record"]);
      }));
      el("fresh").textContent = value.health.length && !value.sourceErrors.length
        ? `${value.health.filter(item => item.status === "fresh").length} / ${value.health.length}` : "--";
      const process = value.process;
      if (!process) {
        el("process-status").textContent = value.sourceErrors.includes("process") ? "Read unavailable" : "Waiting for data | Last 60 min";
        el("process-coverage").textContent += " No process observation returned; coverage gap, not a healthy result.";
        for (const name of ["tank", "chlorine", "pump"])
          el(name + "-note").textContent = "No reading returned.";
        return;
      }
      el("process-status").textContent = `${shortTime(process.observedAt)} | ${process.freshness}`;
      el("tank").textContent = process.payload.TankLevelPct + " %";
      el("chlorine").textContent = process.payload.ClResidual + " mg/L";
      el("pump").textContent = String(process.payload.PumpState);
      for (const name of ["tank", "chlorine", "pump"]) el(name + "-note").textContent =
        `${history.formatTime(process.observedAt)} / ${process.freshness} at query / ${process.delivery}. Lab water process is simulated. Not a health verdict.`;
    }
    async function loadSecurity() {
      if (!current()) return;
      const ticket = ++securityEpoch, scope = epoch, hours = Number(el("window").value);
      el("security-count").textContent = "--";
      el("security-count-note").textContent = "Reading separately authorized alert sources.";
      el("security-status").textContent = "Loading...";
      el("security-sources").replaceChildren(); el("security-coverage").replaceChildren();
      try {
        if (!readSecurity) throw new Error("No permitted security reader is configured in this controller.");
        const value = security(await readSecurity(`/cyber-review/api/utilities/${utility}/security-alerts?windowHours=${hours}`),
          utility, hours);
        if (ticket !== securityEpoch || scope !== epoch || !current()) return;
        const max = Math.max(1, ...value.sources.map(source => source.observedCount || 0));
        el("security-count").textContent = value.total === null ? "--" : String(value.total);
        el("security-count-note").textContent = value.total === null
          ? `${value.observedTotal} distinct identities observed; incomplete sources prevent an exact query total.`
          : "Distinct alert identities in the bounded sources; not all utility alerts.";
        el("security-status").textContent = `${windowLabel(hours)} | ${value.total === null ? "Partial" : value.total + " alerts"}`;
        const coverage = node("p", `${value.status === "partial" ? "Partial source coverage." : "Bounded sources queried."} ${
          history.formatTime(value.windowStart)} through ${history.formatTime(value.windowEnd)}. ${
          value.crossSourceDuplicatesRemoved} exact cross-source duplicate(s) removed; source bars are not additive.`);
        el("security-coverage").replaceChildren(coverage);
        for (const source of value.sources) {
          const item = node("div", ""); item.className = "operations-security-source";
          item.setAttribute("data-status", source.status);
          const label = source.source === "sentinel" ? "Sentinel-linked" : "Defender for Cloud";
          const result = source.count !== null ? String(source.count)
            : source.status === "truncated" ? `${source.observedCount}+`
              : source.status === "not-configured" ? "Not configured"
                : source.status === "unauthorized" ? "Access denied" : "Unavailable";
          const title = node("p", ""); title.append(node("span", label), node("strong", result));
          item.title = source.status.replaceAll("-", " ") + (source.reason ? " / " + source.reason : "")
            + " / " + source.timeBasis + (source.truncated ? ` / At least ${source.observedCount} identities` : "");
          const track = node("div", ""); track.className = "operations-security-track";
          const bar = node("div", ""); bar.className = "operations-security-bar";
          bar.style.width = ((source.observedCount || 0) / max * 100) + "%";
          bar.setAttribute("aria-hidden", "true");
          track.append(bar); item.append(title, track);
          el("security-coverage").append(node("p",
            `${label}: ${item.title}. ${source.provenance.service} / ${source.provenance.collection} / ${source.provenance.scope || "No binding"}; ${
              source.scannedRecords ?? "unknown"} source rows returned, ${source.excludedRecords ?? "unknown"} excluded.`));
          el("security-sources").append(item);
        }
        el("security-coverage").append(...value.coverage.limitations.map(item => node("p", item)));
      } catch (error) {
        if (ticket !== securityEpoch || scope !== epoch || !current()) return;
        el("security-status").textContent = error.status === 403 ? "Access denied" : "Read unavailable";
        el("security-coverage").replaceChildren(node("p", error.message));
        el("security-count-note").textContent = "No authorized count established; missing data is not zero.";
      }
    }
    async function load() {
      if (!current() || busy) return;
      clear("Loading..."); busy = true;
      void loadSecurity();
      const ticket = epoch;
      const results = await Promise.allSettled([
        read(`/api/utilities/${utility}/monitoring-cases`).then(value => inventory(value, utility)),
        read(`/api/utilities/${utility}/evidence?windowMinutes=60`).then(value => evidence(value, utility)),
      ]);
      if (ticket !== epoch || !current()) return;
      if (results[0].status === "fulfilled") { saved = results[0].value; renderCases(); }
      else {
        el("cases-status").textContent = "Cases unavailable";
        el("coverage").textContent = results[0].reason.message;
      }
      if (results[1].status === "fulfilled") renderEvidence(results[1].value);
      else {
        el("evidence-status").textContent = "Read unavailable";
        el("process-status").textContent = "Read unavailable";
        el("evidence-coverage").textContent = el("process-coverage").textContent = results[1].reason.message;
      }
      el("status").textContent = results.some(result => result.status === "rejected")
        ? "Partial data"
        : "Updated " + shortTime(results[0].value.generatedAt);
      busy = false; el("refresh").disabled = !current();
    }
    el("refresh").addEventListener("click", load);
    el("window").addEventListener("change", () => {
      if (!current()) { clear(); return; }
      renderCases();
      void loadSecurity();
    });
    for (const name of ["all", "plant", "security", "combined"]) el(name).addEventListener("click", () => {
      filter = name;
      for (const other of ["all", "plant", "security", "combined"]) el(other).setAttribute("aria-pressed", String(name === other));
      renderCases();
    });
    clear();
    return {load, clear};
  }
  return {inventory, bounded, trend, evidence, security, create};
})();
if (typeof module !== "undefined") module.exports = OperationsDashboard;
