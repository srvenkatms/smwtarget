"use strict";
const MonitoringHistory = (() => {
  const typeLabels = {
    "ClResidual / below-minimum": "Low chlorine residual",
    "ClResidual / above-maximum": "High chlorine residual",
    "TankLevelPct / below-minimum": "Low tank level",
    "TankLevelPct / above-maximum": "High tank level",
    "DoseRate / model-potential": "Dosing concern",
    "PumpState / model-potential": "Pump concern",
  };
  const statusLabels = {
    "awaiting-human-review": "Awaiting human review",
    "pending-mon07": "Pending investigation",
    "pending-eligibility": "Pending eligibility checks",
    running: "Analysis running", "held-unknown": "Outcome unknown; work held",
    rejected: "Analysis rejected", unknown: "Follow-up status unknown",
  };
  const label = (labels, value) => Object.hasOwn(labels, value) ? labels[value] : value;
  const integer = value => Number.isInteger(value) && value >= 0 && value <= 128;
  const date = value => typeof value === "string"
    && /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)
    && Number.isFinite(Date.parse(value))
    && new Date(value.slice(0, 10) + "T00:00:00Z").toISOString().slice(0, 10) === value.slice(0, 10);
  const timeFormatter = new Intl.DateTimeFormat("en-US", {
    month: "short", day: "numeric", year: "numeric", hour: "numeric",
    minute: "2-digit", second: "2-digit", hour12: true, timeZone: "UTC", timeZoneName: "short",
  });
  const formatTime = value => date(value) ? timeFormatter.format(new Date(value)) : null;
  function validate(value, utility) {
    if (value?.schemaVersion !== "1" || value.utilityId !== utility || !date(value.generatedAt)
        || !Number.isInteger(value.revision) || value.revision < 0 || !integer(value.caseCount)
        || !integer(value.pending?.investigation) || !integer(value.pending?.humanReview)
        || value.pending.investigation + value.pending.humanReview > value.caseCount
        || value.resolutionUnknownCount !== value.caseCount
        || value.coverage?.source !== "retained-monitoring-workflow" || value.coverage.status !== "partial"
        || value.coverage.completeForRetainedDocument !== true || value.coverage.truncated !== false
        || value.coverage.caseLimit !== 128 || value.coverage.documentByteLimit !== 1500000
        || !Array.isArray(value.coverage.limitations) || !value.coverage.limitations.length
        || value.coverage.limitations.some(item => typeof item !== "string" || item.length > 1000)
        || !Array.isArray(value.issueTypes) || value.issueTypes.length > 128
        || value.issueTypes.some(item => typeof item.label !== "string" || !item.label || item.label.length > 160
          || !integer(item.count) || item.count === 0)
        || new Set(value.issueTypes.map(item => item.label)).size !== value.issueTypes.length
        || value.issueTypes.reduce((sum, item) => sum + item.count, 0) !== value.caseCount)
      throw new Error("Retained Monitoring history differs from the selected utility or bounded source.");
    const latest = value.latestCase;
    if (value.caseCount === 0 ? latest !== null || value.coverage.firstObservedAt !== null
        || value.coverage.lastObservedAt !== null : !latest
        || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(latest.id)
        || !date(latest.firstObservedAt) || !date(latest.lastObservedAt)
        || Date.parse(latest.firstObservedAt) > Date.parse(latest.lastObservedAt)
        || !date(value.coverage.firstObservedAt) || value.coverage.lastObservedAt !== latest.lastObservedAt
        || typeof latest.issueType !== "string" || latest.issueType.length > 160
        || !["low", "medium", "high", "critical"].includes(latest.severity)
        || typeof latest.followupStatus !== "string" || latest.followupStatus.length > 128
        || !["recorded", "not-recorded"].includes(latest.humanReview)
        || latest.incidentResolution !== "not-established")
      throw new Error("Latest Monitoring case or retained coverage is invalid.");
    return value;
  }
  function create(document, utility, read, current) {
    const el = name => document.getElementById("history-" + name);
    let epoch = 0, busy = false;
    function clear(message = "Sign in to read retained Monitoring concerns.") {
      epoch++; busy = false;
      for (const field of ["latest", "pending", "types"]) el(field).textContent = "Not available";
      for (const field of ["latest-detail", "latest-reference", "pending-detail", "types-detail", "range"]) el(field).textContent = "";
      el("range").hidden = true;
      el("latest-source").hidden = true;
      el("status").textContent = message; el("refresh").disabled = true;
    }
    async function load() {
      if (!current() || busy) return;
      clear("Reading retained Monitoring concerns...");
      const ticket = epoch;
      busy = true;
      try {
        const value = validate(await read(`/api/utilities/${utility}/monitoring-history`), utility);
        if (ticket !== epoch || !current()) return;
        el("latest").textContent = value.latestCase ? label(typeLabels, value.latestCase.issueType) : "No retained Monitoring cases";
        el("latest-detail").textContent = value.latestCase
          ? `Last observed ${formatTime(value.latestCase.lastObservedAt)}. ${
            value.latestCase.humanReview === "recorded" && value.latestCase.followupStatus === "awaiting-human-review"
              ? "Human review recorded; operator decision remains separate"
              : label(statusLabels, value.latestCase.followupStatus)}. Incident resolution unknown.`
          : "No case is stored in this utility's retained Monitoring history. This is not a safety verdict.";
        el("latest-reference").textContent = value.latestCase
          ? `Case ${value.latestCase.id}. Source type: ${value.latestCase.issueType}. Severity: ${value.latestCase.severity}. Human review: ${value.latestCase.humanReview}.` : "";
        el("latest-source").hidden = value.latestCase === null;
        el("pending").textContent = `${value.pending.humanReview} awaiting human review; ${value.pending.investigation} pending investigation`;
        el("pending-detail").textContent = `${value.resolutionUnknownCount} retained case(s) have no established incident resolution. These are recorded pending states, not a confirmed open/closed incident total.`;
        el("types").textContent = `${value.caseCount} retained concern case${value.caseCount === 1 ? "" : "s"}`;
        el("types-detail").textContent = value.issueTypes.map(item => `${label(typeLabels, item.label)}: ${item.count}`).join("; ")
          || "No retained issue categories.";
        if (value.coverage.firstObservedAt !== null) {
          el("range").textContent = `Records from ${formatTime(value.coverage.firstObservedAt)} to ${formatTime(value.coverage.lastObservedAt)}.`;
          el("range").hidden = false;
        }
        el("status").textContent = `History checked ${formatTime(value.generatedAt)}.`;
      } catch (error) {
        if (ticket === epoch && current()) {
          clear("History unavailable: " + error.message + " No case totals or latest case established.");
          el("refresh").disabled = false;
        }
      } finally {
        if (ticket === epoch) {
          busy = false;
          el("refresh").disabled = !current();
        }
      }
    }
    el("refresh").addEventListener("click", load);
    return {load, clear};
  }
  return {validate, create, formatTime, issueLabel:value => label(typeLabels, value),
    statusLabel:value => label(statusLabels, value)};
})();
if (typeof module !== "undefined") module.exports = MonitoringHistory;
