"use strict";
const CaseReadable = (() => {
  const hash = /^[a-f0-9]{64}$/;
  const labels = {
    "awaiting-human-review": "Awaiting human review", "held-unknown": "Held: outcome requires inspection",
    "not-eligible": "Not eligible", completed: "Completed", running: "In progress", pending: "Waiting",
    unavailable: "Unavailable", rejected: "Rejected", approved: "Approved", unknown: "Not confirmed",
    reviewed: "Human review recorded", "not-started": "Not started", "not-configured": "Not configured",
    "guidance-unavailable": "Procedure guidance unavailable", "recovery-authorized": "Recovery attempt authorized",
    "awaiting-human": "Waiting for a person", processing: "Processing", waiting: "Waiting",
    "needs-attention": "Needs attention", "analysis-completed": "Analysis completed",
    "pending-eligibility": "Waiting for eligibility checks", "pending-mon07": "Waiting for investigation",
    "human-reviewed-approve": "Findings approved for human follow-up",
    "human-reviewed-reject": "Findings rejected", "human-reviewed-request-changes": "Changes requested",
    "insufficient-evidence": "Insufficient evidence", "observed-operational-anomaly": "Recorded operating anomaly",
    "no-impact-observed-in-available-evidence": "No anomaly observed in the available evidence",
    "reviewed-requires-operator-decision": "Reviewed; an operator decision is still required",
    approve: "Findings approved for human follow-up", reject: "Findings rejected",
    "request-changes": "Changes requested", "below-minimum": "below the configured minimum",
    "above-maximum": "above the configured maximum",
  };
  const measurements = {ClResidual: "Chlorine residual", TankLevelPct: "Tank level",
    PumpState: "Pump state", ClDoseSetpoint: "Chlorine dose setpoint", DoseRate: "Dose rate"};
  const gaps = {
    "maintenance-scope-needs-review": "Maintenance context needs review.",
    "audit-not-configured": "Action-audit coverage was not configured.",
    "process-after-missing-or-sparse": "Plant readings after the event were missing or sparse.",
    "health-after-missing-or-sparse": "Health readings after the event were missing or sparse.",
    "hmi-action-audit-continuity-unverified": "HMI action-audit continuity was not verified.",
    "process-during-no-actual-observation": "No plant reading was captured during the event.",
    "windows-not-configured": "Windows event coverage was not configured.",
    "linux-not-configured": "Linux event coverage was not configured.",
    "firewall-not-configured": "Firewall coverage was not configured.",
    "vpn-not-configured": "VPN coverage was not configured.",
    "insufficient-assessment-evidence": "Assessment evidence was insufficient.",
    "approved-procedures-unavailable": "Approved procedure content was unavailable.",
  };
  const status = value => labels[value] || "See the saved processing status in Technical details";
  const time = value => typeof value === "string" && Number.isFinite(Date.parse(value))
    ? new Intl.DateTimeFormat("en-GB", {dateStyle: "medium", timeStyle: "medium", timeZone: "UTC"})
      .format(new Date(value)) + " UTC" : "Time not recorded";
  function prose(value, entities = []) {
    if (typeof value !== "string" || !value.trim()) return "";
    if (value.length > 8000) return "Saved text exceeds the display bound; read Technical details.";
    let text = value.replace(/\b[a-f0-9]{64}\b/gi, "[saved content reference]")
      .replace(/\b[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\b/gi, "[saved evidence reference]");
    for (const [key, label] of [...Object.entries(measurements),
      ...entities.filter(item => typeof item.id === "string" && typeof item.label === "string")
        .map(item => [item.id, item.label])]) {
      if (key !== label) text = text.replace(new RegExp("\\b" + key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b", "g"), label);
    }
    return text;
  }
  function title(value) { return prose(value) || "Selected saved case"; }
  function procedureName(document) {
    const heading = typeof document?.content === "string" && /^#{1,2} +([^\r\n]{1,160})/.exec(document.content);
    return heading ? prose(heading[1]) : "Saved procedure (name not recorded)";
  }
  function node(document, tag, text = "") {
    const element = document.createElement(tag); element.textContent = text; return element;
  }
  function procedure(document, step, utility) {
    const saved = step.document;
    if (!saved || saved.utilityId !== utility || saved.approvalVerified !== true
        || saved.documentId !== step.documentId || saved.version !== step.version
        || saved.contentSha256 !== step.contentSha256 || !hash.test(step.contentSha256)
        || typeof saved.content !== "string" || !saved.content.length || saved.content.length > 8000)
      throw new Error("Saved procedure citation differs from its approved utility/version/content binding.");
    const view = node(document, "details");
    view.append(node(document, "summary", `${procedureName(saved)} - version ${step.version}`));
    view.append(node(document, "p", "Whole-document citation; no section-specific citation was saved."));
    view.append(node(document, "p", "Read the complete saved procedure, including warnings and prerequisites."));
    const content = node(document, "pre", saved.content); content.className = "cyber-text"; view.append(content);
    const technical = node(document, "details");
    technical.append(node(document, "summary", "Technical citation details"));
    technical.append(node(document, "pre", JSON.stringify({documentId: step.documentId, version: step.version,
      contentSha256: step.contentSha256, evidenceIds: step.evidenceIds}, null, 2)));
    view.append(technical);
    return view;
  }
  function reviewText(review) {
    return review ? `${status(review.decision)}. Recorded ${time(review.reviewedAt)}.`
      + (review.note ? ` Review note: ${prose(review.note)}` : "")
      + " Reviewer identity is retained in Technical details."
      : "No human decision recorded.";
  }
  function render(document, container, value, options = {}) {
    const follow = value.followup || value.followUp || {}, packet = follow.evidencePacket;
    const savedConcern = packet?.concern || packet?.sourceConcern;
    const scoped = packet?.utilityId === value.utilityId && packet.caseId === value.caseId
      && savedConcern?.id === value.caseId && savedConcern.utilityId === value.utilityId;
    const iq = scoped && packet.utilityIQ?.utilityId === value.utilityId ? packet.utilityIQ : null;
    const context = iq?.approvalVerified === true && iq.context?.utilityId === value.utilityId ? iq.context : null;
    const policy = context ? packet.publishedPolicy : null, entities = context?.entities || [];
    const fallback = options.fallbackCase?.utilityId === value.utilityId && options.fallbackCase.id === value.caseId
      ? options.fallbackCase : null;
    const concern = scoped ? packet.concern || packet.sourceConcern : {...fallback, ...value.case};
    const equipment = entities.find(item => item.id === concern?.assetId);
    const displayEntities = [...entities];
    if (typeof concern?.assetId === "string" && !entities.some(item => item.id === concern.assetId && item.label))
      displayEntities.push({id: concern.assetId, label: "equipment (name not recorded)"});
    const stages = follow.draft?.stages || follow.stages || {};
    const view = node(document, "div"); view.className = "case-readable";
    const table = node(document, "table"); table.className = "case-briefing";
    table.append(node(document, "caption", "Selected case briefing"));
    const head = node(document, "thead"), columns = node(document, "tr");
    for (const label of ["Field", "Saved case information"]) {
      const th = node(document, "th", label); th.scope = "col"; columns.append(th);
    }
    head.append(columns); table.append(head);
    const body = node(document, "tbody"); table.append(body); view.append(table);
    let cell;
    const row = label => {
      const tr = node(document, "tr"), th = node(document, "th", label);
      th.scope = "row"; cell = node(document, "td"); tr.append(th); tr.append(cell); body.append(tr);
    };
    const paragraph = (text, target = cell) => target.append(node(document, "p", text));
    const review = follow.review;
    row("Case title");
    const issue = concern?.issueType || (measurements[concern?.tag] ? measurements[concern.tag]
      + (labels[concern.condition] ? " - " + labels[concern.condition] : " concern") : "");
    paragraph(title(options.caseTitle || concern?.title || [equipment?.label, issue].filter(Boolean).join(" - ")));
    paragraph("Status: " + (options.statusLabel || status(follow.status || value.status)) + ". "
      + (options.reviewSummary || (review ? status(review.decision) + ". Recorded " + time(review.reviewedAt) + "."
        : "No human decision recorded.")));
    row("Incident details");
    if (policy?.displayName) paragraph("Utility: " + prose(policy.displayName));
    paragraph("Plant/site name: not recorded in this saved context.");
    if (context?.simulation === true || policy?.simulation === true)
      paragraph("Synthetic/simulation evidence; not physical plant readback.");
    paragraph("Equipment: " + (equipment?.label ? prose(equipment.label) : "name not recorded."));
    if (concern?.tag) paragraph("Measurement: " + (measurements[concern.tag] || "name not recorded")
      + ". A separate sensor display name was not recorded.");
    else paragraph("Separate sensor display name: not recorded in this saved context.");
    const incident = options.incidentDetails || concern?.summary;
    if (incident && incident.length <= 320) paragraph(prose(incident, displayEntities));
    else if (incident) paragraph("Complete recorded incident description is in Supporting observations and saved advice.");
    const observations = scoped && Array.isArray(packet.observations) ? packet.observations.filter(item =>
      item.assetId === concern?.assetId && item.tag === concern?.tag && Number.isFinite(item.value)
      && typeof item.unit === "string" && Number.isFinite(Date.parse(item.observedAt))) : [];
    if (observations.length && new Set(observations.map(item => item.unit)).size === 1) {
      const values = observations.map(item => item.value), ordered = [...observations].sort(
        (a, b) => Date.parse(a.observedAt) - Date.parse(b.observedAt));
      paragraph(observations.length === 1 ? "1 saved reading."
        : `${observations.length} saved readings: ${Math.min(...values)} to ${Math.max(...values)} ${observations[0].unit}.`);
      if (packet.windows) paragraph("These readings span the saved historical evidence windows, not only the concern window.");
      paragraph(`Latest saved reading: ${ordered.at(-1).value} ${ordered.at(-1).unit} at ${time(ordered.at(-1).observedAt)}.`);
    } else paragraph("Comparable recorded readings are unavailable in this saved result.");
    const limit = policy?.assets?.find(item => item.id === concern?.assetId)?.limits?.find(item => item.tag === concern?.tag);
    if (limit && Number.isFinite(limit.minimum) && Number.isFinite(limit.maximum))
      paragraph(`Configured review range: ${limit.minimum} to ${limit.maximum} ${limit.unit}.`);
    row("Observed date and time");
    paragraph("First observed: " + time(options.observedStart || concern?.firstObservedAt || fallback?.firstObservedAt) + ".");
    paragraph("Last observed: " + time(options.observedEnd || concern?.lastObservedAt || fallback?.lastObservedAt) + ".");
    row("Classification");
    paragraph("Not yet classified. This saved response does not provide authoritative Plant / Security / Both scope.");
    row("Historical observations");
    const historical = stages.historical;
    if (historical?.visibility) paragraph("Historical observations unavailable: the saved source binding changed.");
    else if (historical) {
      paragraph("Historical assessor: " + status(historical.status) + (historical.status === "completed"
        && labels[historical.result?.outcome] ? ". " + status(historical.result.outcome) : "") + ".");
      if (historical.status === "completed" && typeof historical.result?.summary === "string")
        paragraph(historical.result.summary.length <= 320 ? prose(historical.result.summary, displayEntities)
          : "Complete saved historical observation is in Supporting observations and saved advice.");
      else paragraph("No usable completed historical observation is established here.");
    } else paragraph("Historical observations are not included in this saved response.");
    const windows = scoped && packet.windows;
    if (observations.length && ["before", "during", "after"].every(phase =>
      Array.isArray(windows?.[phase]) && windows[phase].length === 2
        && windows[phase].every(at => typeof at === "string" && Number.isFinite(Date.parse(at)))
        && Date.parse(windows[phase][0]) <= Date.parse(windows[phase][1]))) {
      for (const phase of ["before", "during", "after"]) {
        const [left, right] = windows[phase].map(Date.parse);
        const count = observations.filter(item => {
          const at = Date.parse(item.observedAt);
          return phase === "before" ? left <= at && at < right
            : phase === "after" ? left < at && at <= right : left <= at && at <= right;
        }).length;
        paragraph(`${phase[0].toUpperCase() + phase.slice(1)}: ${count} retained reading${count === 1 ? "" : "s"} for this measurement.`);
      }
    } else paragraph("Before/during/after comparison is not established by this saved response.");
    paragraph("Historical readings and saved findings do not establish current plant safety or cyber causation.");
    const recordedGaps = [...(scoped && Array.isArray(packet.gaps) ? packet.gaps : []),
      ...Object.values(stages).flatMap(stage => !stage?.visibility && Array.isArray(stage?.result?.gaps) ? stage.result.gaps : [])];
    const knownGaps = [...new Set(recordedGaps.filter(item => typeof item === "string" && gaps[item]))];
    for (const gap of knownGaps.slice(0, 2)) paragraph(gaps[gap]);
    if (knownGaps.length > 2 || recordedGaps.some(item => typeof item !== "string" || !gaps[item]))
      paragraph("Additional recorded gaps are in Supporting observations and saved advice and Technical details.");
    if (!recordedGaps.length) paragraph("No separate gap list was recorded here; complete coverage is not established.");
    row("Operating procedure guidance");
    const coach = stages.operatorCoach;
    let selectedProcedures = false;
    if (coach?.visibility) paragraph("Procedure guidance is unavailable because its saved source or agent binding changed.");
    else if (["unavailable", "unknown", "held-unknown", "guidance-unavailable"].includes(coach?.status))
      paragraph("Procedure guidance is unavailable; the saved stage did not establish a completed selection.");
    else if (coach?.status === "completed" && Array.isArray(coach.result?.checklist)) {
      if (coach.result.checklist.length > 8 || !["guidance", "not-applicable"].includes(coach.result.outcome)
          || !!coach.result.checklist.length !== (coach.result.outcome === "guidance"))
        throw new Error("Saved procedure outcome/checklist differs from the supported bound.");
      selectedProcedures = coach.result.checklist.length > 0;
      if (selectedProcedures) {
        paragraph("Operator Coach selected these exact saved editions in review order; no section-specific guidance was saved.");
        const order = node(document, "ol");
        for (const step of coach.result.checklist) {
          const item = node(document, "li"); item.append(procedure(document, step, value.utilityId)); order.append(item);
        }
        cell.append(order);
      } else paragraph("No applicable procedure was selected for operational guidance in this saved result.");
    } else if (coach?.status === "not-eligible" && context && iq.knowledgeStatus === "not-required" && iq.knowledge?.length === 0)
      paragraph("No procedure links were configured for this advisory. Procedure guidance was withheld; it was not generated from operating procedures.");
    else if (["unavailable", "partial"].includes(iq?.knowledgeStatus))
      paragraph("Approved procedure content was unavailable or incomplete. Procedure grounding is not established.");
    else if (!scoped || !context) paragraph("Procedure-use evidence is unavailable in this saved response.");
    else paragraph("Procedure selection was not recorded in this saved result. Available or published documents alone do not prove use.");
    row("Suggested next steps");
    paragraph(selectedProcedures
      ? "No procedure-grounded next-step summary was saved. The Coach recorded whole-document review references, not operational instructions."
      : "Procedure-grounded next steps are unavailable in this saved response; no substitute operational instructions.");
    paragraph(selectedProcedures
      ? "Review complete referenced procedures, including prerequisites and warnings, with an authorized operator. Human authorization remains required."
      : "Human authorization remains required; no equipment action is permitted by this briefing.");
    const supporting = node(document, "details");
    supporting.append(node(document, "summary", "Supporting observations and saved advice"));
    if (incident) paragraph("Complete recorded incident description: " + prose(incident, displayEntities), supporting);
    for (const [key, label] of [["historical", "Historical assessor"], ["operatorCoach", "Procedure Coach"],
      ["responseCoordinator", "General coordination advice - not procedure-derived"], ["exposureAssessment", "Exposure and coverage"]]) {
      const stage = stages[key];
      if (!stage) continue;
      supporting.append(node(document, "h3", label));
      paragraph(stage.visibility ? "Unavailable: the saved source or agent binding changed." : status(stage.status) + ".", supporting);
      if (!stage.visibility && stage.status === "completed" && typeof stage.result?.summary === "string")
        paragraph(prose(stage.result.summary, displayEntities), supporting);
      if (!stage.visibility && key === "responseCoordinator" && stage.status === "completed" && Number.isFinite(stage.result?.followUpMinutes))
        paragraph(`Suggested human follow-up: ${stage.result.followUpMinutes} minutes; not scheduled or procedure-derived.`, supporting);
    }
    supporting.append(node(document, "h3", "Recorded evidence gaps"));
    for (const gap of knownGaps) paragraph(gaps[gap], supporting);
    if (recordedGaps.some(item => typeof item !== "string" || !gaps[item]))
      paragraph("Additional evidence gaps are recorded in Technical details.", supporting);
    if (review?.note) paragraph("Human review note: " + prose(review.note), supporting);
    view.append(supporting);
    paragraph("Review does not resolve the case or authorize equipment action.", view);
    container.replaceChildren(view);
  }
  return {render, status, time, prose, title, procedure, procedureName, reviewText};
})();
if (typeof module !== "undefined") module.exports = CaseReadable;
