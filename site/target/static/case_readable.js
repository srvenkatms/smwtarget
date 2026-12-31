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
    for (const [key, label] of [...Object.entries(measurements), ...Object.entries(labels),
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
  function render(document, container, value, showReview = true) {
    const follow = value.followup || value.followUp || {}, packet = follow.evidencePacket;
    const savedConcern = packet?.concern || packet?.sourceConcern;
    const scoped = packet?.utilityId === value.utilityId && packet.caseId === value.caseId
      && savedConcern?.id === value.caseId && savedConcern.utilityId === value.utilityId;
    const iq = scoped && packet.utilityIQ?.utilityId === value.utilityId ? packet.utilityIQ : null;
    const context = iq?.approvalVerified === true && iq.context?.utilityId === value.utilityId ? iq.context : null;
    const policy = context ? packet.publishedPolicy : null, entities = context?.entities || [];
    const concern = scoped ? packet.concern || packet.sourceConcern : value.case;
    const displayEntities = [...entities];
    if (typeof concern?.assetId === "string" && !entities.some(item => item.id === concern.assetId && item.label))
      displayEntities.push({id: concern.assetId, label: "equipment (name not recorded)"});
    const stages = follow.draft?.stages || follow.stages || {};
    const view = node(document, "div"); view.className = "case-readable";
    const heading = text => view.append(node(document, "h3", text));
    const paragraph = text => view.append(node(document, "p", text));
    heading("What was recorded");
    if (policy?.displayName) paragraph("Utility: " + prose(policy.displayName));
    paragraph("Plant/site name: not recorded in this saved context.");
    if (context?.simulation === true || policy?.simulation === true)
      paragraph("Synthetic/simulation evidence; not physical plant readback.");
    const equipment = entities.find(item => item.id === concern?.assetId);
    paragraph("Equipment: " + (equipment?.label ? prose(equipment.label) : "name not recorded."));
    if (concern?.tag) paragraph("Measurement: " + (measurements[concern.tag] || "name not recorded")
      + ". A separate sensor display name was not recorded.");
    if (concern?.summary) paragraph(prose(concern.summary, displayEntities));
    if (concern?.firstObservedAt) paragraph(`Recorded window: ${time(concern.firstObservedAt)} to ${time(concern.lastObservedAt)}.`);
    const observations = scoped && Array.isArray(packet.observations) ? packet.observations.filter(item =>
      item.assetId === concern?.assetId && item.tag === concern?.tag && Number.isFinite(item.value)
      && typeof item.unit === "string" && Number.isFinite(Date.parse(item.observedAt))) : [];
    if (observations.length && new Set(observations.map(item => item.unit)).size === 1) {
      const values = observations.map(item => item.value), ordered = [...observations].sort(
        (a, b) => Date.parse(a.observedAt) - Date.parse(b.observedAt));
      paragraph(`${observations.length} saved readings: ${Math.min(...values)} to ${Math.max(...values)} ${observations[0].unit}.`);
      if (packet.windows) paragraph("These readings span the saved historical evidence windows, not only the concern window.");
      paragraph(`Latest saved reading: ${ordered.at(-1).value} ${ordered.at(-1).unit} at ${time(ordered.at(-1).observedAt)}.`);
    } else paragraph("Comparable recorded readings are unavailable in this saved result.");
    const limit = policy?.assets?.find(item => item.id === concern?.assetId)?.limits?.find(item => item.tag === concern?.tag);
    if (limit && Number.isFinite(limit.minimum) && Number.isFinite(limit.maximum))
      paragraph(`Configured review range: ${limit.minimum} to ${limit.maximum} ${limit.unit}.`);
    heading("Saved assessment and suggested follow-up");
    let narratives = 0;
    for (const [key, label] of [["historical", "Plant assessment"], ["responseCoordinator", "Human coordination advice"],
      ["exposureAssessment", "Exposure and coverage"]]) {
      const stage = stages[key];
      if (!stage) continue;
      paragraph(`${label}: ${status(stage.status)}.`);
      if (stage.status === "completed" && typeof stage.result?.summary === "string") {
        if (key === "historical" && labels[stage.result.outcome])
          paragraph("Recorded outcome: " + status(stage.result.outcome) + ".");
        paragraph(prose(stage.result.summary, displayEntities)); narratives++;
      } else if (stage.status !== "completed") paragraph("No usable completed result is established for this stage.");
      if (key === "responseCoordinator" && stage.status === "completed" && Number.isFinite(stage.result?.followUpMinutes))
        paragraph(`Suggested human follow-up: ${stage.result.followUpMinutes} minutes; not scheduled.`);
    }
    if (!narratives) paragraph("A completed saved assessment narrative is not available.");
    paragraph("Saved analysis is advisory, not confirmation of a cause or current plant safety.");
    heading("Evidence gaps");
    const recordedGaps = [...(scoped && Array.isArray(packet.gaps) ? packet.gaps : []),
      ...Object.values(stages).flatMap(stage => Array.isArray(stage?.result?.gaps) ? stage.result.gaps : [])];
    for (const gap of new Set(recordedGaps.filter(item => typeof item === "string" && gaps[item])))
      paragraph(gaps[gap]);
    if (recordedGaps.some(item => typeof item !== "string" || !gaps[item]))
      paragraph("Additional evidence gaps are recorded in Technical details.");
    if (!recordedGaps.length) paragraph("No separate gap list was recorded here; this does not establish complete coverage.");
    heading("Operating procedure guidance");
    const coach = stages.operatorCoach;
    if (coach?.visibility) paragraph("Procedure guidance is unavailable because its saved source or agent binding changed.");
    else if (["unavailable", "unknown", "held-unknown", "guidance-unavailable"].includes(coach?.status))
      paragraph("Procedure guidance is unavailable; the saved stage did not establish a completed selection.");
    else if (coach?.status === "completed" && Array.isArray(coach.result?.checklist)) {
      if (coach.result.checklist.length > 8 || !["guidance", "not-applicable"].includes(coach.result.outcome)
          || !!coach.result.checklist.length !== (coach.result.outcome === "guidance"))
        throw new Error("Saved procedure outcome/checklist differs from the supported bound.");
      if (coach.result.checklist.length) {
        paragraph("Operator Coach selected these exact saved approved editions for review. Selection is not an authorized action plan.");
        for (const step of coach.result.checklist) view.append(procedure(document, step, value.utilityId));
      } else paragraph("No applicable procedure was selected for operational guidance in this saved result.");
    } else if (coach?.status === "not-eligible" && context && iq.knowledgeStatus === "not-required" && iq.knowledge?.length === 0)
      paragraph("No procedure links were configured for this advisory. Procedure guidance was withheld; it was not generated from operating procedures.");
    else if (["unavailable", "partial"].includes(iq?.knowledgeStatus))
      paragraph("Approved procedure content was unavailable or incomplete. Procedure grounding is not established.");
    else if (!scoped || !context) paragraph("Procedure-use evidence is unavailable in this saved response.");
    else paragraph("Procedure selection was not recorded in this saved result. Available or published documents alone do not prove use.");
    if (showReview) {
      heading("Human review");
      paragraph(reviewText(follow.review));
    }
    paragraph("Review does not resolve the case or authorize equipment action. Historical readings are not current plant state.");
    container.replaceChildren(view);
  }
  return {render, status, time, prose, title, procedure, procedureName, reviewText};
})();
if (typeof module !== "undefined") module.exports = CaseReadable;
