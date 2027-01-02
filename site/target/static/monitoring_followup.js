"use strict";
const MonitoringFollowup = (() => {
  const readable = typeof module !== "undefined" ? require("./case_readable.js") : CaseReadable;
  const utility = "utility-demo-001";
  const guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  const hash = /^[a-f0-9]{64}$/;
  function target(fragment) {
    const match = /^#monitoring-followup\/(utility-demo-001)\/([a-f0-9-]{36})$/.exec(fragment || "");
    return match && guid.test(match[2]) ? {utility: match[1], caseId: match[2]} : null;
  }
  function validate(value, selectedUtility, caseId) {
    if (selectedUtility !== utility || !guid.test(caseId)
        || value?.utilityId !== selectedUtility || value.caseId !== caseId
        || value.case?.id !== caseId || value.case.utilityId !== selectedUtility
        || !Number.isSafeInteger(value.workflowRevision) || value.workflowRevision < 0
        || !hash.test(value.sourceSha256) || typeof value.status !== "string"
        || !value.capabilities || ["canRun", "canNotify", "canReview"].some(
          key => typeof value.capabilities[key] !== "boolean")
        || !Array.isArray(value.limitations) || value.limitations.some(item => typeof item !== "string")
        || value.followUp !== null && (typeof value.followUp !== "object" || Array.isArray(value.followUp))
        || value.followUp?.findingsSha256 != null && !hash.test(value.followUp.findingsSha256))
      throw new Error("Case follow-up response differs from the selected case, utility or saved version.");
    if ((value.capabilities.canNotify || value.capabilities.canReview) && !hash.test(value.followUp?.findingsSha256))
      throw new Error("Saved findings are required before notification or review.");
    return value;
  }
  function create(document, api, basePath = "/administration", onBriefing = () => {}) {
    const el = name => document.getElementById("followup-" + name);
    let selectedUtility = "", inventory = null, access = [], current = null, generation = 0, busy = false, uncertain = false;
    const note = value => { el("status").textContent = value; };
    const allowed = permission => access.includes(permission);
    const path = caseId => `${basePath}/api/configuration/utilities/${selectedUtility}/${
      caseId === "e9b29284-9750-5e46-8af0-ae1f841fc9d9" ? "monitoring-followup" : "monitoring-case-workflow"}/${caseId}`;
    function buttons() {
      const connected = selectedUtility === utility && allowed("view");
      const blocked = !connected || busy || uncertain || !current;
      el("case-id").disabled = !connected || busy;
      el("load").disabled = !connected || busy;
      el("run").disabled = blocked || !allowed("edit") || !current?.capabilities.canRun;
      el("notify").disabled = blocked || !allowed("edit") || !current?.capabilities.canNotify;
      const reviewable = !blocked && allowed("approve") && current.capabilities.canReview;
      el("review-controls").hidden = !reviewable; el("review-controls").disabled = !reviewable;
      el("supporting").hidden = el("technical").hidden = !current;
      el("confirmed").disabled = !reviewable;
      el("note").disabled = !reviewable;
      for (const action of ["approve", "reject", "request-changes"])
        el(action).disabled = !reviewable || !el("confirmed").checked || !el("note").value.trim();
    }
    function resetResult() {
      current = null;
      el("summary").textContent = "";
      el("stages").replaceChildren();
      el("notification").textContent = "";
      el("review").textContent = "";
      el("record").textContent = "";
      el("readable").replaceChildren(); el("technical").open = false;
      el("supporting").open = false;
      el("confirmed").checked = false;
      el("note").value = "";
      onBriefing(utility, "monitoring", el("case-id").value, false);
    }
    function clear() {
      generation += 1; selectedUtility = ""; inventory = null; access = []; busy = uncertain = false;
      resetResult(); el("case-id").value = ""; el("panel").hidden = true; note(""); buttons();
    }
    function render(value, caseId) {
      const next = validate(value, selectedUtility, caseId);
      readable.render(document, el("readable"), next, {fallbackCase: inventory});
      current = next;
      uncertain = false;
      el("confirmed").checked = false; el("note").value = "";
      el("summary").textContent = readable.status(current.status) + ". " +
        "AI findings and procedure references remain advisory; no equipment action or resolution is recorded here." +
        (current.followUp?.recovery ? " The rejected prior attempt is retained. Recovery authorization is not approval of findings." : "");
      el("stages").replaceChildren();
      for (const [name, record] of Object.entries(current.followUp?.stages || {})) {
        const row = document.createElement("li");
        const label = {historical: "Plant assessment", operatorCoach: "Procedure guidance",
          responseCoordinator: "Human coordination advice", exposureAssessment: "Exposure and coverage"}[name] || "Saved analysis";
        row.textContent = `${label}: ${readable.status(record.status)}.`;
        el("stages").append(row);
      }
      const notification = current.followUp?.notification;
      el("notification").textContent = notification
        ? `Assessment-ready notice: ${notification.status}; attempts: ${notification.attempts ?? "unknown"}; ` +
          `service: ${notification.serviceStatus || "not confirmed"}. Recipient arrival is not independently verified.`
        : "No assessment-ready notice recorded.";
      const review = current.followUp?.review;
      el("review").textContent = readable.reviewText(review);
      el("record").textContent = JSON.stringify(current, null, 2);
      note("Saved case state loaded.");
      buttons();
      onBriefing(utility, "monitoring", caseId, true);
    }
    async function perform(action) {
      if (busy) return;
      const caseId = el("case-id").value.trim(), ticket = generation;
      if (!guid.test(caseId)) { note("Enter the exact case UUID."); return; }
      const mutation = action !== "load";
      if (mutation && (uncertain || !current || current.caseId !== caseId)) {
        note("Load the exact saved case before taking an action."); return;
      }
      let body;
      if (mutation) {
        const review = ["approve", "reject", "request-changes"].includes(action);
        const capability = action === "run" ? "canRun" : action === "notify" ? "canNotify" : "canReview";
        if (!allowed(review ? "approve" : "edit") || !current.capabilities[capability]) {
          note("This action is unavailable for your permissions or the saved case state."); return;
        }
        body = {expectedRevision: current.workflowRevision, sourceSha256: current.sourceSha256};
        if (action !== "run") body.findingsSha256 = current.followUp.findingsSha256;
        if (review) {
          if (!el("confirmed").checked || !el("note").value.trim()) {
            note("Review the saved findings, confirm the review and enter a human review note."); return;
          }
          Object.assign(body, {decision: action, contentReviewed: true, note: el("note").value.trim()});
        }
      }
      busy = true; buttons();
      note(action === "run" ? "Running the bounded saved-case investigation. Do not retry an uncertain request."
        : action === "notify" ? "Submitting the assessment-ready notice; this does not resolve the case."
        : mutation ? "Recording your decision on the exact saved findings." : "Reading saved case state...");
      try {
        const suffix = mutation ? "/" + (["run", "notify"].includes(action) ? action : "review") : "";
        const result = await api(path(caseId) + suffix, body,
          AbortSignal.timeout(action === "run" ? 240000 : 60000));
        if (ticket !== generation) return;
        render(result, caseId);
      } catch (error) {
        if (ticket !== generation) return;
        if (mutation) uncertain = true;
        else resetResult();
        note(error.message + (mutation
          ? " Outcome is not assumed. Read saved case state before doing anything else; no automatic retry was made." : ""));
      } finally { if (ticket === generation) { busy = false; buttons(); } }
    }
    function connect(utilityId, permissions, caseId = "", sourceCase = null) {
      clear();
      if (utilityId !== utility || !permissions.includes("view")) return;
      selectedUtility = utilityId; access = [...permissions]; el("panel").hidden = false;
      inventory = sourceCase;
      if (guid.test(caseId)) el("case-id").value = caseId;
      note("Load an existing Monitoring case. This never generates another initial alert.");
      buttons();
    }
    for (const action of ["load", "run", "notify", "approve", "reject", "request-changes"])
      el(action).addEventListener("click", () => perform(action));
    el("case-id").addEventListener("input", () => {
      generation += 1; busy = uncertain = false; resetResult(); buttons();
    });
    el("confirmed").addEventListener("change", buttons);
    el("note").addEventListener("input", buttons);
    clear();
    return {clear, connect, load: () => perform("load"), isBusy: () => busy,
      hasUnsavedChanges: () => uncertain || el("confirmed").checked || !!el("note").value.trim()};
  }
  return {create, target, validate};
})();
if (typeof module !== "undefined") module.exports = MonitoringFollowup;
