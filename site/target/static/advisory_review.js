"use strict";
const AdvisoryReview = (() => {
  const readable = typeof module !== "undefined" ? require("./case_readable.js") : CaseReadable;
  const utility = "utility-sync", guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  const hash = /^[a-f0-9]{64}$/;
  function validate(value, caseId) {
    if (!guid.test(caseId) || value?.utilityId !== utility || value.caseId !== caseId
        || !Number.isSafeInteger(value.revision) || value.revision < 0
        || typeof value.followup?.status !== "string"
        || value.followup.draft && (value.followup.draft.utilityId !== utility || value.followup.draft.caseId !== caseId)
        || value.followup.findingsSha256 != null && !hash.test(value.followup.findingsSha256)
        || value.followup.review && (!guid.test(value.followup.review.actorId)
          || !Number.isFinite(Date.parse(value.followup.review.reviewedAt))
          || value.followup.review.findingsSha256 !== value.followup.findingsSha256
          || value.followup.review.decision !== "reviewed-requires-operator-decision"
          || value.followup.review.equipmentActionAuthorized !== false || value.followup.review.closureAuthorized !== false))
      throw new Error("Saved advisory differs from the selected utility, case or revision.");
    return value;
  }
  const reviewable = value => value.followup.status === "awaiting-human-review" && !value.followup.review
    && hash.test(value.followup.findingsSha256) && !!value.followup.draft;
  function create(document, api, onBriefing = () => {}) {
    const el = name => document.getElementById("advisory-" + name);
    let generation = 0, selectedCase = "", inventory = null, current = null, permissions = [], busy = false, uncertain = false;
    const path = id => `/administration/api/configuration/utilities/${utility}/advisory-followup/${id}`;
    function buttons() {
      el("confirmed").disabled = busy || uncertain || !current || !permissions.includes("approve") || !reviewable(current);
      el("review").disabled = el("confirmed").disabled || !el("confirmed").checked;
      el("review-controls").hidden = el("confirmed").disabled;
      el("technical").hidden = !current;
    }
    function clear() {
      onBriefing(utility, "monitoring", selectedCase, false);
      selectedCase = ""; inventory = null;
      generation++; current = null; permissions = []; busy = uncertain = false;
      el("confirmed").checked = false; el("record").textContent = ""; el("status").textContent = ""; buttons();
      el("readable").replaceChildren(); el("technical").open = false;
    }
    async function load(caseId, granted, sourceCase = null) {
      clear(); selectedCase = caseId; inventory = sourceCase; permissions = [...granted];
      if (!permissions.includes("view") || !guid.test(caseId)) {
        el("status").textContent = "Saved advisory unavailable: configuration-view permission is required."; return;
      }
      const ticket = generation; busy = true; buttons();
      el("status").textContent = "Reading saved advisory...";
      try {
        const value = validate(await api(path(caseId)), caseId);
        if (ticket !== generation) return;
        current = value;
        readable.render(document, el("readable"), value, {fallbackCase: inventory});
        onBriefing(utility, "monitoring", caseId, true);
        el("record").textContent = JSON.stringify(value, null, 2);
        el("status").textContent = value.followup.review
          ? "Human review recorded; an operator decision is still required."
          : `${readable.status(value.followup.status)}. Human review not recorded.`;
      } catch (error) {
        if (ticket === generation) {
          current = null; el("readable").replaceChildren(); el("record").textContent = "";
          onBriefing(utility, "monitoring", caseId, false);
          el("status").textContent = "Saved advisory unavailable: " + error.message;
        }
      } finally { if (ticket === generation) { busy = false; buttons(); } }
    }
    el("confirmed").addEventListener("change", buttons);
    el("review").addEventListener("click", async () => {
      if (el("review").disabled || !current || busy || uncertain || !permissions.includes("approve")
          || !el("confirmed").checked || !reviewable(current)) return;
      const saved = current, ticket = generation; busy = true; buttons();
      try {
        const value = validate(await api(path(saved.caseId), {expectedRevision: saved.revision,
          findingsSha256: saved.followup.findingsSha256, contentReviewed: true}), saved.caseId);
        if (ticket !== generation) return;
        if (!value.followup.review || value.followup.findingsSha256 !== saved.followup.findingsSha256
            || value.revision <= saved.revision) throw new Error("The exact review is not confirmed in saved state.");
        current = value; el("confirmed").checked = false;
        readable.render(document, el("readable"), value, {fallbackCase: inventory});
        onBriefing(utility, "monitoring", value.caseId, true);
        el("record").textContent = JSON.stringify(value, null, 2);
        el("status").textContent = "Human review recorded. No equipment action or case closure.";
      } catch (error) {
        if (ticket === generation) {
          uncertain = true;
          el("status").textContent = "Review outcome unavailable: " + error.message
            + " Read saved state before another action; no automatic retry.";
        }
      } finally { if (ticket === generation) { busy = false; buttons(); } }
    });
    clear();
    return {clear, load, isBusy: () => busy, hasUnsavedChanges: () => uncertain || el("confirmed").checked};
  }
  return {create, validate, reviewable};
})();
if (typeof module !== "undefined") module.exports = AdvisoryReview;
