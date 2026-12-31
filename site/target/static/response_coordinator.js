"use strict";
const ResponseCoordination = (() => {
  const utility = "utility-demo-001", guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/, hash = /^[a-f0-9]{64}$/;
  const stages = ["new", "triage", "investigating", "action-proposed", "awaiting-approval", "action-recorded", "verified", "closed"];
  function validate(value, id) {
    const record = value?.record;
    if (value?.schemaVersion !== "1" || value.utilityId !== utility || value.caseId !== id || !guid.test(id)
        || value.source?.utilityId !== utility || value.source.caseId !== id || !hash.test(value.sourceSha256)
        || typeof value.sourceCurrent !== "boolean" || typeof value.agentEnabled !== "boolean"
        || value.externalEscalation !== "not-authorized-not-sent"
        || !Array.isArray(value.limitations) || !["closed", "none", "overdue", "scheduled"].includes(value.deadlineStatus))
      throw new Error("Coordinator response differs from the requested source scope.");
    if (record) {
      if (record.id !== id || record.utilityId !== utility || !guid.test(record.owner)
          || !hash.test(record.sourceSha256) || !Number.isSafeInteger(record.revision) || record.revision < 1
          || !stages.includes(record.stage) || !record.acknowledgements || Array.isArray(record.acknowledgements)
          || Object.keys(record.acknowledgements).length > 8 || !Array.isArray(record.audit) || record.audit.length > 32
          || !Array.isArray(record.drafts) || record.drafts.length > 8
          || value.sourceCurrent !== (record.sourceSha256 === value.sourceSha256))
        throw new Error("Invalid Coordinator record or lifecycle.");
      for (const [index, draft] of record.drafts.entries())
        if (draft.version !== index + 1 || !hash.test(draft.draftSha256) || !hash.test(draft.sourceSha256)
            || !guid.test(draft.author) || typeof draft.content !== "string" || Array.from(draft.content).length > 4000
            || draft.review && (draft.review.actor === draft.author || !guid.test(draft.review.actor)
              || !["approve", "reject"].includes(draft.review.decision))
            || draft.verification && (!draft.action || draft.verification.actor === draft.action.actor))
          throw new Error("Invalid independent coordination draft review.");
    }
    if (value.activeDraft && (!value.sourceCurrent || !record || record.stage === "closed"
        || value.activeDraft.draftSha256 !== record.drafts.at(-1)?.draftSha256
        || value.activeDraft.sourceSha256 !== value.sourceSha256 || value.activeDraft.review?.decision !== "approve"))
      throw new Error("Stale or unapproved draft cannot be active.");
    if (value.agentProposal && (!value.sourceCurrent || !record || record.stage !== "investigating"
        || value.agentProposal.status !== "completed" || value.agentProposal.agentName !== "target-response-coordinator"
        || value.agentProposal.operationId !== record.aiProposal?.operationId
        || typeof value.agentProposal.result?.summary !== "string"))
      throw new Error("Model proposal is not current advisory guidance.");
    return value;
  }
  function create(document, api) {
    const el = name => document.getElementById("coordinator-" + name);
    const path = id => `/cyber-review/api/utilities/${utility}/cases/${id}/coordination`;
    let access = null, value = null, generation = 0, busy = false, uncertain = false;
    const status = message => { el("status").textContent = message; };
    function can(action) {
      if (!access || !value || busy || uncertain) return false;
      if (!access.permissions.includes(action === "generate-proposal" ? "coordinate-agent" :
          ["review", "verify"].includes(action) ? "coordinate-review" : "coordinate")) return false;
      const record = value.record, draft = record?.drafts.at(-1), owner = record?.owner === access.actorId;
      if (action === "claim") return !record || !owner && record.stage !== "closed";
      if (!record) return false;
      if (action === "rebind") return owner && !value.sourceCurrent;
      if (!value.sourceCurrent) return false;
      if (action === "review") return record.stage === "awaiting-approval" && draft && !draft.review && draft.author !== access.actorId;
      if (action === "verify") return record.stage === "action-recorded" && draft?.action?.actor !== access.actorId && !draft?.verification;
      if (!owner) return false;
      if (action === "reopen") return record.stage === "closed";
      if (record.stage === "closed") return false;
      if (action === "acknowledge") return !record.acknowledgements[access.actorId];
      if (!record.acknowledgements[access.actorId]) return false;
      if (action === "generate-proposal") return value.agentEnabled && record.stage === "investigating" && !record.aiProposal;
      if (action === "follow-up") return true;
      if (action === "transition") return ["new", "triage", "action-proposed", "awaiting-approval"].includes(record.stage);
      if (action === "draft") return ["investigating", "action-proposed"].includes(record.stage);
      if (action === "record-action") return record.stage === "awaiting-approval" && !!value.activeDraft
        && Date.now() < Date.parse(value.activeDraft.review.expiresAt);
      return action === "close" && record.stage === "verified";
    }
    function buttons() {
      el("load").disabled = !access || busy;
      el("action").disabled = !value || busy || uncertain;
      el("submit").disabled = !can(el("action").value);
      el("copy-proposal").disabled = !value?.agentProposal || busy || uncertain;
      const action = el("action").value;
      for (const name of ["transition", "follow-up", "draft", "review", "proof"])
        el(name + "-fields").hidden = name === "proof" ? !["record-action", "verify"].includes(action) : name !== action;
    }
    function render(next, id) {
      value = validate(next, id); uncertain = false;
      el("summary").textContent = `${value.record?.stage || "Not claimed"}; revision ${value.record?.revision || 0}; `
        + `follow-up: ${value.deadlineStatus}; source: ${value.sourceCurrent ? "current" : "changed - rebind required"}.`;
      el("source").textContent = JSON.stringify(value.source, null, 2);
      el("record").textContent = JSON.stringify(value.record, null, 2);
      el("approved").textContent = value.activeDraft ? value.activeDraft.content : "No current unexpired approved coordination draft.";
      el("proposal").textContent = value.agentProposal ? value.agentProposal.result.summary
        : `No current model proposal. Attempt: ${value.record?.aiProposal?.status || "none"}; AI ${value.agentEnabled ? "enabled" : "disabled"}.`;
      el("proposal-technical").textContent = value.agentProposal ? JSON.stringify(value.agentProposal, null, 2) : "";
      el("note").value = ""; el("confirmed").checked = false;
      status("Saved coordination loaded. Review is not external-sharing or equipment authority.");
    }
    function clear() {
      generation += 1; access = value = null; busy = uncertain = false;
      el("panel").hidden = true;
      for (const name of ["case-id", "note", "due", "content", "expiry", "proof"]) el(name).value = "";
      for (const name of ["source", "record", "approved", "summary", "proposal", "proposal-technical"]) el(name).textContent = "";
      el("confirmed").checked = false; buttons();
    }
    function connect(next) {
      clear();
      if (next.coordinatorEnabled !== true || next.utilityId !== utility || !guid.test(next.actorId)
          || !next.permissions.includes("coordinate-view")) return;
      access = next; el("panel").hidden = false; buttons();
      status("Load an existing native or UC-01 source case; no case or work is created by loading.");
    }
    async function run(operation, mutation = false) {
      if (busy) return;
      const ticket = generation;
      let attempted = false;
      busy = true; buttons();
      try { await operation(() => generation === ticket, () => { attempted = true; }); }
      catch (error) {
        if (ticket === generation) {
          if (mutation && attempted) uncertain = true;
          status(error.message + (mutation && attempted ? " Outcome is not assumed. Reload before another change; no automatic retry." : ""));
        }
      } finally { if (ticket === generation) { busy = false; buttons(); } }
    }
    async function load() {
      if (!access) return;
      await run(async active => {
        uncertain = true;
        const id = el("case-id").value.trim();
        if (!guid.test(id)) throw new Error("Enter a canonical existing case GUID.");
        const next = await api(path(id));
        if (active()) render(next, id);
      });
    }
    el("load").addEventListener("click", load);
    function resetSelection() {
      generation += 1; value = null; busy = uncertain = false;
      for (const name of ["source", "record", "approved", "summary", "proposal", "proposal-technical"]) el(name).textContent = "";
      for (const name of ["note", "due", "content", "expiry", "proof"]) el(name).value = "";
      el("confirmed").checked = false; buttons();
    }
    el("case-id").addEventListener("input", resetSelection);
    el("copy-proposal").addEventListener("click", () => {
      if (!value?.agentProposal || busy || uncertain) return;
      el("content").value = value.agentProposal.result.summary;
      el("action").value = "draft"; buttons();
      status("Advisory text copied locally. Edit and explicitly save a new human draft; no approval or action occurred.");
    });
    el("action").addEventListener("change", () => { el("confirmed").checked = false; buttons(); });
    el("submit").addEventListener("click", () => {
      const action = el("action").value;
      if (!can(action)) { status("Fresh source, ownership, explicit permission and preceding human gates are required."); return; }
      return run(async (active, attempted) => {
        const id = el("case-id").value.trim(), draft = value.record?.drafts.at(-1);
        const body = {expectedRevision: value.record?.revision || 0, sourceSha256: value.sourceSha256, note: el("note").value.trim()};
        if (!body.note || body.note.length > 1000) throw new Error("Record a human coordination note.");
        if (action === "transition") body.stage = el("stage").value;
        if (action === "follow-up") body.dueAt = el("due").value.trim() || null;
        if (action === "draft") {
          body.content = el("content").value;
          if (!body.content.trim() || Array.from(body.content).length > 4000) throw new Error("A complete draft up to 4000 characters is required.");
        }
        if (["review", "record-action", "verify"].includes(action)) body.draftSha256 = draft.draftSha256;
        if (action === "review") {
          body.decision = el("decision").value; body.contentReviewed = el("confirmed").checked;
          body.expiresAt = body.decision === "approve" ? el("expiry").value.trim() : null;
          if (body.decision === "approve" && (!body.contentReviewed || !Number.isFinite(Date.parse(body.expiresAt))))
            throw new Error("Review the complete saved draft and supply an expiry within 24 hours.");
        }
        if (["record-action", "verify"].includes(action)) {
          body.proofReference = el("proof").value.trim();
          if (!body.proofReference || body.proofReference.length > 256) throw new Error("A bounded human proof reference is required.");
        }
        attempted();
        const next = await api(path(id) + "/" + action, body);
        if (active()) render(next, id);
      }, true);
    });
    clear();
    return {connect, clear, select: async id => { resetSelection(); el("case-id").value = id; await load(); }, can,
      isBusy: () => busy, hasUnsavedChanges: () => uncertain || el("confirmed").checked
        || ["note", "due", "content", "expiry", "proof"].some(name => !!el(name).value.trim())};
  }
  return {create, validate};
})();
if (typeof module !== "undefined") module.exports = ResponseCoordination;
