"use strict";
const ProcedureManagement = (() => {
  const utility = "utility-demo-001", guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  const selfApproval = "role-authorized-self-approval";
  const hash = /^[a-f0-9]{64}$/, id = /^[a-z][a-z0-9-]{1,63}$/, edition = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
  function validate(value) {
    const library = value?.library;
    if (!guid.test(value?.actorId) || !Array.isArray(value.permissions)
        || !value.permissions.includes("procedure-view")
        || library?.id !== "procedure-library" || library.schemaVersion !== "1" || library.utilityId !== utility
        || !Number.isSafeInteger(library.revision) || library.revision < 0
        || !library.documents || Array.isArray(library.documents) || typeof library.documents !== "object"
        || Object.keys(library.documents).length > 32)
      throw new Error("Procedure library differs from the authorized scope.");
    for (const [name, versions] of Object.entries(library.documents)) {
      if (!id.test(name) || !versions || Array.isArray(versions) || typeof versions !== "object"
          || !Object.keys(versions).length || Object.keys(versions).length > 8)
        throw new Error("Invalid procedure version history.");
      for (const [version, entry] of Object.entries(versions)) {
        const document = entry.document, review = entry.review, publication = entry.publication;
        if (!edition.test(version) || version.length > 32 || document?.utilityId !== utility
            || document.documentId !== name || document.version !== version || document.schemaVersion !== "1"
            || typeof document.content !== "string" || !document.content.trim()
            || Array.from(document.content).length > 8000 || !hash.test(entry.contentSha256)
            || !hash.test(entry.sourceSha256) || !guid.test(entry.author)
            || !Number.isFinite(Date.parse(entry.uploadedAt))
            || review && (!guid.test(review.reviewer)
              || (review.reviewer === entry.author ? review.approvalMode !== selfApproval : "approvalMode" in review)
              || !["approve", "reject"].includes(review.decision) || !Number.isFinite(Date.parse(review.at)))
            || publication && (!guid.test(publication.operationId) || !guid.test(publication.publisher)
              || review?.decision !== "approve" || !["publishing", "unknown", "published"].includes(publication.status))
            || publication?.status === "published" && (publication.pin?.documentId !== name
              || publication.pin.version !== version || publication.pin.contentSha256 !== entry.contentSha256
              || publication.pin.reviewer !== review.reviewer || !Number.isFinite(Date.parse(publication.completedAt))))
          throw new Error("Procedure content, approval or publication binding is invalid.");
      }
    }
    return value;
  }
  function create(document, api, basePath = "/administration") {
    const el = name => document.getElementById("procedure-" + name);
    const path = `${basePath}/api/configuration/utilities/${utility}/procedures`;
    let generation = 0, access = null, selected = null, busy = false, uncertain = false, connected = false;
    let menuLinks = [];
    const note = message => { el("status").textContent = el("menu-status").textContent = message; };
    const state = entry => entry.publication?.status === "published" ? "Published"
      : entry.publication ? "Publication unconfirmed"
      : entry.review?.decision === "approve" ? "Approved - not yet published"
      : entry.review?.decision === "reject" ? "Rejected" : "Waiting for approval";
    const allowed = action => access?.permissions.includes("procedure-" + action);
    const time = value => Number.isFinite(Date.parse(value))
      ? new Intl.DateTimeFormat("en-GB", {dateStyle: "medium", timeStyle: "medium", timeZone: "UTC"})
        .format(new Date(value)) + " UTC" : "Not recorded";
    const selfReviewBlocked = () => selected?.author === access?.actorId && !access?.permissions.includes("approve-own");
    function buttons() {
      const blocked = busy || uncertain || !access, review = selected?.review, publication = selected?.publication;
      for (const [, link] of menuLinks) link.setAttribute("aria-disabled", String(blocked));
      el("reload").disabled = busy || !connected;
      el("upload").disabled = blocked || !allowed("upload");
      for (const name of ["document-id", "version", "file"]) el(name).disabled = blocked || !allowed("upload");
      el("select").disabled = busy || !access;
      el("review").disabled = blocked || !allowed("review") || !selected || !!review
        || selfReviewBlocked() || !el("confirmed").checked;
      el("reject").disabled = blocked || !allowed("review") || !selected || !!review || selfReviewBlocked();
      el("confirmed").disabled = blocked || !allowed("review") || !selected || !!review || selfReviewBlocked();
      el("note").disabled = blocked || !allowed("review") || !selected || !!review;
      el("publish").disabled = blocked || !allowed("publish") || review?.decision !== "approve" || !!publication;
      el("reconcile").disabled = blocked || !allowed("publish")
        || !["publishing", "unknown"].includes(publication?.status);
    }
    function select() {
      const key = el("select").value;
      const pair = key ? JSON.parse(key) : [];
      selected = access?.library.documents[pair[0]]?.[pair[1]] || null;
      el("detail").hidden = !selected;
      el("selection-state").textContent = selected
        ? `${selected.document.documentId} / ${selected.document.version}: ${state(selected)}.` : "No saved procedure selected.";
      for (const [key, link] of menuLinks)
        link.setAttribute("aria-current", key === el("select").value ? "true" : "false");
      el("content").textContent = selected?.document.content || "";
      el("receipt").replaceChildren();
      if (selected) {
        const heading = /^#{1,2} +([^\r\n]{1,160})/.exec(selected.document.content);
        const fields = [
          ["Document", heading?.[1] || selected.document.documentId],
          ["Edition", selected.document.version], ["Status", state(selected)],
          ["Uploaded", time(selected.uploadedAt)], ["Author audit ID", selected.author],
          ["Human review", selected.review
            ? `${selected.review.decision === "approve" ? "Approved" : "Rejected"}; ${time(selected.review.at)}`
              + (selected.review.approvalMode === selfApproval ? "; role-authorized self-review, not independent review" : "")
            : "Not recorded"],
          ["Reviewer audit ID", selected.review?.reviewer || "Not recorded"],
          ["Published", selected.publication?.status === "published" ? time(selected.publication.completedAt) : "Not confirmed"],
          ["Publisher audit ID", selected.publication?.publisher || "Not recorded"],
        ];
        for (const [label, text] of fields) {
          const term = document.createElement("dt"), description = document.createElement("dd");
          term.textContent = label; description.textContent = text; el("receipt").append(term, description);
        }
      }
      el("provenance").textContent = selected ? JSON.stringify({...selected, document: {
        documentId: selected.document.documentId, version: selected.document.version}}, null, 2) : "";
      el("reference").textContent = selected?.publication?.status === "published"
        ? `In Link published operating procedures, choose ${selected.document.documentId}, edition ${selected.document.version}. `
          + "Save, review and publish plant settings separately. Publication does not establish this procedure's applicability to a case." : "";
      el("link").hidden = selected?.publication?.status !== "published";
      el("review-mode").textContent = !selected ? "" : selected.review
        ? selected.review.approvalMode === selfApproval
          ? "Recorded role-authorized self-review; this is not independent review."
          : "Recorded decision by a different authorized reviewer."
        : access.permissions.includes("approve-own")
          ? "Your assignment permits reviewing your own upload. Verify the complete saved text; self-review is recorded, not independent review."
          : "A different authorized person must review this upload.";
      el("confirmed").checked = false; el("note").value = "";
      buttons();
    }
    function render(value, previous = el("select").value) {
      access = validate(value);
      const options = [];
      for (const [name, versions] of Object.entries(access.library.documents))
        for (const [version, entry] of Object.entries(versions)) {
          const option = document.createElement("option"); option.value = JSON.stringify([name, version]);
          option.textContent = `${name} / ${version} - ${state(entry)}`;
          options.push(option);
        }
      const groups = [
        ["Waiting for approval", entry => !entry.review && !entry.publication],
        ["Approved - not yet published", entry => entry.review?.decision === "approve" && !entry.publication],
        ["Published", entry => entry.publication?.status === "published"],
        ["Rejected or unconfirmed versions", entry => entry.review?.decision === "reject"
          || !!entry.publication && entry.publication.status !== "published"],
      ];
      const ticket = generation;
      menuLinks = []; el("menu").replaceChildren();
      for (const [title, includes] of groups) {
        const group = document.createElement("section"), heading = document.createElement("h3");
        const entries = Object.entries(access.library.documents).flatMap(([name, versions]) =>
          Object.entries(versions).filter(([, entry]) => includes(entry)).map(([version]) => [name, version]));
        heading.textContent = `${title} (${entries.length})`; group.append(heading);
        for (const pair of entries) {
          const link = document.createElement("a"), key = JSON.stringify(pair);
          link.href = "#procedure-library"; link.textContent = `${pair[0]} / ${pair[1]}`;
          link.addEventListener("click", event => {
            if (ticket !== generation || !access || uncertain || busy) { event.preventDefault(); return; }
            el("select").value = key; select(); el("library").focus();
          });
          menuLinks.push([key, link]); group.append(link);
        }
        if (!entries.length) {
          const empty = document.createElement("p"); empty.textContent = "None."; group.append(empty);
        }
        el("menu").append(group);
      }
      const placeholder = document.createElement("option");
      placeholder.value = ""; placeholder.textContent = "Choose a saved procedure";
      el("select").replaceChildren(placeholder, ...options);
      el("select").value = options.some(item => item.value === previous) ? previous : "";
      uncertain = false; select();
      note(options.length ? "Choose a saved procedure by name and version to review its text and status."
        : "No saved operating procedures for this utility.");
    }
    function clear(message = "Sign in and choose a utility to review operating procedures.") {
      generation += 1; access = selected = null; busy = uncertain = connected = false;
      menuLinks = []; el("menu").replaceChildren(); el("controls").hidden = true;
      el("detail").hidden = true; el("select").replaceChildren(); el("select").value = "";
      for (const name of ["document-id", "version", "file", "note"]) el(name).value = "";
      el("content").textContent = el("provenance").textContent = el("reference").textContent = "";
      el("receipt").replaceChildren(); el("link").hidden = true;
      el("review-mode").textContent = "";
      el("selection-state").textContent = "";
      note(message);
      el("confirmed").checked = false; buttons();
    }
    async function run(operation, mutation = false) {
      if (busy) return;
      const ticket = generation;
      let attempted = false;
      busy = true; buttons();
      try { await operation(() => ticket === generation, () => { attempted = true; }); }
      catch (error) {
        if (ticket === generation) {
          if ([401, 403].includes(error.status)) {
            clear("Operating procedures unavailable: " + error.message);
            return;
          }
          if (mutation && attempted) uncertain = true;
          note(error.message + (mutation && attempted ? " Outcome is not assumed. Reload procedure history before another action; do not retry publication." : ""));
        }
      } finally { if (ticket === generation) { busy = false; buttons(); } }
    }
    async function connect(selectedUtility, permissions) {
      clear();
      if (!selectedUtility) { note("Choose a utility to check operating procedure access."); return; }
      if (selectedUtility !== utility) {
        note(`Operating procedure management is not available for ${selectedUtility}.`); return;
      }
      if (!permissions.includes("procedure-view")) {
        note("Your account is not permitted to view this utility's operating procedures."); return;
      }
      connected = true;
      el("controls").hidden = false;
      note("Reading saved operating procedures...");
      await run(async active => {
        const value = await api(path);
        if (active()) render(value);
      });
    }
    el("reload").addEventListener("click", () => run(async active => {
      uncertain = true;
      const value = await api(path);
      if (active()) render(value);
    }));
    el("select").addEventListener("change", select);
    el("confirmed").addEventListener("change", buttons);
    el("upload").addEventListener("click", () => run(async (active, attempted) => {
      if (uncertain || !allowed("upload")) throw new Error("Procedure upload authority and fresh history are required.");
      const file = el("file").files[0], documentId = el("document-id").value.trim(), version = el("version").value.trim();
      if (!file || !/\.(txt|md)$/i.test(file.name) || !file.size || file.size > 32768
          || !id.test(documentId) || !edition.test(version) || version.length > 32)
        throw new Error("Select UTF-8 .txt/.md up to 32 KiB, a procedure ID and semantic version.");
      const bytes = new Uint8Array(await file.arrayBuffer());
      const content = new TextDecoder("utf-8", {fatal: true}).decode(bytes);
      if (!content.trim() || Array.from(content).length > 8000 || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(content))
        throw new Error("A complete UTF-8 procedure of at most 8000 characters is required; no truncation.");
      if (!active()) return;
      attempted();
      const value = await api(path, {expectedRevision: access.library.revision, documentId, version,
        sourceFormat: /\.md$/i.test(file.name) ? "markdown" : "text",
        sourceBase64: btoa(String.fromCharCode(...bytes))});
      if (active()) {
        validate(value);
        if (!value.library.documents[documentId]?.[version])
          throw new Error("The uploaded edition is not confirmed in saved history. No other document was selected.");
        render(value, JSON.stringify([documentId, version])); el("file").value = "";
        el("detail").focus?.();
      }
    }, true));
    for (const action of ["review", "reject", "publish", "reconcile"])
      el(action).addEventListener("click", () => run(async (active, attempted) => {
        const review = action === "review" || action === "reject";
        if (uncertain || !selected || !allowed(review ? "review" : "publish"))
          throw new Error("Fresh saved history and explicit procedure authority are required.");
        if (review && (selfReviewBlocked() || selected.review
            || action === "review" && !el("confirmed").checked))
          throw new Error("Assigned review authority and complete saved-content attestation are required.");
        if (!review && (selected.review?.decision !== "approve"
            || (action === "publish" ? !!selected.publication : !["publishing", "unknown"].includes(selected.publication?.status))))
          throw new Error("Only approved, eligible publication state can be selected.");
        const body = {expectedRevision: access.library.revision, contentSha256: selected.contentSha256};
        if (review) {
          body.decision = action === "review" ? "approve" : "reject";
          body.note = el("note").value.trim(); body.contentReviewed = el("confirmed").checked;
          if (!body.note || body.note.length > 1000) throw new Error("Record a bounded human review note.");
        }
        attempted();
        const value = await api(`${path}/${selected.document.documentId}/${selected.document.version}/${review ? "review" : action}`,
          body, AbortSignal.timeout(90000));
        if (active()) render(value);
      }, true));
    clear();
    return {connect, clear};
  }
  return {create, validate};
})();
if (typeof module !== "undefined") module.exports = ProcedureManagement;
