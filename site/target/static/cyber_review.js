"use strict";
const CyberReviewPanel = (() => {
  const readable = typeof module !== "undefined" ? require("./case_readable.js") : CaseReadable;
  const utility = "utility-demo-001";
  const guid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  const hash = /^[a-f0-9]{64}$/;
  function validateCase(value, id) {
    if (!value || value.id !== id || value.utilityId !== utility
        || !Number.isSafeInteger(value.revision) || value.revision < 1
        || !Array.isArray(value.versions) || !value.versions.length || value.versions.length > 8
        || !Array.isArray(value.audit) || value.audit.length > 32)
      throw new Error("Saved case differs from the requested scope.");
    for (const [index, item] of value.versions.entries()) {
      const packet = item.packet;
      if (item.version !== index + 1 || !hash.test(item.packetSha256) || !guid.test(item.submittedBy)
          || !Number.isFinite(Date.parse(item.submittedAt)) || packet?.sentinelIncidentId !== id
          || typeof packet.reportMarkdown !== "string"
          || new TextEncoder().encode(packet.reportMarkdown).length > 64000
          || !hash.test(packet.reportSha256) || !guid.test(packet.binding?.workspaceId)
          || !hash.test(packet.binding?.configurationSha256) || !hash.test(packet.binding?.contextSha256)
          || !Number.isSafeInteger(packet.configurationVersion) || packet.configurationVersion < 1
          || packet.configurationVersion !== packet.binding.configurationVersion
          || !Array.isArray(packet.assetIds) || !packet.assetIds.length || packet.assetIds.length > 16
          || new Set(packet.assetIds).size !== packet.assetIds.length)
        throw new Error("Invalid saved report version or source binding.");
    }
    const latest = value.versions.at(-1);
    if (value.review && (!["approve", "reject"].includes(value.review.decision)
        || value.review.packetSha256 !== latest.packetSha256 || !guid.test(value.review.reviewer)
        || (value.review.reviewer === latest.submittedBy
          ? value.review.approvalMode !== "role-authorized-self-approval"
          : Object.hasOwn(value.review, "approvalMode"))
        || value.review.verificationMethod !== "human-attestation-not-api-verification"
        || value.review.decision === "approve" && value.review.nativeSourceCheckedByReviewer !== true))
      throw new Error("Invalid review identity or approval record.");
    if (value.handoff && (value.review?.decision !== "approve"
        || value.handoff.status !== "ready-not-dispatched" || value.handoff.packetSha256 !== latest.packetSha256))
      throw new Error("Unexpected dispatched or unapproved handoff.");
    return value;
  }
  function create(document, api, actions) {
    const el = id => document.getElementById("cyber-" + id);
    const path = "/cyber-review/api/utilities/" + utility;
    let generation = 0, access = null, current = null, mapping = null, boxes = [], reportSource = null;
    let dirty = false, busy = false, reloadRequired = false, knownNew = false, impactEnabled = false, initialEnabled = false;
    let coachButtons = [], coachUncertain = false;
    let selectedAuditId = null;
    const coordinator = typeof ResponseCoordination === "undefined" ? null : ResponseCoordination.create(document, api);
    const selection = {
      beforeSelectionChange: () => {
        if (busy || coordinator?.isBusy?.()) { note("Wait for the current case request before changing selection."); return false; }
        if ((dirty || coordinator?.hasUnsavedChanges?.())
            && !actions.confirmDiscard("Changing cases discards unsaved case edits. Continue?")) return false;
        coordinator?.clear();
        if (access) coordinator?.connect(access);
        generation += 1; current = mapping = reportSource = null; boxes = [];
        dirty = knownNew = reloadRequired = false; selectedAuditId = null;
        for (const id of ["case-id", "configuration", "defender", "session", "start", "end", "markdown", "file", "note"])
          el(id).value = "";
        el("attested").checked = false;
        if (actions.externalInventory) el("advanced").open = false;
        el("assets").replaceChildren(); emptyView(); buttons();
        return true;
      },
      openAudit: id => {
        if (!access?.permissions.includes("view") || !guid.test(id) || busy) return;
        generation += 1; selectedAuditId = id; emptyView();
        note("Reading the selected sign-in case...");
        run(async active => {
          const value = await api(`${path}/failed-signins`);
          if (active()) { renderFailedSignins(value); note("Selected sign-in case loaded. No agent, decision or notification was started."); }
        });
      },
      openNative: id => {
        if (!access?.permissions.includes("view") || !guid.test(id) || busy) return;
        if (dirty && !actions.confirmDiscard("Opening a report discards unsaved report edits. Continue?")) return;
        generation += 1; busy = false; current = mapping = null;
        emptyView(); el("case-id").value = id;
        note("Reading the selected saved report...");
        run(async active => {
          const value = await api(`${path}/cases/${id}`);
          if (active()) { render(value); note("Saved report loaded from investigation history. No decision or dispatch occurred."); }
        });
      },
    };
    const investigations = actions.externalInventory || typeof InvestigationsPanel === "undefined"
      ? null : InvestigationsPanel.create(document, api, selection);
    const note = message => { el("status").textContent = message; };
    const selectedId = () => {
      const id = el("case-id").value.trim();
      if (!guid.test(id)) throw new Error("Enter the canonical Sentinel incident GUID.");
      return id;
    };
    function buttons() {
      const permissions = access?.permissions || [];
      const latest = current?.versions.at(-1);
      for (const {control, locked} of coachButtons)
        control.disabled = busy || coachUncertain || locked || !access?.permissions.includes("coach");
      el("sign-in").hidden = !!access || actions.globalSession === true;
      el("sign-out").hidden = !access || actions.globalSession === true;
      el("open").disabled = !access || busy;
      el("failed-signins-load").disabled = !access || busy;
      el("submit-form").hidden = !permissions.includes("submit");
      el("review-form").hidden = !permissions.includes("review");
      el("submit").disabled = !access || busy || !permissions.includes("submit");
      el("save").disabled = !mapping || busy || reloadRequired || !(current || knownNew)
        || Number(el("configuration").value) !== mapping.configurationVersion;
      el("review").disabled = !latest || busy || dirty || reloadRequired || !!current.review
        || latest.submittedBy === access?.actorId && !permissions.includes("review-own")
        || !permissions.includes("review");
      el("handoff-load").disabled = busy || dirty || reloadRequired
        || current?.review?.decision !== "approve" || !permissions.includes("review");
      el("impact-load").disabled = !latest || busy || dirty || reloadRequired;
      el("impact-dispatch").disabled = !impactEnabled || !latest || busy || dirty || reloadRequired
        || current?.review?.decision !== "approve" || !permissions.includes("review");
      el("initial-load").disabled = !access || busy || !guid.test(el("case-id").value.trim());
      el("initial-notify").disabled = !initialEnabled || busy || reloadRequired || !permissions.includes("submit")
        || !guid.test(el("case-id").value.trim());
      el("review-help").textContent = !latest ? "Load a saved version before reviewing."
        : dirty || reloadRequired ? "Unsaved edits or an uncertain change require reloading before review."
        : current.review ? `This version already has a recorded ${current.review.decision} decision.`
        : latest.submittedBy === access?.actorId ? permissions.includes("review-own")
          ? "Your assigned role permits reviewing your own import. Verify the source and record a decision; this is not independent review."
          : "A different authorized person must review the report you submitted."
        : !permissions.includes("review") ? "Your assignment does not allow review."
        : "Review the literal report and binding below, verify the native sources, then record a decision.";
    }
    function emptyView() {
      actions.onBriefing?.(utility, selectedAuditId ? "hmi-failed-signins" : "native-report",
        selectedAuditId || current?.id || el("case-id").value, false);
      el("case-workspace").hidden = el("audit-workspace").hidden = true;
      el("saved").hidden = true;
      for (const id of ["summary", "binding", "report", "handoff", "impact", "initial"]) el(id).textContent = "";
      el("review-summary").textContent = ""; el("impact-readable").replaceChildren();
      el("briefing").replaceChildren(); el("saved").open = false;
      el("failed-signins").textContent = "";
      el("failed-signins").replaceChildren();
      coachButtons = []; coachUncertain = false;
      impactEnabled = initialEnabled = false;
      el("versions").replaceChildren(); el("audit").replaceChildren();
    }
    function clear() {
      investigations?.clear();
      coordinator?.clear();
      generation += 1;
      access = current = mapping = reportSource = selectedAuditId = null; boxes = [];
      dirty = busy = reloadRequired = knownNew = false;
      for (const id of ["case-id", "configuration", "defender", "session", "start", "end", "markdown", "file", "note"])
        el(id).value = "";
      el("attested").checked = false; el("decision").value = "reject";
      el("assets").replaceChildren();
      el("mapping").textContent = "Load a published policy with pinned reviewed context; no draft/seed fallback.";
      emptyView(); buttons(); note("Sign in with an assigned investigation role. Evidence-reader access alone does not authorize report changes.");
    }
    function changed() {
      dirty = true; impactEnabled = false;
      el("attested").checked = false; el("handoff").textContent = ""; el("impact").textContent = ""; buttons();
    }
    function node(tag, text) {
      const result = document.createElement(tag); result.textContent = text; return result;
    }
    function render(value) {
      current = validateCase(value, selectedId()); knownNew = false; dirty = false; reloadRequired = false;
      actions.onCaseSelected?.("native-report", current.id);
      el("case-workspace").hidden = false;
      mapping = null; boxes = []; el("assets").replaceChildren();
      const latest = current.versions.at(-1), packet = latest.packet;
      readable.render(document, el("briefing"), {utilityId: utility, caseId: current.id}, {
        caseTitle: /^# +([^\r\n]{1,160})/.exec(packet.reportMarkdown)?.[1] || "Saved native investigation report",
        incidentDetails: `Imported report version ${latest.version}. Native report provenance is human-attested, not automatically verified.`,
        observedStart: packet.activityStart, observedEnd: packet.activityEnd,
        statusLabel: current.review ? "Report review recorded" : "Awaiting authorized report review",
        reviewSummary: current.review ? `Report ${current.review.decision === "approve" ? "approved for handoff readiness" : "rejected"}. `
          + `Recorded ${readable.time(current.review.reviewedAt)}. This is not approval of plant findings or case resolution.`
          : "No human decision recorded on this report.",
        displayContext: current.displayContext,
      });
      reportSource = packet.reportMarkdown; el("file").value = "";
      el("configuration").value = packet.configurationVersion;
      for (const [id, field] of [["defender", "defenderIncidentId"], ["session", "nativeSessionId"],
        ["start", "activityStart"], ["end", "activityEnd"], ["markdown", "reportMarkdown"]])
        el(id).value = packet[field];
      el("note").value = ""; el("attested").checked = false; el("decision").value = "reject";
      el("handoff").textContent = ""; el("saved").hidden = false;
      el("impact").textContent = ""; impactEnabled = false;
      el("summary").textContent = `Saved report version ${latest.version}. `
        + (current.review ? `Review: ${current.review.decision === "approve" ? "approved" : "rejected"} at ${readable.time(current.review.reviewedAt)}.${
          current.review.approvalMode ? " Role-authorized self-review; not independent review." : ""}`
          : "Awaiting authorized review.");
      el("review-summary").textContent = current.review
        ? `Report ${current.review.decision === "approve" ? "approved for handoff readiness" : "rejected"}. `
          + (current.review.note ? "Review note: " + readable.prose(current.review.note) + " " : "")
          + "This is not approval of plant findings, equipment action or case resolution."
        : "No human decision recorded on this report.";
      el("binding").textContent = JSON.stringify({
        packetSha256: latest.packetSha256, reportSha256: packet.reportSha256,
        submittedBy: latest.submittedBy, submittedAt: latest.submittedAt,
        defenderIncidentId: packet.defenderIncidentId, nativeSessionId: packet.nativeSessionId,
        activityStart: packet.activityStart, activityEnd: packet.activityEnd,
        assetIds: packet.assetIds, binding: packet.binding,
      }, null, 2);
      el("report").textContent = packet.reportMarkdown;
      el("versions").replaceChildren(...current.versions.map(item => {
        const detail = node("details", "");
        detail.append(node("summary", `Version ${item.version}; ${item.submittedAt}; ${item.packetSha256}`));
        const text = node("pre", item.packet.reportMarkdown); text.className = "cyber-text"; detail.append(text);
        return detail;
      }));
      el("audit").replaceChildren(...current.audit.map(item => node("li",
        `${item.action} by ${item.actor} at ${item.at}; packet ${item.packetSha256}`
        + (item.note ? `; note: ${item.note}` : ""))));
      el("mapping").textContent = "Stored source bindings are shown above. Reload reviewed assets before submitting a revision.";
      buttons();
      actions.onBriefing?.(utility, "native-report", current.id, true);
    }
    async function run(operation, mutation = false) {
      if (busy) return;
      const ticket = generation;
      let attempted = false;
      busy = true; buttons(); el("handoff").textContent = "";
      try { await operation(() => ticket === generation, () => { attempted = true; }); }
      catch (error) {
        if (ticket === generation) {
          if (mutation && attempted) { reloadRequired = true; el("attested").checked = false; }
          note(error.message + (mutation && attempted ? " Outcome is not assumed. Copy edits, then reload the saved case before another change." : ""));
        }
      } finally { if (ticket === generation) { busy = false; buttons(); } }
    }
    async function connect(assignment) {
      clear();
      const ticket = generation;
      try {
        const value = assignment || await api("/cyber-review/api/access");
        if (ticket !== generation) return;
        if (value.utilityId !== utility || !guid.test(value.actorId) || !Array.isArray(value.permissions)
            || !value.permissions.includes("view") || new Set(value.permissions).size !== value.permissions.length
            || value.permissions.some(item => !["view", "submit", "review", "review-own", "coach",
              "coordinate-view", "coordinate", "coordinate-review", "coordinate-agent"].includes(item)))
          throw new Error("Invalid cyber-review assignment.");
        access = value; buttons();
        coordinator?.connect(value);
        investigations?.connect();
        note(`Signed in for ${utility}. Actions: ${value.permissions.join(", ")}. Choose an active case, or open History.`);
      } catch (error) { if (ticket === generation) note("Security review unavailable: " + error.message); }
    }
    el("sign-in").addEventListener("click", actions.signIn);
    el("sign-out").addEventListener("click", actions.signOut);
    el("case-id").addEventListener("input", () => {
      generation += 1; busy = false; current = mapping = null; boxes = [];
      knownNew = reloadRequired = false;
      el("assets").replaceChildren(); el("attested").checked = false; emptyView(); buttons();
      note("Load this Sentinel GUID before importing or reviewing a report.");
    });
    el("configuration").addEventListener("input", () => {
      generation += 1; busy = false;
      mapping = null; boxes = []; el("assets").replaceChildren(); changed();
    });
    el("submit-form").addEventListener("input", changed);
    el("markdown").addEventListener("input", () => { reportSource = null; changed(); });
    el("open-form").addEventListener("submit", event => {
      event.preventDefault();
      if (dirty && !actions.confirmDiscard("Reloading discards unsaved report edits. Continue?")) return;
      run(async active => {
        const id = selectedId();
        reloadRequired = true; buttons();
        let value;
        try { value = await api(`${path}/cases/${id}`); }
        catch (error) {
          if (!active()) return;
          if (error.status !== 404) throw error;
          current = null; knownNew = true; reloadRequired = false; dirty = false;
          emptyView(); note("No saved case exists for this GUID. An authorized submitter can import the actual native report.");
          return;
        }
        if (active()) { render(value); note("Saved version loaded. Verify the native sources before any decision."); }
      });
    });
    el("assets-load").addEventListener("click", () => run(async active => {
      const version = Number(el("configuration").value);
      if (!Number.isSafeInteger(version) || version < 1 || version > 2147483647)
        throw new Error("Enter the published utility settings version.");
      mapping = null; boxes = []; el("assets").replaceChildren();
      const value = await api(`${path}/configuration/${version}`);
      if (!active()) return;
      if (value.utilityId !== utility || value.configurationVersion !== version
          || !hash.test(value.configurationSha256) || !hash.test(value.contextSha256)
          || !Array.isArray(value.assets) || !value.assets.length || value.assets.length > 64
          || value.assets.some(asset => !/^[a-z][a-z0-9-]{1,63}$/.test(asset.id) || typeof asset.label !== "string")
          || new Set(value.assets.map(asset => asset.id)).size !== value.assets.length)
        throw new Error("Invalid reviewed asset selection.");
      mapping = value;
      for (const asset of value.assets) {
        const label = node("label", ""), box = document.createElement("input");
        box.type = "checkbox"; box.value = asset.id;
        box.checked = current?.versions.at(-1).packet.assetIds.includes(asset.id) || false;
        box.addEventListener("change", changed); boxes.push(box);
        label.append(box, node("span", `${asset.label} (${asset.id})`)); el("assets").append(label);
      }
      el("mapping").textContent = `Reviewed configuration ${version}, context ${value.contextVersion}. `
        + `Configuration SHA-256 ${value.configurationSha256}; context SHA-256 ${value.contextSha256}. `
        + "Select associated monitored assets. Association does not prove plant impact or causation.";
      note("Reviewed assets loaded. Import actual source content; saving does not approve it.");
    }));
    el("file").addEventListener("change", () => run(async active => {
      const file = el("file").files[0];
      if (!file || file.size > 64000) throw new Error("Select an actual native Markdown export up to 64000 bytes.");
      const report = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true}).decode(await file.arrayBuffer());
      if (active()) {
        reportSource = report; el("markdown").value = report; changed();
        note("UTF-8 export loaded locally with original text bytes preserved. Save explicitly to persist it.");
      }
    }));
    el("submit-form").addEventListener("submit", event => {
      event.preventDefault();
      run(async (active, attempted) => {
        const id = selectedId();
        if (!access?.permissions.includes("submit") || !mapping || reloadRequired || !(knownNew || current)
            || Number(el("configuration").value) !== mapping.configurationVersion)
          throw new Error("Load the case and reviewed asset mapping before submitting.");
        const report = {sentinelIncidentId: id, defenderIncidentId: el("defender").value,
          nativeSessionId: el("session").value, activityStart: el("start").value, activityEnd: el("end").value,
          reportMarkdown: reportSource === null ? el("markdown").value : reportSource,
          configurationVersion: mapping.configurationVersion,
          assetIds: boxes.filter(box => box.checked).map(box => box.value)};
        if (!report.assetIds.length) throw new Error("Select at least one reviewed monitored asset.");
        if (!report.reportMarkdown.trim() || new TextEncoder().encode(report.reportMarkdown).length > 64000)
          throw new Error("An actual native report up to 64000 UTF-8 bytes is required.");
        attempted();
        const value = await api(`${path}/cases`, {expectedRevision: current?.revision || 0, report});
        if (active()) { render(value); note(access.permissions.includes("review-own")
          ? "Report saved. Your role permits source-verified review of this exact version."
          : "Report saved. A different authorized person must review this version."); }
      }, true);
    });
    el("review-form").addEventListener("submit", event => {
      event.preventDefault();
      run(async (active, attempted) => {
        const latest = current?.versions.at(-1), decision = el("decision").value;
        if (!latest || dirty || reloadRequired || current.review || !access?.permissions.includes("review")
            || latest.submittedBy === access.actorId && !access.permissions.includes("review-own")
            || decision === "approve" && !el("attested").checked)
          throw new Error("An unchanged saved version, authorized reviewer and approval source check are required.");
        attempted();
        const value = await api(`${path}/cases/${current.id}/review`, {
          expectedRevision: current.revision, packetSha256: latest.packetSha256, decision,
          note: el("note").value, nativeSourceChecked: el("attested").checked,
        });
        if (active()) { render(value); note("Decision recorded. No plant-impact task or email was dispatched."); }
      }, true);
    });
    el("handoff-load").addEventListener("click", () => run(async active => {
      if (!current || dirty || reloadRequired || current.review?.decision !== "approve")
        throw new Error("Reload an approved current version.");
      const value = await api(`${path}/cases/${current.id}/handoff`);
      if (!active()) return;
      if (value.utilityId !== utility || value.caseId !== current.id
          || value.handoff?.status !== "ready-not-dispatched"
          || value.handoff.packetSha256 !== current.versions.at(-1).packetSha256
          || value.impactAssessment !== "not-performed" || value.notification !== "not-sent")
        throw new Error("Unexpected or dispatched handoff response.");
      el("handoff").textContent = `Ready - NOT dispatched. Handoff ${value.handoff.id}. `
        + "Plant impact: not performed. Notification: not sent. Native provenance remains human-attested.";
      note("Current source binding accepted for readiness only; no downstream operation occurred.");
    }));
    function renderImpact(value) {
      const latest = current?.versions.at(-1);
      if (!latest || value.utilityId !== utility || value.caseId !== current.id
          || value.reportVersion !== latest.version || value.packetSha256 !== latest.packetSha256
          || typeof value.enabled !== "boolean" || typeof value.notificationsEnabled !== "boolean"
          || !Array.isArray(value.tasks) || value.tasks.length > 256
          || !Array.isArray(value.notifications) || value.notifications.length > 256
          || value.tasks.some(task => task.caseId !== current.id || task.reportVersion !== latest.version
            || task.packetSha256 !== latest.packetSha256))
        throw new Error("Historical impact response differs from the exact selected report version.");
      el("impact").textContent = JSON.stringify(value, null, 2);
      el("impact-readable").replaceChildren();
      for (const task of value.tasks) {
        const view = node("section", "");
        readable.render(document, view, {utilityId: utility, caseId: current.id,
          followUp: {stages: {historical: task, operatorCoach: task.operatorCoaching,
            responseCoordinator: task.responseCoordination, exposureAssessment: task.exposureAssessment}}});
        el("impact-readable").append(view);
      }
      impactEnabled = value.enabled;
      note(value.enabled
        ? "Historical task and final email outbox status loaded. Submitted is not recipient delivery; historical evidence is not current plant state."
        : "Historical cyber-impact runtime is disabled. Reading this case did not activate it.");
    }
    el("impact-load").addEventListener("click", () => run(async active => {
      if (!current || dirty || reloadRequired) throw new Error("Reload the saved report first.");
      impactEnabled = false;
      const value = await api(`${path}/cases/${current.id}/impact/${current.versions.at(-1).version}`);
      if (active()) renderImpact(value);
    }));
    el("impact-dispatch").addEventListener("click", () => run(async (active, attempted) => {
      const latest = current?.versions.at(-1);
      if (!latest || !impactEnabled || dirty || reloadRequired
          || current.review?.decision !== "approve" || !access?.permissions.includes("review"))
        throw new Error("Reload the exact approved version and runtime status before dispatch.");
      attempted();
      const value = await api(`${path}/cases/${current.id}/impact`, {
        expectedRevision: current.revision, reportVersion: latest.version, packetSha256: latest.packetSha256,
      });
      if (active()) {
        renderImpact(value);
        note("Historical task admission recorded. Refresh status explicitly; no assessment or email delivery is assumed.");
      }
    }, true));
    function renderInitial(value) {
      if (value.utilityId !== utility || value.caseId !== selectedId()
          || typeof value.enabled !== "boolean" || typeof value.notificationsEnabled !== "boolean"
          || value.notification && (value.notification.caseId !== selectedId()
            || value.notification.utilityId !== utility || value.notification.kind !== "cybersecurity-initial"))
        throw new Error("Initial notification response differs from the selected incident.");
      initialEnabled = value.enabled && value.notificationsEnabled && value.admissionEnabled !== false;
      el("initial").textContent = JSON.stringify(value, null, 2);
      note("Initial security email status loaded. No report, historical assessment or recipient delivery is implied.");
    }
    function coachProgress(coaching) {
      const progress = coaching.progress;
      if (progress === undefined) return null;
      const receipt = value => value && guid.test(value.actor) && Number.isFinite(Date.parse(value.at));
      if (!hash.test(coaching.coachingSha256) || !progress
          || !Number.isSafeInteger(progress.revision) || progress.revision < 0 || progress.revision > 32
          || !Array.isArray(progress.audit) || progress.audit.length !== progress.revision
          || progress.audit.some(entry => !receipt(entry) || entry.coachingSha256 !== coaching.coachingSha256)
          || progress.acknowledgement !== null && !receipt(progress.acknowledgement)
          || !progress.steps || Array.isArray(progress.steps) || typeof progress.steps !== "object"
          || Object.entries(progress.steps).some(([step, entry]) => !/^[1-8]$/.test(step)
            || Number(step) > coaching.result.checklist.length || !receipt(entry) || typeof entry.reviewed !== "boolean")
          || !progress.acknowledgement && (progress.revision !== 0 || Object.keys(progress.steps).length))
        throw new Error("Coach review progress differs from its bound guidance.");
      return progress;
    }
    function coachChange(item, coaching, suffix, extra = {}) {
      return run(async active => {
        if (!access?.permissions.includes("coach") || coachUncertain)
          throw new Error("Reload UC-01 cases and verify your Coach action grant first.");
        try {
          const value = await api(`${path}/cases/${item.id}/operator-coaching/${suffix}`, {
            expectedRevision: coaching.progress.revision, coachingSha256: coaching.coachingSha256, ...extra,
          });
          if (value.utilityId !== utility || value.caseId !== item.id
              || value.operatorCoaching?.coachingSha256 !== coaching.coachingSha256
              || value.operatorCoaching?.progress?.revision !== coaching.progress.revision + 1)
            throw new Error("Saved Coach action differs from the selected guidance.");
          if (active()) {
            const refreshed = await api(`${path}/failed-signins`);
            if (active()) renderFailedSignins(refreshed);
          }
        } catch (error) {
          if (active()) coachUncertain = true;
          throw new Error(error.message + " Outcome is not assumed. Reload UC-01 cases before another Coach action.");
        }
      });
    }
    function renderFailedSignins(value) {
      if (value.utilityId !== utility || value.sourceKind !== "hmi-failed-signins"
          || typeof value.enabled !== "boolean" || typeof value.notificationsEnabled !== "boolean"
          || !Array.isArray(value.cases) || value.cases.length > 128
          || value.cases.some(item => item.utilityId !== utility || item.sourceKind !== "hmi-failed-signins"
            || !guid.test(item.id) || !hash.test(item.sourceEvidenceSha256)))
        throw new Error("UC-01 response differs from the owned audit-derived scope.");
      if (selectedAuditId) {
        const selected = value.cases.find(item => item.id === selectedAuditId);
        if (!selected) throw new Error("Selected sign-in case is not present in the authorized response. Refresh cases; no other case is substituted.");
        value = {...value, cases: [selected]};
        actions.onCaseSelected?.("hmi-failed-signins", selectedAuditId);
      }
      {
        el("audit-workspace").hidden = false;
        coachButtons = [];
        const view = el("failed-signins");
        const runtime = node("p", `Automatic UC-01 processing: ${value.enabled ? "enabled" : "paused"}. `
          + `Notifications: ${value.notificationsEnabled ? "enabled" : "paused"}.`);
        if (selectedAuditId) {
          const settings = node("details", ""); settings.append(node("summary", "Processing and notification settings"), runtime);
          view.replaceChildren(settings);
        } else view.replaceChildren(runtime);
        if (value.visibility?.status === "uc01-admission-unavailable")
          view.append(node("p", "Audit admission is unavailable. An empty case list is not proof of no suspicious activity."));
        if (!value.cases.length) view.append(node("p", "No audit-derived UC-01 case has been admitted. No Perception report is required."));
        const outcomes = {"insufficient-evidence": "Insufficient evidence to assess plant impact",
          "observed-operational-anomaly": "A configured-limit anomaly was observed",
          "no-impact-observed-in-available-evidence": "No configured-limit anomaly observed in the available evidence"};
        for (const item of value.cases) {
          const section = node(selectedAuditId ? "details" : "section", ""), result = item.assessment?.result;
          let selectedView = null;
          if (selectedAuditId) {
            section.append(node("summary", "Supporting evidence, execution and guidance review"));
            const observed = (item.sourceFinding?.records || []).map(record => record.observedAt)
              .filter(at => typeof at === "string" && Number.isFinite(Date.parse(at)))
              .sort((a, b) => Date.parse(a) - Date.parse(b));
            const briefing = node("div", "");
            readable.render(document, briefing, {utilityId: utility, caseId: item.id,
              followUp: {stages: {historical: item.assessment, operatorCoach: item.operatorCoaching,
                responseCoordinator: item.responseCoordination, exposureAssessment: item.exposureAssessment}}}, {
              caseTitle: "Repeated failed HMI sign-ins",
              incidentDetails: `${item.sourceFinding?.records?.length ?? "Unknown number of"} distinct failed logins. `
                + "Source: WaterGuard HMI audit; not a verified Sentinel incident read or native report.",
              observedStart: observed[0], observedEnd: observed.at(-1),
              statusLabel: "Saved sign-in evidence",
              displayContext: item.displayContext,
              sourceAssetId: new Set((item.sourceFinding?.records || []).map(record => record.sourceAssetId)).size === 1
                ? item.sourceFinding.records[0]?.sourceAssetId : undefined,
            });
            selectedView = node("section", ""); selectedView.append(briefing); selectedView.append(section);
          }
          section.append(node("h4", "Repeated failed HMI sign-ins"));
          section.append(node("p", `${item.sourceFinding?.records?.length ?? "Unknown number of"} distinct failed logins. `
            + "Source: WaterGuard HMI audit; not a verified Sentinel incident read or Perception report."));
          const observed = (item.sourceFinding?.records || []).map(record => record.observedAt)
            .filter(value => typeof value === "string" && Number.isFinite(Date.parse(value)))
            .sort((a, b) => Date.parse(a) - Date.parse(b));
          if (observed.length) section.append(node("p", `Saved sign-in window: ${readable.time(observed[0])} to ${readable.time(observed.at(-1))}.`));
          section.append(node("p", item.displayContext?.entities?.length
            ? "Equipment labels are shown in the briefing with their context source. Separate sensor display names are unavailable."
            : "Equipment and sensor display names were not recorded in this saved response."));
          section.append(node("p", "Plant assessment: " + (result ? outcomes[result.outcome] || result.outcome
            : item.assessment?.visibility ? "Unavailable because the context binding changed"
            : item.assessment?.status || item.assessmentAdmission || "pending")));
          if (result) {
            section.append(node("p", readable.prose(result.summary)));
            if (result.gaps?.includes("process-during-no-actual-observation"))
              section.append(node("p", "No plant reading was captured during the sign-in burst. Other logs cannot fill that gap."));
            const guidance = result.operatorGuidance;
            section.append(node("p", !guidance
              ? "Procedure availability was not recorded with this assessment. Any saved Coach selection is shown separately."
              : guidance.status === "complete"
              ? "Approved references were available. Availability alone does not prove that the Coach selected a procedure."
              : "Approved procedure content was unavailable or incomplete; no substitute guidance."));
            for (const entry of guidance?.documents || []) {
              if (entry.status === "available" && typeof entry.document?.content === "string")
                section.append(readable.procedure(document,
                  {...entry, contentSha256: entry.document.contentSha256}, utility));
              else section.append(node("p", "A configured procedure edition is unavailable; no substitute guidance."));
            }
          }
          const coaching = item.operatorCoaching;
          if (coaching) {
            section.append(node("h4", "Operator Coach"));
            section.append(node("p", coaching.visibility
              ? "Guidance unavailable: the Coach configuration or source binding changed."
              : `Coaching: ${readable.status(coaching.status)}.`));
            const guidance = coaching.visibility ? null : coaching.result;
            if (guidance) {
              if (guidance.guidanceScope === "local-failed-login-review-only")
                section.append(node("p", "Guidance follows Monitoring security triage only; " +
                  "it does not depend on or establish a completed plant-impact assessment."));
              if (!Array.isArray(guidance.checklist) || guidance.checklist.length > 8)
                throw new Error("Coach checklist exceeds the approved response shape.");
              for (const step of guidance.checklist) {
                if (step.document?.utilityId !== utility || step.document?.approvalVerified !== true
                    || step.documentId !== step.document.documentId || step.version !== step.document.version
                    || step.contentSha256 !== step.document.contentSha256 || !hash.test(step.contentSha256)
                    || typeof step.document.content !== "string")
                  throw new Error("Coach reference differs from an approved utility procedure.");
                section.append(readable.procedure(document, step, utility));
              }
              if (guidance.gaps?.length)
                section.append(node("p", "Procedure guidance has recorded evidence gaps; see Technical details."));
              if (guidance.outcome === "not-applicable")
                section.append(node("p", "No applicable procedure selected. This is not a safety or no-action verdict."));
              const progress = coachProgress(coaching);
              if (progress && guidance.outcome === "guidance") {
                if (guidance.checklist.some((step, index) => step.step !== index + 1))
                  throw new Error("Coach review steps differ from the bound checklist.");
                section.append(node("p", progress.acknowledgement
                  ? `Guidance acknowledged at ${readable.time(progress.acknowledgement.at)}. Identity is retained in Technical details.`
                  : "Guidance has not been acknowledged."));
                if (access?.permissions.includes("coach")) {
                  if (!progress.acknowledgement) {
                    const control = node("button", "Acknowledge guidance");
                    control.type = "button";
                    control.addEventListener("click", () => coachChange(item, coaching, "acknowledgement"));
                    coachButtons.push({control, locked: false}); section.append(control);
                  }
                  for (const step of guidance.checklist) {
                    const label = node("label", ""), control = node("input", "");
                    control.type = "checkbox"; control.checked = progress.steps[String(step.step)]?.reviewed === true;
                    control.addEventListener("change", () => coachChange(item, coaching, "checklist", {
                      step: step.step, reviewed: control.checked,
                    }));
                    coachButtons.push({control, locked: !progress.acknowledgement});
                    label.append(control, node("span", ` Reviewed complete ${readable.procedureName(step.document)} - version ${step.version}`));
                    section.append(label);
                  }
                }
                for (const [step, receipt] of Object.entries(progress.steps))
                  section.append(node("p", `Procedure ${step}: ${receipt.reviewed ? "reviewed" : "reopened"} by ` +
                    `an operator at ${readable.time(receipt.at)}. Identity is retained in Technical details.`));
                const count = Object.values(progress.steps).filter(entry => entry.reviewed).length;
                section.append(node("p", `${count} of ${guidance.checklist.length} procedures marked reviewed. ` +
                  "Operator-reported review only; not verified execution of procedure actions."));
              }
            }
            section.append(node("p", "Review complete approved procedures with an authorized operator. " +
              "Review tracking does not perform equipment actions, resolve the case or establish plant safety."));
          } else section.append(node("p", "Procedure selection was not recorded for this saved case."));
          for (const [key, label] of [["responseCoordination", "Response Coordinator automatic brief"],
            ["exposureAssessment", "Exposure Assessor"]]) {
            const advice = item[key];
            if (!advice) continue;
            section.append(node("h4", label));
            section.append(node("p", advice.visibility ? "Advice unavailable: its source or agent binding changed."
              : `Advisory processing: ${readable.status(advice.status)}.`));
            if (!advice.visibility && advice.status === "completed" && advice.result) {
              section.append(node("p", readable.prose(advice.result.summary)));
              if (key === "responseCoordination")
                section.append(node("p", `Suggested human follow-up: ${advice.result.followUpMinutes} minutes. ` +
                  "Not scheduled. No owner, acknowledgement or action approval has been assigned."));
              if (advice.result.gaps?.length)
                section.append(node("p", "Additional coverage gaps are recorded in Technical details."));
            }
            section.append(node("p", "Automatic advice only. No account blocking, external reporting or equipment action."));
          }
          for (const entry of item.notifications || [])
            section.append(node("p", `${entry.kind === "cybersecurity-initial" ? "Initial security email" : "Plant-assessment email"}: `
              + `${entry.status}${entry.serviceStatus ? ` / service ${entry.serviceStatus}` : ""}.`));
          section.append(node("p", "Service acceptance is not proof of inbox receipt. Findings do not establish compromise or cyber causation."));
          const details = node("details", "");
          details.append(node("summary", "Technical details"), node("pre", JSON.stringify(item, null, 2)));
          section.append(details); view.append(selectedView || section);
        }
        note(value.enabled
          ? "UC-01 audit-derived cases loaded. Perception is optional; missing evidence and delivery uncertainty remain explicit."
          : "UC-01 automatic admission is disabled. Reading this view did not activate it.");
        coachUncertain = false;
        if (selectedAuditId) actions.onBriefing?.(utility, "hmi-failed-signins", selectedAuditId, true);
      }
    }
    el("failed-signins-load").addEventListener("click", () => run(async active => {
      selectedAuditId = null;
      const value = await api(`${path}/failed-signins`);
      if (active()) renderFailedSignins(value);
    }));
    el("initial-load").addEventListener("click", () => run(async active => {
      const id = selectedId();
      initialEnabled = false;
      const value = await api(`${path}/cases/${id}/security-notification`);
      if (active()) renderInitial(value);
    }));
    el("initial-notify").addEventListener("click", () => run(async (active, attempted) => {
      if (!initialEnabled || reloadRequired || !access?.permissions.includes("submit"))
        throw new Error("Load notification status and verify your submit grant before queuing initial email.");
      const id = selectedId();
      attempted();
      const value = await api(`${path}/cases/${id}/security-notification`, {});
      if (active()) {
        renderInitial(value);
        note("Actual Sentinel source validated and initial outbox admission recorded. No report approval or email delivery is assumed.");
      }
    }, true));
    clear();
    return {connect, clear, isBusy: () => busy || !!coordinator?.isBusy?.(), prepareSelection: selection.beforeSelectionChange,
      hasUnsavedChanges: () => dirty || reloadRequired || coachUncertain || !!coordinator?.hasUnsavedChanges?.(),
      openCase: (source, id) => {
        if (!access || !guid.test(id) || !["native-report", "hmi-failed-signins"].includes(source)
            || !selection.beforeSelectionChange()) return false;
        if (source === "native-report") selection.openNative(id);
        else selection.openAudit(id);
        return true;
      }};
  }
  return {create, validateCase};
})();
if (typeof module !== "undefined") module.exports = CyberReviewPanel;
