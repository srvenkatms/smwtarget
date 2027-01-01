const test = require("node:test");
const assert = require("node:assert/strict");
const {createHash} = require("node:crypto");
const {create, validateCase} = require("../site/target/static/cyber_review.js");
const utility = "utility-demo-001", id = "a0000000-0000-4000-8000-000000000001";
const author = "b0000000-0000-4000-8000-000000000001";
const reviewer = "b0000000-0000-4000-8000-000000000002";
const digest = value => createHash("sha256").update(value).digest("hex");
const settle = () => new Promise(resolve => setImmediate(resolve));
function fixture() {
  const report = "# FIXTURE, NOT LIVE\n<script>alert('untrusted')</script>\r\n![image](https://invalid.test/image)\r\n";
  return {id, utilityId: utility, revision: 1, review: null, handoff: null, audit: [],
    versions: [{version: 1, submittedBy: author, submittedAt: "2026-12-11T18:00:00Z", packetSha256: "a".repeat(64),
      packet: {sentinelIncidentId: id, defenderIncidentId: "12345", nativeSessionId: "fixture-not-live",
        activityStart: "2026-12-11T17:00:00Z", activityEnd: "2026-12-11T17:10:00Z",
        reportMarkdown: report, reportSha256: digest(report), assetIds: ["tank-01"], configurationVersion: 2,
        binding: {workspaceId: "c0000000-0000-4000-8000-000000000001", configurationVersion: 2,
          configurationSha256: "b".repeat(64), contextVersion: "1.0.0", contextSha256: "c".repeat(64)}}}]};
}
function dom() {
  const nodes = new Map();
  function node(tag = "div", id = "") {
    let value = "";
    return {tag, id, textContent: "", children: [], events: {}, hidden: false, disabled: false, checked: false, files: [],
      get value() { return value; },
      set value(next) { value = id === "cyber-markdown" ? String(next).replace(/\r\n/g, "\n") : String(next); },
      set innerHTML(_) { throw new Error("Untrusted HTML rendering is forbidden."); },
      append(...items) { this.children.push(...items); },
      replaceChildren(...items) { this.children = items; },
      addEventListener(name, callback) { this.events[name] = callback; }};
  }
  const e = name => {
    const id = "cyber-" + name;
    if (!nodes.has(id)) nodes.set(id, node("div", id));
    return nodes.get(id);
  };
  return {e, document: {getElementById: id => e(id.slice(6)), createElement: node}};
}
async function browser(options = {}) {
  const {e, document} = dom();
  const state = {value: fixture(), actor: options.actor || reviewer,
    permissions: options.permissions || ["view", "review"], calls: [], intercept: null, discard: true};
  async function api(path, body) {
    state.calls.push({path, body});
    if (state.intercept) {
      const response = state.intercept(path, body);
      if (response !== undefined) return response;
    }
    if (path.endsWith("/api/access"))
      return {actorId: state.actor, utilityId: utility, permissions: state.permissions};
    if (path.includes("/configuration/"))
      return {utilityId: utility, ...fixture().versions[0].packet.binding,
        assets: [{id: "tank-01", label: "<img src=x onerror=alert(1)>", type: "Tank", limits: []}]};
    if (!state.value && !body) throw Object.assign(new Error("Case unavailable"), {status: 404});
    if (path.endsWith("/review")) {
      state.value.review = {decision: body.decision, reviewer: state.actor, reviewedAt: "2026-12-11T18:30:00Z",
        packetSha256: body.packetSha256, note: body.note, nativeSourceCheckedByReviewer: body.nativeSourceChecked,
        verificationMethod: "human-attestation-not-api-verification"};
      state.value.handoff = body.decision === "approve" ? {
        id: "handoff-fixture", status: "ready-not-dispatched", packetSha256: body.packetSha256} : null;
      state.value.revision += 1;
    } else if (path.endsWith("/handoff"))
      return {utilityId: utility, caseId: id, handoff: structuredClone(state.value.handoff),
        impactAssessment: "not-performed", notification: "not-sent"};
    else if (body) {
      state.value = {id, utilityId: utility, revision: (state.value?.revision || 0) + 1,
        versions: [...(state.value?.versions || []), {version: (state.value?.versions.length || 0) + 1,
          submittedBy: state.actor, submittedAt: "2026-12-11T18:00:00Z",
          packetSha256: "d".repeat(64), packet: {...body.report, reportSha256: digest(body.report.reportMarkdown),
            binding: fixture().versions[0].packet.binding}}],
        review: null, handoff: null, audit: []};
    }
    return structuredClone(state.value);
  }
  const panel = create(document, api, {
    signIn() {}, signOut() { panel.clear(); }, confirmDiscard: () => state.discard,
  });
  await panel.connect();
  async function fire(name, event = "click") {
    e(name).events[event]({preventDefault() {}});
    await settle();
  }
  async function load() {
    e("case-id").value = id;
    await fire("open-form", "submit");
  }
  return {e, state, panel, fire, load};
}
test("automatic Coordinator and Exposure advice remains literal and is not a human action", async () => {
  const b = await browser();
  const text = "<script>fixture untrusted advice</script>";
  const value = {utilityId: utility, sourceKind: "hmi-failed-signins", enabled: true,
    notificationsEnabled: true, cases: [{id, utilityId: utility, sourceKind: "hmi-failed-signins",
      sourceEvidenceSha256: "a".repeat(64), sourceFinding: {records: []},
      responseCoordination: {status: "completed", result: {
        summary: text, evidenceIds: [id], followUpMinutes: 15}},
      exposureAssessment: {status: "completed", result: {summary: text, evidenceIds: [id],
        gaps: [{family: "windows", reason: "no-records-in-window"}]}}}]};
  b.state.intercept = path => path.endsWith("/failed-signins") ? value : undefined;
  await b.fire("failed-signins-load");
  const section = b.e("failed-signins").children[1];
  assert.equal(section.children.filter(n => n.textContent === text).length, 2);
  assert.ok(section.children.some(n => /Not scheduled. No owner/.test(n.textContent)));
  assert.ok(section.children.some(n => /coverage gaps are recorded in Technical details/.test(n.textContent)));
  assert.equal(b.state.calls.at(-1).body, undefined);
  value.cases[0].responseCoordination.visibility = "stale-agent-result-suppressed";
  value.cases[0].exposureAssessment.visibility = "stale-agent-result-suppressed";
  await b.fire("failed-signins-load");
  assert.ok(!b.e("failed-signins").children[1].children.some(n => n.textContent === text));
});
test("selected native and sign-in cases use one briefing with saved observation dates and collapsed originals", async () => {
  const descendants = root => [root, ...root.children.flatMap(descendants)];
  const native = await browser();
  await native.load();
  assert.ok(descendants(native.e("briefing")).some(item => item.tag === "table"));
  assert.ok(descendants(native.e("briefing")).some(item => item.textContent.includes("First observed: 11 Dec 2026, 17:00:00 UTC")));
  assert.equal(native.e("saved").open, false);
  native.state.value.review = {decision: "approve", reviewer, reviewedAt: "2026-12-11T18:30:00Z",
    packetSha256: native.state.value.versions[0].packetSha256, note: "FICTIONAL saved review.",
    nativeSourceCheckedByReviewer: true, verificationMethod: "human-attestation-not-api-verification"};
  await native.load();
  const nativeText = descendants(native.e("briefing")).map(item => item.textContent).join(" ");
  assert.match(nativeText, /Report approved for handoff readiness/);
  assert.doesNotMatch(nativeText, /Findings approved/);
  const b = await browser();
  b.state.intercept = path => path.endsWith("/failed-signins") ? {
    utilityId: utility, sourceKind: "hmi-failed-signins", enabled: false, notificationsEnabled: false,
    cases: [{id, utilityId: utility, sourceKind: "hmi-failed-signins", sourceEvidenceSha256: "a".repeat(64),
      sourceFinding: {records: [{observedAt: "2026-12-11T16:00:00Z", sourceAssetId: "hmi-01"}]},
      displayContext: {utilityId: utility, caseId: id, status: "available", source: "published-version",
        configurationVersion: 2, publishedAt: "2026-12-10T12:00:00Z", utilityName: "FICTIONAL Setup utility",
        assetIds: ["hmi-01"], entities: [{id: "hmi-01", label: "FICTIONAL control-room HMI", type: "HMI"}],
        tagMappings: [], missingAssetIds: []},
      assessment: {status: "held-unknown"}, responseCoordination: {status: "completed",
        result: {summary: "FICTIONAL general advice, not procedure-derived."}}}],
  } : undefined;
  assert.equal(b.panel.openCase("hmi-failed-signins", id), true);
  await settle();
  const nodes = descendants(b.e("failed-signins"));
  assert.equal(nodes.filter(item => item.tag === "table").length, 1);
  assert.ok(nodes.some(item => item.textContent.includes("First observed: 11 Dec 2026, 16:00:00 UTC")));
  assert.ok(nodes.some(item => item.textContent.includes("Not yet classified")));
  assert.ok(nodes.some(item => item.textContent.includes("Utility: FICTIONAL Setup utility")));
  assert.ok(nodes.some(item => item.textContent.includes("Equipment: FICTIONAL control-room HMI")));
  assert.ok(nodes.some(item => item.textContent.includes("published settings version 2")));
  assert.ok(nodes.some(item => item.tag === "details" && !item.open
    && item.children[0]?.textContent === "Supporting evidence, execution and guidance review"));
  assert.ok(b.state.calls.every(call => call.body === undefined));
  b.panel.clear();
  assert.equal(b.e("briefing").children.length, 0);
  assert.equal(b.e("failed-signins").children.length, 0);
});
test("Operator Coach shows complete approved references literally and suppresses stale guidance", async () => {
  const b = await browser();
  const content = "<script>FIXTURE approved text, not live operating instructions.</script>";
  const document = {utilityId: utility, approvalVerified: true, documentId: "fixture-procedure",
    version: "1.0.0", contentSha256: "a".repeat(64), content};
  const coaching = {status: "completed", result: {outcome: "guidance", gaps: [], checklist: [{
    documentId: document.documentId, version: document.version, contentSha256: document.contentSha256,
    document, evidenceIds: [id]}]}};
  const value = {utilityId: utility, sourceKind: "hmi-failed-signins", enabled: true,
    notificationsEnabled: false, cases: [{id, utilityId: utility, sourceKind: "hmi-failed-signins",
      sourceEvidenceSha256: "a".repeat(64), sourceFinding: {records: []}, operatorCoaching: coaching}]};
  b.state.intercept = path => path.endsWith("/failed-signins") ? value : undefined;
  await b.fire("failed-signins-load");
  let section = b.e("failed-signins").children[1];
  const descendants = root => [root, ...root.children.flatMap(descendants)];
  assert.ok(descendants(section).some(n => n.tag === "pre" && n.textContent === content));
  assert.ok(section.children.some(n => n.tag === "details" && !n.open
    && n.children.some(child => /version 1.0.0/.test(child.textContent))));
  assert.ok(section.children.some(n => /Review tracking does not perform equipment actions/.test(n.textContent)));
  assert.equal(b.state.calls.at(-1).body, undefined);
  coaching.visibility = "stale-coaching-result-suppressed";
  coaching.result = null;
  await b.fire("failed-signins-load");
  section = b.e("failed-signins").children[1];
  assert.ok(section.children.some(n => /source binding changed/.test(n.textContent)));
  assert.ok(!descendants(section).some(n => n.tag === "pre" && n.textContent === content));
});
async function coachBrowser(permissions = ["view", "coach"]) {
  const b = await browser({permissions});
  const document = {utilityId: utility, approvalVerified: true, documentId: "fixture-procedure",
    version: "1.0.0", contentSha256: "a".repeat(64), content: "FIXTURE complete approved text, not live."};
  const coaching = {status: "completed", coachingSha256: "e".repeat(64),
    progress: {revision: 0, acknowledgement: null, steps: {}, audit: []},
    result: {outcome: "guidance", gaps: [], checklist: [{step: 1, document, evidenceIds: [id],
      documentId: document.documentId, version: document.version, contentSha256: document.contentSha256}]}};
  const value = {utilityId: utility, sourceKind: "hmi-failed-signins", enabled: true,
    notificationsEnabled: false, cases: [{id, utilityId: utility, sourceKind: "hmi-failed-signins",
      sourceEvidenceSha256: "a".repeat(64), operatorCoaching: coaching}]};
  b.state.intercept = (path, body) => {
    if (path.endsWith("/failed-signins")) return structuredClone(value);
    if (path.includes("/operator-coaching/")) {
      const progress = coaching.progress, receipt = {actor: reviewer, at: "2026-12-13T16:00:00Z"};
      assert.equal(body.coachingSha256, coaching.coachingSha256);
      assert.equal(body.expectedRevision, progress.revision);
      if (path.endsWith("/acknowledgement")) progress.acknowledgement = receipt;
      else progress.steps[String(body.step)] = {...receipt, reviewed: body.reviewed};
      progress.revision += 1;
      progress.audit.push({...receipt, action: body.step ? "review-step" : "acknowledge",
        coachingSha256: coaching.coachingSha256});
      if (b.state.actionFailure) throw new Error("Fixture transport failure after recording.");
      return structuredClone({utilityId: utility, caseId: id, operatorCoaching: coaching});
    }
  };
  await b.fire("failed-signins-load");
  function nodes(root = b.e("failed-signins")) {
    return [root, ...root.children.flatMap(child => nodes(child))];
  }
  return {...b, nodes, coaching};
}
test("Coach acknowledgement and reversible review use exact guidance revisions and authenticated API", async () => {
  const b = await coachBrowser(), before = structuredClone(b.state.value);
  let checkbox = b.nodes().find(n => n.type === "checkbox");
  assert.equal(checkbox.disabled, true);
  const acknowledge = b.nodes().find(n => n.tag === "button" && n.textContent === "Acknowledge guidance");
  await acknowledge.events.click();
  assert.equal(b.coaching.progress.acknowledgement.actor, reviewer);
  assert.ok(b.nodes().some(n => n.textContent.includes("Guidance acknowledged at ")));
  checkbox = b.nodes().find(n => n.type === "checkbox");
  assert.equal(checkbox.disabled, false);
  checkbox.checked = true; await checkbox.events.change();
  assert.ok(b.nodes().some(n => n.textContent.includes("1 of 1 procedures marked reviewed")));
  checkbox = b.nodes().find(n => n.type === "checkbox");
  assert.equal(checkbox.checked, true);
  checkbox.checked = false; await checkbox.events.change();
  assert.ok(b.nodes().some(n => n.textContent.includes("0 of 1 procedures marked reviewed")));
  const posts = b.state.calls.filter(call => call.body);
  assert.equal(posts.length, 3);
  assert.deepEqual(posts[0], {path: `/cyber-review/api/utilities/${utility}/cases/${id}/operator-coaching/acknowledgement`,
    body: {expectedRevision: 0, coachingSha256: "e".repeat(64)}});
  assert.deepEqual(posts[1].body, {expectedRevision: 1, coachingSha256: "e".repeat(64), step: 1, reviewed: true});
  assert.deepEqual(posts[2].body, {expectedRevision: 2, coachingSha256: "e".repeat(64), step: 1, reviewed: false});
  assert.deepEqual(b.state.value, before);
  assert.ok(b.nodes().some(n => /not verified execution/.test(n.textContent)));
});
test("Review and submit grants alone do not expose Coach action controls", async () => {
  const b = await coachBrowser(["view", "review", "submit"]);
  assert.ok(!b.nodes().some(n => n.tag === "button" || n.type === "checkbox"));
  assert.equal(b.state.calls.filter(call => call.body).length, 0);
});
test("Unknown Coach action requires explicit reload without retrying or assuming the action failed", async () => {
  const b = await coachBrowser();
  b.state.actionFailure = true;
  const acknowledge = b.nodes().find(n => n.tag === "button");
  await acknowledge.events.click();
  assert.match(b.e("status").textContent, /Outcome is not assumed.*Reload UC-01/);
  assert.equal(acknowledge.disabled, true);
  assert.equal(b.state.calls.filter(call => call.body).length, 1);
  await acknowledge.events.click();
  assert.equal(b.state.calls.filter(call => call.body).length, 1);
  b.state.actionFailure = false;
  await b.fire("failed-signins-load");
  assert.ok(!b.nodes().some(n => n.tag === "button"));
  const checkbox = b.nodes().find(n => n.type === "checkbox");
  assert.equal(checkbox.disabled, false);
  assert.ok(b.nodes().some(n => n.textContent.includes("Guidance acknowledged at")));
});
test("Stale Coach visibility and malformed progress cannot expose action controls", async () => {
  const b = await coachBrowser();
  b.coaching.visibility = "stale-coaching-result-suppressed";
  await b.fire("failed-signins-load");
  assert.ok(!b.nodes().some(n => n.tag === "button" || n.type === "checkbox"));
  delete b.coaching.visibility;
  b.coaching.progress.revision = -1;
  await b.fire("failed-signins-load");
  assert.match(b.e("status").textContent, /review progress differs/);
  assert.ok(!b.nodes().some(n => n.tag === "button" || n.type === "checkbox"));
});
test("Signing out invalidates an in-flight Coach action without replay or redisplaying guidance", async () => {
  const b = await coachBrowser(), original = b.state.intercept;
  let finish;
  b.state.intercept = (path, body) => path.endsWith("/acknowledgement")
    ? new Promise(resolve => { finish = () => resolve(original(path, body)); }) : original(path, body);
  const button = b.nodes().find(n => n.tag === "button");
  const pending = button.events.click();
  assert.equal(button.disabled, true);
  b.panel.clear();
  finish(); await pending;
  assert.deepEqual(b.e("failed-signins").children, []);
  assert.equal(b.state.calls.filter(call => call.body).length, 1);
  assert.equal(b.state.calls.filter(call => call.path.endsWith("/failed-signins")).length, 1);
});
test("Operator Coach rejects a foreign utility procedure instead of presenting it as approved", async () => {
  const b = await browser();
  const value = {utilityId: utility, sourceKind: "hmi-failed-signins", enabled: true,
    notificationsEnabled: false, cases: [{id, utilityId: utility, sourceKind: "hmi-failed-signins",
      sourceEvidenceSha256: "a".repeat(64), operatorCoaching: {status: "completed", result: {
        outcome: "guidance", checklist: [{documentId: "foreign", version: "1.0.0",
          contentSha256: "a".repeat(64), document: {utilityId: "utility-foreign",
            approvalVerified: true, documentId: "foreign", version: "1.0.0",
            contentSha256: "a".repeat(64), content: "FOREIGN fixture content."}}]}}}]};
  b.state.intercept = path => path.endsWith("/failed-signins") ? value : undefined;
  await b.fire("failed-signins-load");
  assert.match(b.e("status").textContent, /differs from an approved utility procedure/);
});
test("the actual controller shows literal malicious Markdown and rejects foreign or dispatched responses", async () => {
  const b = await browser(); await b.load();
  assert.equal(b.e("report").textContent, fixture().versions[0].packet.reportMarkdown);
  assert.match(b.e("binding").textContent, /"configurationVersion": 2/);
  assert.equal(b.e("review").disabled, false);
  assert.throws(() => validateCase({...fixture(), utilityId: "utility-02"}, id));
  assert.throws(() => validateCase({...fixture(), handoff: {status: "dispatched"}}, id));
});
test("UC-01 status needs no native report and renders audit-derived data literally", async () => {
  const b = await browser();
  b.state.value = null;
  const value = {utilityId: utility, sourceKind: "hmi-failed-signins", enabled: true,
    notificationsEnabled: false, cases: [{id, utilityId: utility, sourceKind: "hmi-failed-signins",
      sourceEvidenceSha256: "a".repeat(64), sourceFinding: {records: []},
      assessment: {result: {outcome: "insufficient-evidence", summary: "<script>fixture, not live</script>",
        gaps: ["process-during-no-actual-observation"], operatorGuidance: {status: "not-configured", documents: []}}}}]};
  b.state.intercept = path => path.endsWith("/failed-signins") ? value : undefined;
  await b.fire("failed-signins-load");
  const section = b.e("failed-signins").children[1];
  assert.equal(section.children[0].textContent, "Repeated failed HMI sign-ins");
  assert.ok(section.children.some(n => n.textContent === "<script>fixture, not live</script>"));
  assert.ok(section.children.some(n => /No plant reading/.test(n.textContent)));
  assert.equal(b.state.calls.at(-1).body, undefined);
  assert.match(b.e("status").textContent, /Perception is optional/);
  b.panel.clear();
  assert.equal(b.e("failed-signins").textContent, "");
  assert.equal(b.e("failed-signins").children.length, 0);
  assert.equal(b.e("failed-signins-load").disabled, true);
});
test("new cases require an explicit missing-case read and deliberate reviewed-asset selection", async () => {
  const b = await browser({actor: author, permissions: ["view", "submit"]});
  b.state.value = null;
  await b.load();
  assert.match(b.e("status").textContent, /No saved case exists/);
  b.e("configuration").value = "2";
  await b.fire("assets-load");
  assert.equal(b.e("assets").children[0].children[0].checked, false);
  await b.fire("submit-form", "submit");
  assert.equal(b.state.calls.filter(call => call.body).length, 0);
  b.e("assets").children[0].children[0].checked = true;
  b.e("markdown").value = "Actual-fixture export entered explicitly";
  const packet = fixture().versions[0].packet;
  for (const [field, key] of [["defender", "defenderIncidentId"], ["session", "nativeSessionId"],
    ["start", "activityStart"], ["end", "activityEnd"]]) b.e(field).value = packet[key];
  await b.fire("submit-form", "submit");
  assert.equal(b.state.calls.find(call => call.body).body.expectedRevision, 0);
  assert.match(b.e("status").textContent, /Report saved/);
});
test("submitters cannot self-review even when a forged UI event is delivered", async () => {
  const b = await browser({actor: author, permissions: ["view", "submit", "review"]}); await b.load();
  assert.equal(b.e("review").disabled, true);
  b.e("decision").value = "approve"; b.e("attested").checked = true; b.e("note").value = "Fixture self review";
  await b.fire("review-form", "submit");
  assert.equal(b.state.calls.filter(call => call.body).length, 0);
  assert.match(b.e("status").textContent, /authorized reviewer/);
});
test("assigned group reviewers may review their own import with explicit truthful mode and source attestation", async () => {
  const b = await browser({actor: author, permissions: ["view", "submit", "review", "review-own"]});
  await b.load();
  assert.equal(b.e("review").disabled, false);
  b.e("decision").value = "approve"; b.e("note").value = "Fixture role-authorized source review";
  await b.fire("review-form", "submit");
  assert.equal(b.state.calls.filter(call => call.body).length, 0);
  b.state.intercept = (path, body) => {
    if (!path.endsWith("/review")) return undefined;
    const value = fixture();
    value.review = {decision: "approve", reviewer: author, packetSha256: body.packetSha256,
      reviewedAt: "2026-12-11T18:30:00Z", nativeSourceCheckedByReviewer: true,
      verificationMethod: "human-attestation-not-api-verification", approvalMode: "role-authorized-self-approval"};
    value.handoff = {status: "ready-not-dispatched", packetSha256: body.packetSha256};
    return value;
  };
  b.e("attested").checked = true;
  await b.fire("review-form", "submit");
  assert.match(b.e("summary").textContent, /Role-authorized self-review; not independent review/);
  assert.equal(b.state.calls.filter(call => call.path.endsWith("/review")).length, 1);
  const tampered = fixture();
  tampered.review = {decision: "approve", reviewer: author, packetSha256: tampered.versions[0].packetSha256,
    verificationMethod: "human-attestation-not-api-verification", nativeSourceCheckedByReviewer: true};
  assert.throws(() => validateCase(tampered, id), /approval record/);
});
test("source attestation gates approval, not rejection; readiness never dispatches impact or notification", async () => {
  const b = await browser(); await b.load();
  b.e("decision").value = "approve"; b.e("note").value = "Fixture independent source review";
  await b.fire("review-form", "submit");
  assert.equal(b.state.calls.filter(call => call.body).length, 0);
  b.e("attested").checked = true;
  await b.fire("review-form", "submit");
  const request = b.state.calls.find(call => call.body);
  assert.equal(request.body.expectedRevision, 1);
  assert.equal(request.body.packetSha256, fixture().versions[0].packetSha256);
  assert.equal(request.body.nativeSourceChecked, true);
  assert.equal(b.e("handoff").textContent, "");
  await b.fire("handoff-load");
  assert.match(b.e("handoff").textContent, /NOT dispatched/);
  assert.match(b.e("handoff").textContent, /not performed.*not sent/);
  assert.ok(b.state.calls.every(call => call.path.startsWith("/cyber-review/api/")));
  const rejected = await browser(); await rejected.load();
  rejected.e("note").value = "Fixture report provenance not established";
  await rejected.fire("review-form", "submit");
  assert.equal(rejected.state.calls.find(call => call.body).body.nativeSourceChecked, false);
  assert.equal(rejected.e("handoff-load").disabled, true);
});
test("stale review conflicts preserve notes, never retry, and require explicit reload", async () => {
  const b = await browser(); await b.load();
  b.e("decision").value = "approve"; b.e("attested").checked = true; b.e("note").value = "Preserve my review";
  b.state.intercept = (_path, body) => body
    ? Promise.reject(Object.assign(new Error("Selected report version changed"), {status: 409})) : undefined;
  await b.fire("review-form", "submit");
  assert.equal(b.e("note").value, "Preserve my review");
  assert.equal(b.e("attested").checked, false);
  assert.equal(b.e("review").disabled, true);
  assert.match(b.e("status").textContent, /Copy edits, then reload/);
  assert.equal(b.state.calls.filter(call => call.body).length, 1);
});
test("a failed explicit reload cannot reactivate a previously loaded review", async () => {
  const b = await browser(); await b.load();
  b.state.intercept = path => path.endsWith(id) ? Promise.reject(new Error("Private source unavailable")) : undefined;
  await b.fire("open-form", "submit");
  assert.equal(b.e("review").disabled, true);
  assert.match(b.e("status").textContent, /Private source unavailable/);
});
test("logout and changing case selection invalidate in-flight reads without redisplaying reports", async () => {
  for (const action of ["logout", "change-case"]) {
    const b = await browser();
    let finish;
    b.state.intercept = path => path.endsWith(id) ? new Promise(resolve => { finish = resolve; }) : undefined;
    await b.load();
    if (action === "logout") b.panel.clear();
    else { b.e("case-id").value = "a0000000-0000-4000-8000-000000000002"; await b.fire("case-id", "input"); }
    finish(fixture()); await settle();
    assert.equal(b.e("report").textContent, "");
    assert.equal(b.e("saved").hidden, true);
    assert.equal(b.e("review").disabled, true);
  }
});
test("reviewed asset options cannot inject HTML, and revisions preserve original CRLF export bytes", async () => {
  const b = await browser({actor: author, permissions: ["view", "submit"]}); await b.load();
  assert.notEqual(b.e("markdown").value, fixture().versions[0].packet.reportMarkdown);
  await b.fire("assets-load");
  assert.equal(b.e("assets").children[0].children[1].textContent, "<img src=x onerror=alert(1)> (tank-01)");
  await b.fire("submit-form", "submit");
  assert.equal(b.state.calls.find(call => call.body).body.report.reportMarkdown, fixture().versions[0].packet.reportMarkdown);
  assert.equal(b.e("review").disabled, true);
});
test("file imports preserve UTF-8 BOM and line endings, reject invalid UTF-8, and never save automatically", async () => {
  const b = await browser({actor: author, permissions: ["view", "submit"]}); await b.load();
  await b.fire("assets-load");
  const bytes = Buffer.from("\ufeff# FIXTURE export\r\nExact bytes\r\n", "utf8");
  b.e("file").files = [{size: bytes.length, arrayBuffer: async () => bytes}];
  await b.fire("file", "change");
  assert.equal(b.state.calls.filter(call => call.body).length, 0);
  await b.fire("submit-form", "submit");
  assert.equal(b.state.calls.find(call => call.body).body.report.reportMarkdown, bytes.toString("utf8"));
  const previous = b.e("markdown").value;
  b.e("file").files = [{size: 1, arrayBuffer: async () => Buffer.from([255])}];
  await b.fire("file", "change");
  assert.equal(b.e("markdown").value, previous);
  assert.match(b.e("status").textContent, /not valid|encoded data/i);
});
test("real edits invalidate source confirmation and cannot be approved as the older saved report", async () => {
  const b = await browser({permissions: ["view", "submit", "review"]}); await b.load();
  b.e("attested").checked = true; b.e("markdown").value = "A changed report";
  await b.fire("markdown", "input");
  assert.equal(b.e("attested").checked, false);
  assert.equal(b.e("review").disabled, true);
  b.state.discard = false;
  const reads = b.state.calls.length;
  await b.fire("open-form", "submit");
  assert.equal(b.state.calls.length, reads);
  assert.equal(b.e("markdown").value, "A changed report");
  await b.fire("assets-load"); await b.fire("submit-form", "submit");
  assert.equal(b.state.calls.find(call => call.body).body.report.reportMarkdown, "A changed report");
});
test("logout clears report, notes, identifiers and pending file content, not only buttons", async () => {
  const b = await browser(); await b.load();
  b.e("note").value = "Private reviewer note";
  b.panel.clear();
  for (const field of ["case-id", "markdown", "note", "file", "defender", "session"])
    assert.equal(b.e(field).value, "");
  assert.equal(b.e("binding").textContent, "");
  assert.equal(b.e("report").textContent, "");
  assert.equal(b.e("audit").children.length, 0);
});
function impactBody(b, overrides = {}) {
  return {schemaVersion: "1", utilityId: utility, caseId: id,
    reportVersion: 1, packetSha256: b.state.value.versions[0].packetSha256,
    enabled: true, notificationsEnabled: false, tasks: [], notifications: [], ...overrides};
}
async function reviewedBrowser() {
  const b = await browser(); await b.load();
  b.e("decision").value = "approve"; b.e("attested").checked = true; b.e("note").value = "Fixture reviewed";
  await b.fire("review-form", "submit");
  return b;
}
test("historical status is read separately; only explicit reviewer dispatch POSTs the exact approved version", async () => {
  const b = await reviewedBrowser();
  assert.equal(b.e("impact-dispatch").disabled, true);
  b.state.intercept = path => path.includes("/impact") ? impactBody(b) : undefined;
  const changes = b.state.calls.filter(call => call.body).length;
  await b.fire("impact-load");
  assert.equal(b.e("impact-dispatch").disabled, false);
  assert.equal(b.state.calls.filter(call => call.body).length, changes);
  assert.match(b.e("impact").textContent, /"notificationsEnabled": false/);
  await b.fire("impact-dispatch");
  const posted = b.state.calls.at(-1);
  assert.ok(posted.path.endsWith("/impact"));
  assert.deepEqual(posted.body, {expectedRevision: 2, reportVersion: 1,
    packetSha256: fixture().versions[0].packetSha256});
  assert.match(b.e("status").textContent, /no assessment or email delivery is assumed/);
});
test("impact text remains literal, rejects another version, and logout invalidates pending historical reads", async () => {
  const b = await reviewedBrowser();
  b.state.intercept = path => path.includes("/impact") ? impactBody(b, {tasks: [{
    caseId: id, reportVersion: 1, packetSha256: fixture().versions[0].packetSha256,
    result: {summary: "<script>fixture never executes</script>"}}]}) : undefined;
  await b.fire("impact-load");
  assert.match(b.e("impact").textContent, /<script>fixture never executes<\/script>/);
  b.state.intercept = path => path.includes("/impact") ? impactBody(b, {reportVersion: 2}) : undefined;
  await b.fire("impact-load");
  assert.match(b.e("status").textContent, /exact selected report version/);
  assert.equal(b.e("impact-dispatch").disabled, true);
  let finish;
  const result = impactBody(b);
  b.state.intercept = path => path.includes("/impact") ? new Promise(resolve => { finish = resolve; }) : undefined;
  await b.fire("impact-load");
  b.panel.clear(); finish(result); await settle();
  assert.equal(b.e("impact").textContent, "");
  assert.equal(b.e("impact-dispatch").disabled, true);
});
test("disabled runtime or unsaved report edits cannot dispatch even via forged events", async () => {
  const b = await reviewedBrowser();
  b.state.intercept = path => path.includes("/impact") ? impactBody(b, {enabled: false}) : undefined;
  await b.fire("impact-load");
  const count = b.state.calls.length;
  await b.fire("impact-dispatch");
  assert.equal(b.state.calls.length, count);
  b.state.intercept = path => path.includes("/impact") ? impactBody(b) : undefined;
  await b.fire("impact-load");
  b.e("markdown").value = "Unsaved fixture revision";
  await b.fire("markdown", "input");
  await b.fire("impact-dispatch");
  assert.equal(b.state.calls.filter(call => call.path.endsWith("/impact") && call.body).length, 0);
});
test("initial notification can be queued without a report but needs status read and submit authority", async () => {
  const b = await browser({actor: author, permissions: ["view", "submit"]});
  b.state.value = null; await b.load();
  b.state.intercept = (path, body) => path.endsWith("/security-notification")
    ? {utilityId: utility, caseId: id, enabled: true, notificationsEnabled: true,
      securityIncident: {title: "<script>fixture title</script>"},
      notification: body ? {caseId: id, utilityId: utility, kind: "cybersecurity-initial", status: "pending"} : null}
    : undefined;
  await b.fire("initial-notify");
  assert.equal(b.state.calls.filter(call => call.body).length, 0);
  await b.fire("initial-load");
  assert.match(b.e("initial").textContent, /<script>fixture title<\/script>/);
  await b.fire("initial-notify");
  assert.deepEqual(b.state.calls.at(-1).body, {});
  assert.match(b.e("status").textContent, /initial outbox admission recorded/);
  b.panel.clear();
  assert.equal(b.e("initial").textContent, "");
});
