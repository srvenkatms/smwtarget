const test = require("node:test");
const assert = require("node:assert/strict");
const Readable = require("../site/target/static/case_readable.js");
const utility = "utility-sync", id = "11111111-2222-4333-8444-555555555555", digest = "a".repeat(64);
function element(tag = "div") {
  return {tag, textContent: "", children: [], append(child) { this.children.push(child); },
    replaceChildren(...children) { this.children = children; }};
}
const document = {createElement: element};
function visible(node) {
  const children = node.tag === "details" && !node.open ? node.children.slice(0, 1) : node.children;
  return [node.textContent, ...children.map(visible)].join("\n");
}
function all(node) { return [node, ...node.children.flatMap(all)]; }
function saved() {
  const concern = {id, utilityId: utility, assetId: "tank-01", tag: "ClResidual",
    firstObservedAt: "2026-12-30T12:00:00Z", lastObservedAt: "2026-12-30T12:01:00Z",
    summary: "ClResidual on tank-01 was below-minimum."};
  return {utilityId: utility, caseId: id, followup: {status: "awaiting-human-review", review: null,
    evidencePacket: {utilityId: utility, caseId: id, concern,
      publishedPolicy: {displayName: "FICTIONAL East Utility", simulation: true, assets: [
        {id: "tank-01", limits: [{tag: "ClResidual", minimum: 0.2, maximum: 4, unit: "mg/L"}]}]},
      utilityIQ: {utilityId: utility, approvalVerified: true, knowledge: [], knowledgeStatus: "not-required",
        context: {utilityId: utility, simulation: true,
          entities: [{id: "tank-01", label: "FICTIONAL East tank"}]}},
      observations: [{assetId: "tank-01", tag: "ClResidual", value: 0.1, unit: "mg/L",
        observedAt: "2026-12-30T12:00:00Z"}], gaps: ["process-after-missing-or-sparse"]},
    stages: {historical: {status: "completed", result: {outcome: "insufficient-evidence",
      summary: "tank-01 requires human review. Event " + id + "; " + digest}},
      operatorCoach: {status: "not-eligible", agentInvoked: false}}}};
}
function render(value) { const root = element(); Readable.render(document, root, value); return root; }
test("saved labels, units, dates and limits are readable without audit IDs or fabricated sensor/site names", () => {
  const value = saved(), before = JSON.stringify(value), root = render(value), text = visible(root);
  for (const phrase of ["FICTIONAL East Utility", "FICTIONAL East tank", "Chlorine residual",
    "0.1 mg/L", "0.2 to 4 mg/L", "30 Dec 2026", "UTC", "Plant/site name: not recorded",
    "sensor display name was not recorded", "readings after the event were missing", "No human decision recorded"])
    assert.ok(text.includes(phrase), phrase);
  assert.doesNotMatch(text, new RegExp(id + "|" + digest + "|tank-01|ClResidual|findingsSha256|wireJson"));
  assert.equal(JSON.stringify(value), before);
});
test("no configured guidance, no selection, unavailable evidence and not-applicable are distinct", () => {
  const value = saved();
  assert.match(visible(render(value)), /No procedure links were configured.*withheld/);
  delete value.followup.stages.operatorCoach;
  assert.match(visible(render(value)), /selection was not recorded/);
  delete value.followup.evidencePacket;
  assert.match(visible(render(value)), /Procedure-use evidence is unavailable/);
  value.followup.stages.operatorCoach = {status: "completed", result: {outcome: "not-applicable", checklist: []}};
  assert.match(visible(render(value)), /No applicable procedure was selected/);
  value.followup.stages.operatorCoach.status = "held-unknown";
  assert.match(visible(render(value)), /Procedure guidance is unavailable/);
  value.followup.stages.operatorCoach = {status: "completed", result: {outcome: "guidance", checklist: []}};
  assert.throws(() => render(value), /outcome\/checklist/);
});
test("exact saved complete procedure stays collapsed, is not replaced by a current edition and has no invented section citation", () => {
  const value = saved(), content = "# FICTIONAL chlorine review\nSection 2: complete saved warnings and prerequisites.";
  value.followup.stages.operatorCoach = {status: "completed", result: {outcome: "guidance", checklist: [{
    documentId: "fictional-chlorine", version: "1.0.0", contentSha256: digest, evidenceIds: [id],
    document: {utilityId: utility, approvalVerified: true, documentId: "fictional-chlorine",
      version: "1.0.0", contentSha256: digest, content}}]}};
  const root = render(value), procedure = all(root).find(node => node.tag === "details");
  assert.match(visible(root), /FICTIONAL chlorine review - version 1.0.0/);
  assert.doesNotMatch(visible(root), /complete saved warnings|fictional-chlorine|Section 2/);
  procedure.open = true;
  assert.match(visible(root), /Whole-document citation; no section-specific citation was saved/);
  assert.ok(all(root).some(node => node.tag === "pre" && node.textContent === content));
  assert.doesNotMatch(visible(root), new RegExp(id + "|" + digest));
  for (const field of ["utilityId", "version", "contentSha256", "approvalVerified"]) {
    const changed = structuredClone(value);
    changed.followup.stages.operatorCoach.result.checklist[0].document[field] = field === "approvalVerified" ? false : "foreign";
    assert.throws(() => render(changed), /binding/);
  }
});
test("foreign case/context labels and mixed-unit readings cannot become a readable plant assertion", () => {
  const value = saved();
  value.followup.evidencePacket.utilityIQ.context.utilityId = "foreign";
  assert.doesNotMatch(visible(render(value)), /FICTIONAL East tank|Configured review range/);
  assert.doesNotMatch(visible(render(value)), /tank-01/);
  assert.match(visible(render(value)), /equipment \(name not recorded\)/);
  assert.match(visible(render(value)), /Procedure-use evidence is unavailable/);
  value.followup.evidencePacket.concern.id = "22222222-2222-4333-8444-555555555555";
  assert.doesNotMatch(visible(render(value)), /FICTIONAL East Utility|0.1 mg\/L/);
  const mixed = saved();
  mixed.followup.evidencePacket.observations.push({...mixed.followup.evidencePacket.observations[0], unit: "percent"});
  assert.match(visible(render(mixed)), /Comparable recorded readings are unavailable/);
});
test("human review notes are literal and do not imply resolution or disclose internal reviewer IDs", () => {
  const value = saved();
  value.followup.review = {decision: "reviewed-requires-operator-decision", actorId: id,
    reviewedAt: "2026-12-30T12:02:00Z", note: "<img src=x onerror=alert(1)>Check with the shift lead."};
  const root = render(value), text = visible(root);
  assert.match(text, /operator decision is still required/);
  assert.match(text, /<img src=x onerror=alert\(1\)>Check with the shift lead/);
  assert.doesNotMatch(text, new RegExp(id));
  assert.ok(all(root).every(node => !["img", "script"].includes(node.tag)));
  assert.match(text, /does not resolve the case or authorize equipment action/);
});
test("status labels cannot rewrite narrative approval or review claims", () => {
  const narrative = "These approved relationships and reviewed tag mappings describe fixture topology. No approved action was recorded.";
  assert.equal(Readable.prose(narrative), narrative);
  const value = saved();
  value.followup.stages.exposureAssessment = {status: "completed", result: {summary: narrative}};
  let text = visible(render(value));
  assert.ok(text.includes(narrative));
  assert.doesNotMatch(text, /Human review recorded relationships|Human review recorded tag mappings|Approved action/);
  assert.match(text, /No human decision recorded/);
  value.followup.review = {decision: "reviewed-requires-operator-decision", reviewedAt: "2026-12-30T12:02:00Z"};
  text = visible(render(value));
  assert.ok(text.includes(narrative));
  assert.match(text, /Reviewed; an operator decision is still required/);
  assert.equal(Readable.status("reviewed"), "Human review recorded");
});
