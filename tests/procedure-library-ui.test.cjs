const test = require("node:test");
const assert = require("node:assert/strict");
const {create, validate} = require("../site/target/static/procedure_library.js");
const author = "11111111-2222-4333-8444-555555555555";
const reviewer = "22222222-2222-4333-8444-555555555555";
const utility = "utility-demo-001";
const roles = ["view", "procedure-view", "procedure-upload", "procedure-review", "procedure-publish"];
const sha = "a".repeat(64), now = "2026-12-13T12:00:00Z";
function snapshot({actor = reviewer, permissions = roles, revision = 1, entry = true} = {}) {
  return {actorId: actor, permissions, library: {id: "procedure-library", schemaVersion: "1",
    utilityId: utility, revision, documents: entry ? {"tank-procedure": {"1.0.0": {
      document: {schemaVersion: "1", utilityId: utility, documentId: "tank-procedure",
        version: "1.0.0", content: "WARNING\r\nDo not operate until checked.\r\n<script>alert('unsafe')</script>"},
      sourceSha256: sha, sourceFormat: "text", contentSha256: sha, author, uploadedAt: now,
      review: null, publication: null}}} : {}}};
}
const item = value => value.library.documents["tank-procedure"]["1.0.0"];
function dom() {
  const elements = new Map();
  function node() {
    return {textContent: "", value: "", checked: false, disabled: false, hidden: false, files: [],
      children: [], events: {}, attributes: {}, focused: false,
      set innerHTML(_) { throw new Error("Untrusted procedures must never render as HTML."); },
      addEventListener(name, callback) { this.events[name] = callback; },
      replaceChildren(...children) { this.children = children; },
      append(...children) { this.children.push(...children); },
      setAttribute(name, value) { this.attributes[name] = value; },
      focus() { this.focused = true; },
      async click() { assert.equal(this.disabled, false); await this.events.click(); }};
  }
  const document = {getElementById(name) {
    if (!elements.has(name)) elements.set(name, node()); return elements.get(name);
  }, createElement: node};
  return {document, el: name => document.getElementById("procedure-" + name)};
}
function setup(api) {
  const {document, el} = dom();
  const controller = create(document, api);
  return {controller, el};
}
function choose(el) {
  el("select").value = '["tank-procedure","1.0.0"]';
  el("select").events.change();
}
function review(value) {
  item(value).review = {reviewer, at: now, decision: "approve", note: "Full saved text checked."};
  return value;
}
function publish(value, status = "published") {
  review(value);
  item(value).publication = {status, operationId: author, publisher: author,
    startedAt: now, completedAt: status === "published" ? now : null,
    pin: status === "published" ? {documentId: "tank-procedure", version: "1.0.0", contentSha256: sha,
      reviewer, blobVersion: "2026-12-13T12:00:00.0000000Z"} : null};
  return value;
}

test("published procedure shows readable saved receipt but preserves conflicting draft text and audit bindings", async () => {
  const value = publish(snapshot());
  item(value).document.content = "# FICTIONAL review procedure\nDRAFT-NOT APPROVED\nComplete original warnings.";
  const {controller, el} = setup(async () => value);
  await controller.connect(utility, roles); choose(el);
  const receipt = el("receipt").children.map(child => child.textContent).join(" ");
  assert.match(receipt, /FICTIONAL review procedure/);
  assert.match(receipt, /Edition 1.0.0 Status Published/);
  assert.match(receipt, /Author audit ID/);
  assert.match(receipt, /Reviewer audit ID/);
  assert.match(receipt, /Publisher audit ID/);
  assert.match(receipt, /13 Dec 2026/);
  assert.equal(el("content").textContent, item(value).document.content);
  assert.match(el("reference").textContent, /does not establish.*applicability/);
  assert.match(el("provenance").textContent, /contentSha256/);
  assert.doesNotMatch(receipt, /contentSha256|[a-f0-9]{64}/);
  controller.clear();
  assert.equal(el("receipt").children.length, 0);
  assert.equal(el("link").hidden, true);
});

test("only explicit procedure viewers can load the correct utility library", async () => {
  const calls = [];
  const {controller, el} = setup(async (...args) => { calls.push(args); return snapshot(); });
  await controller.connect(utility, ["view", "edit", "approve", "publish"]);
  await controller.connect("utility-02", roles);
  assert.equal(calls.length, 0);
  assert.equal(el("library").hidden, false);
  assert.equal(el("controls").hidden, true);
  assert.match(el("status").textContent, /not available for utility-02/);
  assert.equal(el("menu").children.length, 0);
  await controller.connect(utility, roles);
  assert.equal(calls.length, 1);
  assert.equal(el("library").hidden, false);
  assert.equal(el("review").disabled, true);
  assert.equal(el("publish").disabled, true);
  assert.equal(el("content").textContent, "");
  assert.equal(el("detail").hidden, true);
  choose(el);
  assert.equal(el("detail").hidden, false);
  assert.equal(el("content").textContent, item(snapshot()).document.content);
});

test("approval requires a different human, explicit attestation and bounded review note", async () => {
  let state = snapshot(), body;
  const {controller, el} = setup(async (path, value) => {
    if (value) { body = value; return review(snapshot({revision: 2})); } return state;
  });
  await controller.connect(utility, roles);
  choose(el);
  el("confirmed").checked = true; el("confirmed").events.change();
  el("note").value = "Complete text and warnings checked.";
  await el("review").click();
  assert.deepEqual(body, {expectedRevision: 1, contentSha256: sha, decision: "approve",
    note: "Complete text and warnings checked.", contentReviewed: true});
  assert.equal(el("publish").disabled, false);
  assert.equal(el("review").disabled, true);
  state = snapshot({actor: author});
  await controller.connect(utility, roles);
  choose(el);
  el("confirmed").checked = true; el("confirmed").events.change();
  assert.equal(el("review").disabled, true);
  assert.equal(el("reject").disabled, true);
});

test("assigned self-approvers attest explicitly and saved self-review remains visible to other viewers", async () => {
  const permissions = [...roles.filter(role => role !== "procedure-publish"), "approve", "approve-own"];
  let state = snapshot({actor: author, permissions}), body;
  const {controller, el} = setup(async (_, value) => {
    if (value) {
      body = value; state = snapshot({actor: author, permissions, revision: 2});
      item(state).review = {reviewer: author, at: now, decision: "approve",
        note: value.note, approvalMode: "role-authorized-self-approval"};
    }
    return state;
  });
  await controller.connect(utility, permissions);
  choose(el);
  assert.equal(el("confirmed").disabled, false);
  assert.equal(el("review").disabled, true);
  assert.match(el("review-mode").textContent, /not independent/);
  el("confirmed").checked = true; el("confirmed").events.change();
  el("note").value = "Checked complete saved text.";
  await el("review").click();
  assert.equal(body.contentReviewed, true);
  assert.equal("allow_self_approval" in body, false);
  assert.equal(el("publish").disabled, true);
  assert.match(el("review-mode").textContent, /not independent/);
  state.actorId = reviewer; state.permissions = ["view", "procedure-view"];
  await controller.connect(utility, state.permissions);
  choose(el);
  assert.equal(el("content").textContent, item(state).document.content);
  assert.match(el("review-mode").textContent, /role-authorized self-review/);
  const selfReview = item(state).review;
  publish(state); item(state).review = selfReview; item(state).publication.pin.reviewer = author;
  await controller.connect(utility, state.permissions); choose(el);
  const receipt = el("receipt").children.map(child => child.textContent).join(" ");
  assert.match(receipt, /Status Published/);
  assert.match(receipt, /role-authorized self-review, not independent review/);
  assert.match(receipt, new RegExp("Reviewer audit ID " + author));
  assert.equal(el("review").disabled, true);
  assert.equal(el("publish").disabled, true);
});

test("upload preserves original BOM and CRLF bytes and never submits unsupported formats", async () => {
  let body;
  const {controller, el} = setup(async (path, value) => {
    if (value) body = value; return snapshot({entry: !!value, revision: value ? 1 : 0});
  });
  await controller.connect(utility, roles);
  const bytes = Buffer.from("\ufeffWARNING\r\nComplete operating procedure.\r\n", "utf8");
  el("document-id").value = "tank-procedure"; el("version").value = "1.0.0";
  el("file").files = [{name: "procedure.docx", size: bytes.length, arrayBuffer: async () => bytes}];
  await el("upload").click();
  assert.equal(body, undefined);
  el("file").files[0].name = "procedure.md";
  await el("upload").click();
  assert.equal(body.sourceFormat, "markdown");
  assert.deepEqual(Buffer.from(body.sourceBase64, "base64"), bytes);
  assert.equal(body.expectedRevision, 0);
  assert.equal(el("select").value, '["tank-procedure","1.0.0"]');
  assert.equal(el("detail").hidden, false);
  assert.equal(el("detail").focused, true);
});

test("lost publication response requires explicit reload and never offers another PUT", async () => {
  let state = review(snapshot()), mutations = 0;
  const {controller, el} = setup(async (path, body) => {
    if (body) { mutations += 1; state = publish(snapshot({revision: 4}), "unknown"); throw new Error("Lost response."); }
    return state;
  });

  test("an upload without its exact confirmed saved edition never selects another document", async () => {
    const {controller, el} = setup(async () => snapshot());
    await controller.connect(utility, roles);
    const bytes = Buffer.from("Complete fictional procedure.");
    el("document-id").value = "new-procedure"; el("version").value = "2.0.0";
    el("file").files = [{name: "procedure.txt", size: bytes.length, arrayBuffer: async () => bytes}];
    await el("upload").click();
    assert.equal(el("detail").hidden, true);
    assert.equal(el("content").textContent, "");
    assert.equal(el("upload").disabled, true);
    assert.match(el("status").textContent, /uploaded edition is not confirmed/);
  });
  await controller.connect(utility, roles);
  choose(el);
  await el("publish").click();
  assert.equal(mutations, 1);
  assert.equal(el("publish").disabled, true);
  assert.equal(el("reconcile").disabled, true);
  assert.match(el("status").textContent, /Outcome is not assumed/);
  await el("reload").click();
  assert.equal(el("publish").disabled, true);
  assert.equal(el("reconcile").disabled, false);
  assert.equal(mutations, 1);
});

test("reconciliation is a distinct action bound to saved revision and content, not republication", async () => {
  let call;
  const {controller, el} = setup(async (path, body) => {
    if (body) { call = {path, body}; return publish(snapshot({revision: 6})); }
    return publish(snapshot({revision: 4}), "unknown");
  });
  await controller.connect(utility, roles);
  choose(el);
  await el("reconcile").click();
  assert.match(call.path, /\/tank-procedure\/1\.0\.0\/reconcile$/);
  assert.deepEqual(call.body, {expectedRevision: 4, contentSha256: sha});
  assert.match(el("reference").textContent, /choose tank-procedure, edition 1.0.0/);
  assert.equal(el("link").hidden, false);
  assert.equal(el("publish").disabled, true);
  assert.equal(el("reconcile").disabled, true);
});

test("failed initial read permits explicit reload without apparent draft or upload authority", async () => {
  let reads = 0;
  const {controller, el} = setup(async () => {
    if (++reads === 1) throw new Error("Storage unavailable."); return snapshot();
  });
  await controller.connect(utility, roles);
  assert.equal(el("upload").disabled, true);
  assert.equal(el("reload").disabled, false);
  await el("reload").click();
  assert.equal(reads, 2);
  assert.equal(el("upload").disabled, false);
});

test("a failed explicit refresh cannot reactivate previously loaded publication controls", async () => {
  let unavailable = false;
  const {controller, el} = setup(async () => {
    if (unavailable) throw new Error("Storage unavailable."); return review(snapshot());
  });
  await controller.connect(utility, roles);
  choose(el);
  assert.equal(el("publish").disabled, false);
  unavailable = true; await el("reload").click();
  assert.equal(el("publish").disabled, true);
  assert.equal(el("upload").disabled, true);
  assert.equal(el("reload").disabled, false);
});

test("revoked procedure access clears cached names and text without affecting another workflow", async () => {
  let denied = false;
  const {controller, el} = setup(async () => {
    if (denied) { const error = new Error("Procedure permission denied"); error.status = 403; throw error; }
    return review(snapshot());
  });
  await controller.connect(utility, roles);
  assert.ok(el("menu").children.length);
  denied = true; await el("reload").click();
  assert.equal(el("menu").children.length, 0);
  assert.equal(el("content").textContent, "");
  assert.equal(el("controls").hidden, true);
  assert.equal(el("publish").disabled, true);
  assert.match(el("status").textContent, /permission denied/);
});

test("logout invalidates pending reads and pending file decoding before any mutation", async () => {
  let release, mutations = 0;
  let read = new Promise(resolve => { release = resolve; });
  const {controller, el} = setup(async (_, body) => { if (body) mutations += 1; return read; });
  const loading = controller.connect(utility, roles);
  controller.clear(); release(snapshot()); await loading;
  assert.equal(el("controls").hidden, true);
  assert.equal(el("content").textContent, "");
  assert.equal(el("menu").children.length, 0);
  read = snapshot({entry: false, revision: 0});
  await controller.connect(utility, roles);
  el("document-id").value = "tank-procedure"; el("version").value = "1.0.0";
  const buffer = new Promise(resolve => { release = resolve; });
  el("file").files = [{name: "procedure.txt", size: 12, arrayBuffer: () => buffer}];
  const upload = el("upload").click();
  controller.clear(); release(Buffer.from("Full content")); await upload;
  assert.equal(mutations, 0);
  assert.equal(el("controls").hidden, true);
});

test("in-flight review response after logout cannot restore content or controls", async () => {
  let release;
  const {controller, el} = setup(async (_, body) => {
    if (body) return new Promise(resolve => { release = resolve; }); return snapshot();
  });
  await controller.connect(utility, roles);
  choose(el);
  el("confirmed").checked = true; el("confirmed").events.change(); el("note").value = "Checked";
  const pending = el("review").click(); controller.clear();
  release(review(snapshot({revision: 2}))); await pending;
  assert.equal(el("controls").hidden, true);
  assert.equal(el("publish").disabled, true);
});

test("malformed, cross-utility, self-approved and misbound publication state cannot render", () => {
  for (const damage of [
    value => { value.library.utilityId = "utility-02"; },
    value => { item(value).document.version = "2.0.0"; },
    value => { item(value).review = {reviewer: author, decision: "approve", at: now}; },
    value => { item(value).review = {reviewer: author, decision: "approve", at: now, approvalMode: "independent"}; },
    value => { review(value); item(value).review.approvalMode = "role-authorized-self-approval"; },
    value => { publish(value); item(value).publication.pin.contentSha256 = "b".repeat(64); },
    value => { value.permissions = ["view", "approve", "publish"]; },
  ]) {
    const value = snapshot(); damage(value); assert.throws(() => validate(value));
  }
});

test("saved names and exact versions are grouped by real review and confirmed publication state", async () => {
  const value = snapshot(), versions = {};
  for (const [version, source] of [
    ["1.0.0", snapshot()], ["1.0.1", review(snapshot())], ["1.0.2", publish(snapshot())],
    ["1.0.3", snapshot()], ["1.0.4", publish(snapshot(), "unknown")],
  ]) {
    const entry = item(source); entry.document.version = version; entry.document.content = "Saved text " + version;
    if (version === "1.0.3") entry.review = {decision:"reject", reviewer, at:now};
    if (entry.publication?.pin) entry.publication.pin.version = version;
    versions[version] = entry;
  }
  value.library.documents["tank-procedure"] = versions;
  const calls = [], {controller, el} = setup(async (...args) => { calls.push(args); return value; });
  await controller.connect(utility, roles);
  const groups = el("menu").children;
  assert.deepEqual(groups.map(group => group.children[0].textContent),
    ["Waiting for approval (1)", "Approved - not yet published (1)", "Published (1)", "Rejected or unconfirmed versions (2)"]);
  const approved = groups[1].children[1];
  assert.equal(approved.textContent, "tank-procedure / 1.0.1");
  assert.equal(approved.href, "#procedure-library");
  approved.events.click({preventDefault() {}});
  assert.equal(el("select").value, '["tank-procedure","1.0.1"]');
  assert.equal(el("content").textContent, "Saved text 1.0.1");
  assert.match(el("selection-state").textContent, /1\.0\.1: Approved - not yet published/);
  assert.equal(el("publish").disabled, false);
  assert.equal(approved.attributes["aria-current"], "true");
  assert.equal(el("library").focused, true);
  groups[3].children[2].events.click({preventDefault() {}});
  assert.match(el("selection-state").textContent, /1\.0\.4: Publication unconfirmed/);
  assert.equal(el("publish").disabled, true);
  assert.equal(el("reconcile").disabled, false);
  assert.equal(calls.length, 1, "Selecting a saved version must not review or publish");
  await controller.connect("utility-01", roles);
  approved.events.click({preventDefault() {}});
  assert.equal(el("menu").children.length, 0);
  assert.equal(el("content").textContent, "");
  assert.equal(el("publish").disabled, true);
  assert.equal(calls.length, 1);
});

test("signed-out, unselected, denied, empty and failed inventories never appear as an authorized zero", async () => {
  const {controller, el} = setup(async () => snapshot({entry:false, permissions:["view", "procedure-view"]}));
  assert.match(el("status").textContent, /Sign in/);
  assert.equal(el("menu").children.length, 0);
  await controller.connect("", roles);
  assert.match(el("status").textContent, /Choose a utility/);
  await controller.connect(utility, ["view"]);
  assert.match(el("status").textContent, /not permitted/);
  assert.equal(el("controls").hidden, true);
  assert.equal(el("menu").children.length, 0);
  await controller.connect(utility, ["view", "procedure-view"]);
  assert.match(el("status").textContent, /No saved operating procedures/);
  assert.equal(el("menu").children.length, 4);
  assert.equal(el("upload").disabled, true);
  assert.equal(el("review").disabled, true);
  assert.equal(el("publish").disabled, true);
  const failed = setup(async () => { throw new Error("Inventory unavailable"); });
  await failed.controller.connect(utility, roles);
  assert.match(failed.el("status").textContent, /Inventory unavailable/);
  assert.equal(failed.el("menu").children.length, 0);
  assert.equal(failed.el("publish").disabled, true);
});
