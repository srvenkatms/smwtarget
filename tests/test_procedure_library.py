import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from types import SimpleNamespace
import re

import pytest

from target.evidence import UTILITY
from target.authorization import SELF_APPROVAL
from target.monitoring_knowledge import KnowledgeNotApproved, KnowledgeUnavailable
from target.monitoring_state import CAS_ATTEMPTS, WorkflowCapacity, WorkflowConflict, WorkflowUnavailable
from target.procedure_library import ProcedureLibrary, PrivateProcedureBlobs, content_bytes, digest
from target.utility_admin import checked_assignments, create_admin_app
from target.utility_config import ConfigurationConflict, ConfigurationDenied
from test_cyber_review import signed_identity
from test_evidence import ACTOR, settings
from test_monitoring_context import NOW, sources
from test_monitoring_workflow import MemoryContainer
from test_utility_configuration import APPROVER, VIEWER

VERSION = "2026-12-13T12:00:00.0000000Z"
PATH = f"/api/configuration/utilities/{UTILITY}/procedures"
ROLES = ["view", "procedure-view", "procedure-upload", "procedure-review", "procedure-publish"]


@pytest.fixture
def library(monkeypatch):
    transport = MemoryContainer()
    transport.document_id = "procedure-library"
    control = {"blob": None, "failure": None, "calls": [], "tls": 0}
    def connection(*args, **kwargs):
        pending = {}
        def request(method, path, body=None, headers=None):
            pending.update(method=method, path=path, body=body, headers=headers)
            control["calls"].append(deepcopy(pending))
        def response():
            method, blob = pending["method"], control["blob"]
            status, body, headers = 200, b"", {}
            if method == "PUT":
                assert pending["headers"]["If-None-Match"] == "*"
                assert all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name.removeprefix("x-ms-meta-"))
                           for name in pending["headers"] if name.startswith("x-ms-meta-"))
                if blob:
                    status = 412
                else:
                    headers = {"x-ms-version-id": VERSION,
                        "x-ms-meta-operation_id": pending["headers"]["x-ms-meta-operation_id"],
                        "x-ms-meta-content_sha256": pending["headers"]["x-ms-meta-content_sha256"]}
                    blob = control["blob"] = {"headers": headers, "body": pending["body"]}
                    status = 201
                    if control["failure"] == "lost-put":
                        raise OSError("Fixture response lost after server persisted")
                if control["failure"] == "no-version":
                    headers = {}
            elif blob:
                body, headers = blob["body"], blob["headers"]
                if control["failure"] == "changed-get":
                    body = b"changed content"
            else:
                status = 404
            return SimpleNamespace(status=status, getheader=headers.get, read=lambda n: body[:n])
        return SimpleNamespace(connect=lambda: control.update(tls=control["tls"] + 1),
                               request=request, getresponse=response, close=lambda: None)
    monkeypatch.setattr("target.procedure_library.PrivateConnection", connection)
    monkeypatch.setattr("target.monitoring_knowledge.PrivateConnection", connection)
    credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="fixture"))
    blobs = PrivateProcedureBlobs("https://sttgtfixture.blob.core.windows.net", credential)
    return ProcedureLibrary(transport, blobs, clock=lambda: NOW), transport, control


def upload(library, *, source=b"Operator procedure.\r\nKeep warnings intact.", edition="1.0.0"):
    value = library.upload(ACTOR, library.snapshot()["revision"], "tank-procedure", edition, source, "text")
    return value["documents"]["tank-procedure"][edition]


def approve(library):
    entry = upload(library)
    library.review(APPROVER, 1, "tank-procedure", "1.0.0", entry["contentSha256"],
                   "approve", "Checked complete text, warnings and applicability.", True)
    return entry["contentSha256"]


def test_upload_preserves_complete_utf8_bom_crlf_and_immutable_provenance(library):
    service, _, control = library
    raw = b"\xef\xbb\xbfWARNING\r\nDo not operate until checked.\r\n"
    entry = upload(service, source=raw)
    assert entry["document"]["content"] == raw.decode("utf-8-sig")
    assert entry["sourceSha256"] == digest(raw)
    assert entry["contentSha256"] == digest(content_bytes(entry["document"]))
    assert entry["author"] == ACTOR and not entry["review"] and not entry["publication"]
    with pytest.raises(ConfigurationConflict):
        upload(service, source=b"Overwrite attempt")
    assert not control["calls"]
    with pytest.raises(KnowledgeNotApproved):
        service.read(UTILITY, "tank-procedure", "1.0.0")


@pytest.mark.parametrize("source,kind", [
    (b"", "text"), (b"\xff", "text"), (b"x" * 8001, "text"),
    (b"x" * 32769, "markdown"), (b"\x00", "text"), (b"\x01", "text"),
    (b"   \r\n", "text"), (b"document", "docx"), (b"document", "pdf"),
], ids=["empty", "invalid-utf8", "text-limit", "source-limit", "nul", "control", "blank", "docx", "pdf"])
def test_invalid_or_incomplete_upload_is_not_saved(library, source, kind):
    service, transport, _ = library
    with pytest.raises((ValueError, UnicodeError)):
        service.upload(ACTOR, 0, "tank-procedure", "1.0.0", source, kind)
    assert not transport.documents


@pytest.mark.parametrize("damage", ["self", "no-attestation", "wrong-hash", "invalid-hash"])
def test_review_requires_independence_complete_attestation_and_exact_content(library, damage):
    service, _, control = library
    entry = upload(service)
    actor = ACTOR if damage == "self" else APPROVER
    sha = "b" * 64 if damage == "wrong-hash" else {} if damage == "invalid-hash" else entry["contentSha256"]
    with pytest.raises((ConfigurationDenied, ConfigurationConflict, ValueError)):
        service.review(actor, 1, "tank-procedure", "1.0.0", sha, "approve", "Human check", damage != "no-attestation")
    assert service.snapshot()["documents"]["tank-procedure"]["1.0.0"]["review"] is None
    assert not control["calls"]


def test_rejection_and_approval_without_publication_are_not_runtime_authority(library):
    service, _, control = library
    entry = upload(service)
    service.review(APPROVER, 1, "tank-procedure", "1.0.0", entry["contentSha256"], "reject", "Missing warning", False)
    with pytest.raises(ConfigurationDenied):
        service.publish(ACTOR, 2, "tank-procedure", "1.0.0", entry["contentSha256"])
    with pytest.raises(ConfigurationConflict):
        service.review(APPROVER, 2, "tank-procedure", "1.0.0", entry["contentSha256"], "approve", "Changed mind", True)
    next_entry = upload(service, edition="1.0.1")
    service.review(APPROVER, 3, "tank-procedure", "1.0.1", next_entry["contentSha256"], "approve", "Checked", True)
    with pytest.raises(KnowledgeNotApproved):
        service.read(UTILITY, "tank-procedure", "1.0.1")
    assert not control["calls"]


def test_authorized_self_review_keeps_real_identities_and_requires_separate_publication(library):
    service, _, control = library
    entry = upload(service)
    with pytest.raises(ConfigurationDenied):
        service.review(ACTOR, 1, "tank-procedure", "1.0.0", entry["contentSha256"],
                       "approve", "Not attested", False, allow_self_approval=True)
    reviewed = service.review(ACTOR, 1, "tank-procedure", "1.0.0", entry["contentSha256"],
                              "approve", "Full text checked under assigned POC authority.", True,
                              allow_self_approval=True)
    saved = reviewed["documents"]["tank-procedure"]["1.0.0"]
    assert saved["author"] == saved["review"]["reviewer"] == ACTOR
    assert saved["review"]["approvalMode"] == SELF_APPROVAL
    assert saved["publication"] is None and not control["calls"]
    published = service.publish(ACTOR, 2, "tank-procedure", "1.0.0", entry["contentSha256"])
    assert published["documents"]["tank-procedure"]["1.0.0"]["publication"]["pin"]["reviewer"] == ACTOR
    assert service.read(UTILITY, "tank-procedure", "1.0.0")["content"] == entry["document"]["content"]


@pytest.mark.parametrize("damage", ["missing-mode", "wrong-mode", "different-reviewer"])
def test_self_review_audit_cannot_be_missing_or_masquerade_as_independent(library, damage):
    service, transport, _ = library
    entry = upload(service)
    service.review(ACTOR, 1, "tank-procedure", "1.0.0", entry["contentSha256"],
                   "approve", "Checked", True, allow_self_approval=True)
    review = transport.documents[UTILITY]["documents"]["tank-procedure"]["1.0.0"]["review"]
    if damage == "missing-mode":
        del review["approvalMode"]
    elif damage == "wrong-mode":
        review["approvalMode"] = "independent"
    else:
        review["reviewer"] = APPROVER
    with pytest.raises(WorkflowUnavailable):
        service.snapshot()


def test_publish_reserves_before_one_conditional_write_and_joins_exact_runtime_knowledge(library):
    service, transport, control = library
    sha = approve(service)
    original = service.blobs.publish
    def publish(entry):
        saved = transport.documents[UTILITY]["documents"]["tank-procedure"]["1.0.0"]
        assert saved["publication"]["status"] == "publishing"
        assert saved["publication"]["operationId"] == entry["publication"]["operationId"]
        return original(entry)
    service.blobs.publish = publish
    published = service.publish(ACTOR, 2, "tank-procedure", "1.0.0", sha)
    receipt = published["documents"]["tank-procedure"]["1.0.0"]["publication"]
    assert receipt["pin"]["blobVersion"] == VERSION
    assert receipt["pin"]["reviewer"] == APPROVER
    assert receipt["status"] == "published" and published["revision"] == 4
    assert [call["method"] for call in control["calls"]] == ["PUT", "GET"]
    context, _, _, _, _ = sources(procedures=True)
    context.knowledge = service
    joined = context.read(UTILITY, 1)
    assert joined["knowledgeStatus"] == "complete"
    assert joined["knowledge"][0]["document"]["source"]["versionId"] == VERSION
    with pytest.raises(ConfigurationConflict):
        service.publish(ACTOR, 4, "tank-procedure", "1.0.0", sha)
    assert len([call for call in control["calls"] if call["method"] == "PUT"]) == 1


@pytest.mark.parametrize("failure", ["lost-put", "no-version", "changed-get"])
def test_unknown_outcome_blocks_reads_and_resubmission_but_allows_owned_read_only_reconciliation(library, failure):
    service, _, control = library
    sha = approve(service)
    control["failure"] = failure
    with pytest.raises(KnowledgeUnavailable):
        service.publish(ACTOR, 2, "tank-procedure", "1.0.0", sha)
    unknown = service.snapshot()["documents"]["tank-procedure"]["1.0.0"]["publication"]
    assert unknown["status"] == "unknown" and unknown["pin"] is None
    with pytest.raises(KnowledgeNotApproved):
        service.read(UTILITY, "tank-procedure", "1.0.0")
    with pytest.raises(ConfigurationConflict):
        service.publish(ACTOR, 4, "tank-procedure", "1.0.0", sha)
    control["failure"] = None
    start = len(control["calls"])
    restored = service.publish(VIEWER, 4, "tank-procedure", "1.0.0", sha, reconcile=True)
    pin = restored["documents"]["tank-procedure"]["1.0.0"]["publication"]
    assert [call["method"] for call in control["calls"][start:]] == ["HEAD", "GET"]
    assert pin["operationId"] == unknown["operationId"] and pin["publisher"] == ACTOR
    assert pin["reconciledBy"] == VIEWER and pin["error"] == "KnowledgeUnavailable"


def test_reconciliation_never_adopts_another_attempts_existing_blob(library):
    service, _, control = library
    sha = approve(service)
    control["failure"] = "lost-put"
    with pytest.raises(KnowledgeUnavailable):
        service.publish(ACTOR, 2, "tank-procedure", "1.0.0", sha)
    control["failure"] = None
    control["blob"]["headers"]["x-ms-meta-operation_id"] = VIEWER
    with pytest.raises(KnowledgeUnavailable):
        service.publish(ACTOR, 4, "tank-procedure", "1.0.0", sha, reconcile=True)
    assert service.snapshot()["documents"]["tank-procedure"]["1.0.0"]["publication"]["status"] == "unknown"
    assert [call["method"] for call in control["calls"]] == ["PUT", "HEAD"]


def test_competing_publishers_and_cas_conflicts_never_duplicate_blob_writes(library):
    service, transport, control = library
    sha = approve(service)
    transport.conflicts = 1
    def publish(actor):
        try:
            return service.publish(actor, 2, "tank-procedure", "1.0.0", sha)["revision"]
        except ConfigurationConflict:
            return "conflict"
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(publish, [ACTOR, VIEWER]))
    assert set(results) == {4, "conflict"}
    assert len([call for call in control["calls"] if call["method"] == "PUT"]) == 1


def test_capacity_rejection_does_not_evict_or_overwrite_history(library):
    service, _, _ = library
    for number in range(8):
        upload(service, edition=f"1.0.{number}")
    before = service.snapshot()
    with pytest.raises(WorkflowCapacity):
        upload(service, edition="1.0.8")
    assert service.snapshot() == before


def test_exhausted_reservation_cas_never_touches_blob_storage(library):
    service, transport, control = library
    sha = approve(service)
    transport.conflicts = CAS_ATTEMPTS
    with pytest.raises(WorkflowConflict):
        service.publish(ACTOR, 2, "tank-procedure", "1.0.0", sha)
    assert not control["calls"]
    assert service.snapshot()["documents"]["tank-procedure"]["1.0.0"]["publication"] is None


def test_successful_blob_with_failed_finalization_stays_unavailable_until_explicit_reconciliation(library):
    service, transport, control = library
    sha = approve(service)
    original = service.blobs.publish
    def interrupt(entry):
        pin = original(entry)
        transport.conflicts = CAS_ATTEMPTS
        return pin
    service.blobs.publish = interrupt
    with pytest.raises(WorkflowConflict):
        service.publish(ACTOR, 2, "tank-procedure", "1.0.0", sha)
    assert service.snapshot()["documents"]["tank-procedure"]["1.0.0"]["publication"]["status"] == "publishing"
    with pytest.raises(KnowledgeNotApproved):
        service.read(UTILITY, "tank-procedure", "1.0.0")
    restored = service.publish(ACTOR, 3, "tank-procedure", "1.0.0", sha, reconcile=True)
    assert restored["documents"]["tank-procedure"]["1.0.0"]["publication"]["status"] == "published"
    assert [call["method"] for call in control["calls"]] == ["PUT", "GET", "HEAD", "GET"]


@pytest.mark.parametrize("damage", [None, [], {"_etag": ""}, {"_etag": "x", "id": "foreign"}])
def test_malformed_persisted_state_fails_closed(library, damage):
    service, transport, _ = library
    transport.documents[UTILITY] = damage
    with pytest.raises(WorkflowUnavailable):
        service.snapshot()


def test_legacy_pins_cannot_be_shadowed_and_do_not_mask_library_failures(library):
    service, transport, _ = library
    service.legacy = SimpleNamespace(grants={(UTILITY, "tank-procedure", "1.0.0"): {}},
                                     read=lambda *args: "legacy-exact-version")
    assert service.read(UTILITY, "tank-procedure", "1.0.0") == "legacy-exact-version"
    with pytest.raises(ConfigurationConflict):
        upload(service)
    transport.documents[UTILITY] = {"_etag": "x"}
    with pytest.raises(KnowledgeUnavailable):
        service.read(UTILITY, "tank-procedure", "1.0.1")
    with pytest.raises(KnowledgeNotApproved):
        service.read("utility-02", "tank-procedure", "1.0.0")


def test_unavailable_library_remains_an_explicit_knowledge_gap_in_shared_monitoring_context(library):
    service, transport, _ = library
    transport.documents[UTILITY] = {"_etag": "x"}
    context, _, _, _, _ = sources(procedures=True)
    context.knowledge = service
    result = context.read(UTILITY, 1)
    assert result["status"] == "partial" and result["knowledgeStatus"] == "unavailable"
    assert result["knowledge"][0]["document"] is None
    assert result["knowledge"][0]["status"] == "unavailable"
    assert "knowledge-unavailable" in result["sourceErrors"]


@pytest.mark.parametrize("damage", ["content", "reviewer", "pin", "reconciliation"])
def test_saved_publication_must_remain_bound_to_exact_content_review_and_receipt(library, damage):
    service, transport, _ = library
    sha = approve(service)
    service.publish(ACTOR, 2, "tank-procedure", "1.0.0", sha)
    entry = transport.documents[UTILITY]["documents"]["tank-procedure"]["1.0.0"]
    if damage == "content":
        entry["document"]["content"] = "Unreviewed replacement"
    elif damage == "reviewer":
        entry["review"]["reviewer"] = ACTOR
    elif damage == "pin":
        entry["publication"]["pin"]["contentSha256"] = "f" * 64
    else:
        entry["publication"]["reconciledAt"] = NOW.isoformat()
    with pytest.raises(KnowledgeUnavailable):
        service.read(UTILITY, "tank-procedure", "1.0.0")


def client_for(service, reader, *, actor_roles=None):
    return create_admin_app(settings(), SimpleNamespace(publication_enabled=True),
        {ACTOR: {UTILITY: ROLES if actor_roles is None else actor_roles},
         APPROVER: {UTILITY: ["view", "procedure-view", "procedure-review"]},
         VIEWER: {UTILITY: ["view", "edit", "approve", "publish"]}},
        reader=reader, cloud_drafts=True, cloud_publication=True, procedures=service).test_client()


def test_signed_api_round_trip_rejects_spoofing_and_exposes_only_explicit_authority(library, signed_identity):
    service, _, control = library
    reader, token = signed_identity
    client, origin = client_for(service, reader), settings().origin
    def post(path, value, actor=ACTOR):
        return client.post(path, base_url=origin, headers={"Origin": origin,
                           "Authorization": "Bearer " + token(oid=actor)}, json=value)
    body = {"expectedRevision": 0, "documentId": "tank-procedure", "version": "1.0.0",
            "sourceFormat": "text", "sourceBase64": base64.b64encode(b"Complete operator procedure.").decode()}
    assert post(PATH, {**body, "author": APPROVER}).status_code == 400
    result = post(PATH, body)
    assert result.status_code == 200 and result.json["actorId"] == ACTOR
    entry = result.json["library"]["documents"]["tank-procedure"]["1.0.0"]
    review = {"expectedRevision": 1, "contentSha256": entry["contentSha256"],
              "decision": "approve", "note": "Checked entire procedure.", "contentReviewed": True}
    action = PATH + "/tank-procedure/1.0.0"
    assert post(action + "/review", review, VIEWER).status_code == 403
    assert post(action + "/review", review).status_code == 403
    assert post(action + "/review", review, APPROVER).status_code == 200
    assert post(action + "/publish", {"expectedRevision": 2, "contentSha256": entry["contentSha256"]},
                APPROVER).status_code == 403
    assert post(action + "/publish", {"expectedRevision": 2, "contentSha256": entry["contentSha256"]}).status_code == 200
    assert len([call for call in control["calls"] if call["method"] == "PUT"]) == 1
    shell = client.get("/", base_url=origin)
    assert b'id="procedure-library"' in shell.data and b"procedure_library.js" in shell.data
    assert client.get("/admin-config", base_url=origin).json["procedureLibraryEnabled"] is True


@pytest.mark.parametrize("publisher", [False, True])
def test_same_assigned_approver_can_review_own_procedure_but_needs_publication_permission(
        library, signed_identity, publisher):
    service, _, _ = library
    entry = upload(service)
    reader, token = signed_identity
    roles = [role for role in ROLES if role != "procedure-publish"] + ["approve", "approve-own"]
    if publisher:
        roles.append("procedure-publish")
    client, origin = client_for(service, reader, actor_roles=roles), settings().origin
    def post(action, body):
        return client.post(PATH + "/tank-procedure/1.0.0/" + action, base_url=origin,
                           headers={"Origin": origin, "Authorization": "Bearer " + token()}, json=body)
    body = {"expectedRevision": 1, "contentSha256": entry["contentSha256"],
            "decision": "approve", "note": "Checked exact complete saved procedure.", "contentReviewed": True}
    assert post("review", {**body, "allow_self_approval": True}).status_code == 400
    assert post("review", {**body, "contentReviewed": False}).status_code == 403
    result = post("review", body)
    assert result.status_code == 200
    assert result.json["library"]["documents"]["tank-procedure"]["1.0.0"]["review"]["approvalMode"] == SELF_APPROVAL
    assert post("publish", {"expectedRevision": 2, "contentSha256": entry["contentSha256"]}).status_code == (
        200 if publisher else 403)


def test_configuration_self_approval_never_implies_procedure_review_authority(library, signed_identity):
    service, _, control = library
    entry = upload(service)
    reader, token = signed_identity
    client = client_for(service, reader, actor_roles=["view", "approve", "approve-own", "procedure-view"])
    result = client.post(PATH + "/tank-procedure/1.0.0/review", base_url=settings().origin,
        headers={"Origin": settings().origin, "Authorization": "Bearer " + token()},
        json={"expectedRevision": 1, "contentSha256": entry["contentSha256"],
              "decision": "approve", "note": "Checked", "contentReviewed": True})
    assert result.status_code == 403
    assert service.snapshot()["revision"] == 1 and not control["calls"]


@pytest.mark.parametrize("role,publish_status", [
    ("Target.ApproverPublisher", 200), ("Target.Approver", 403),
])
def test_assigned_entra_roles_apply_to_procedure_self_review(library, role, publish_status):
    from test_group_authorization import profile, request, signed_reader
    service, _, _ = library
    entry = upload(service)
    reader, token = signed_reader()
    assignments = profile("demo-configuration-editors.json")
    assignments["role:" + role][UTILITY].extend(["procedure-view", "procedure-review"])
    if publish_status == 200:
        assignments["role:" + role][UTILITY].append("procedure-publish")
    client = create_admin_app(settings(), SimpleNamespace(publication_enabled=True),
        assignments, reader=reader,
        cloud_drafts=True, cloud_publication=True, procedures=service).test_client()
    bearer = token(ACTOR, role)
    path = PATH + "/tank-procedure/1.0.0/"
    result = request(client, bearer, path + "review",
        {"expectedRevision": 1, "contentSha256": entry["contentSha256"],
         "decision": "approve", "note": "Exact text checked under assigned role.", "contentReviewed": True})
    assert result.status_code == 200
    review = result.json["library"]["documents"]["tank-procedure"]["1.0.0"]["review"]
    assert review["reviewer"] == ACTOR and review["approvalMode"] == SELF_APPROVAL
    assert request(client, bearer, path + "publish",
                   {"expectedRevision": 2, "contentSha256": entry["contentSha256"]}).status_code == publish_status


@pytest.mark.parametrize("change,status", [
    ({"headers": {"Origin": "https://foreign.invalid"}}, 403),
    ({"headers": {}}, 403), ({"headers": {"Origin": settings().origin}}, 401),
])
def test_api_boundary_blocks_unauthenticated_or_cross_origin_upload(library, signed_identity, change, status):
    service, transport, _ = library
    reader, _ = signed_identity
    response = client_for(service, reader).post(PATH, base_url=settings().origin, json={}, **change)
    assert response.status_code == status and not transport.documents


def test_procedure_roles_require_explicit_view_and_library_requires_cloud_publication(library):
    with pytest.raises(ValueError):
        checked_assignments({ACTOR: {UTILITY: ["view", "procedure-publish"]}})
    with pytest.raises(ValueError):
        create_admin_app(settings(), None, {ACTOR: {UTILITY: ["view"]}}, procedures=library[0])


def test_production_mount_is_opt_in_and_shares_existing_private_context_and_auth(monkeypatch, library, signed_identity):
    import json
    from target import evidence_api
    service, transport, _ = library
    reader, token = signed_identity
    monkeypatch.setattr(evidence_api, "settings_from_environment", settings)
    monkeypatch.setattr(evidence_api, "ManagedIdentityCredential", lambda: object())
    monkeypatch.setattr(evidence_api, "MonitorEvidence", lambda *args: SimpleNamespace())
    monkeypatch.setattr("target.utility_admin.EntraReader", lambda _: reader)
    monkeypatch.setattr("target.monitoring_state.PrivateWorkflowContainer", lambda *args, **kwargs: transport)
    for key in ("EVIDENCE_MONITORING_RUNTIME", "EVIDENCE_MONITORING_KNOWLEDGE",
                "EVIDENCE_MONITORING_CONTEXT_REVIEWS", "EVIDENCE_CYBER_REVIEW_ASSIGNMENTS",
                "EVIDENCE_CYBER_IMPACT_RUNTIME"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("EVIDENCE_IQ_COSMOS_ENDPOINT", "https://cosmos-target-fixture.documents.azure.com")
    monkeypatch.setenv("EVIDENCE_IQ_CONTEXT_VERSION", "1.0.0")
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_EDITORS", json.dumps({ACTOR: {UTILITY: ROLES}}))
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_PUBLISHING", "true")
    monkeypatch.setenv("EVIDENCE_MONITORING_CONTEXT_ENABLED", "true")
    monkeypatch.setenv("EVIDENCE_PROCEDURE_LIBRARY", json.dumps({"endpoint": service.blobs.endpoint}))
    app = evidence_api.from_environment()
    assert app.config["MONITORING_RUNTIME"] is None
    assert app.config["MONITORING_CONTEXT_PROVIDER"].knowledge is app.config["PROCEDURE_LIBRARY"]
    client, origin = app.test_client(), settings().origin
    assert client.get("/administration" + PATH, base_url=origin).status_code == 401
    assert client.get("/administration" + PATH, base_url=origin,
                      headers={"Authorization": "Bearer " + token()}).status_code == 200
    assert client.get("/administration/admin-config", base_url=origin).json["procedureLibraryEnabled"] is True
    monkeypatch.setenv("EVIDENCE_MONITORING_CONTEXT_ENABLED", "false")
    with pytest.raises(ValueError):
        evidence_api.from_environment()
    monkeypatch.setenv("EVIDENCE_MONITORING_CONTEXT_ENABLED", "true")
    monkeypatch.delenv("EVIDENCE_PROCEDURE_LIBRARY")
    app = evidence_api.from_environment()
    assert "PROCEDURE_LIBRARY" not in app.config
    assert app.test_client().get("/administration/admin-config", base_url=origin).json["procedureLibraryEnabled"] is False
