from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import timedelta
import json
from types import SimpleNamespace

import pytest

from target.cyber_review import CyberReviewConflict, CyberReviewDenied, CyberReviewNotFound, checked_assignments
from target.cyber_review_api import create_cyber_review_app
from target.evidence import UTILITY
from target.monitoring_state import WorkflowCapacity, WorkflowUnavailable
from target.response_coordinator import CoordinatorSources, ResponseCoordinator
from target.response_coordinator_foundry import ResponseCoordinatorAssessor
from test_cyber_review import INCIDENT, signed_identity, setup_review
from test_cyber_review import test_explicit_production_mount_preserves_admin_and_requires_separate_cyber_grants as mount_fixture
from test_evidence import settings
from test_failed_signins import admit, setup as audit_setup
from test_monitoring_context import NOW, WORKSPACE
from test_monitoring_workflow import MemoryContainer
from test_utility_configuration import ACTOR, APPROVER, VIEWER

ROLES = ["view", "coordinate-view", "coordinate", "coordinate-review"]
PATH = f"/api/utilities/{UTILITY}/cases/{INCIDENT}/coordination"


@pytest.fixture
def coordinator():
    source = {"utilityId": UTILITY, "caseId": INCIDENT, "sourceKind": "native-report",
              "assessmentStatus": "not-performed", "assessmentSummary": "", "assessmentGaps": ["Missing readings."]}
    control = {"source": source, "now": NOW}
    container = MemoryContainer(); container.document_id = "response-coordinator"
    def read(case_id):
        if case_id != INCIDENT:
            raise CyberReviewNotFound("No source case")
        return deepcopy(control["source"])
    worker = ResponseCoordinator(container, SimpleNamespace(read=read), clock=lambda: control["now"])
    return worker, container, control


def change(worker, action, actor=ACTOR, **fields):
    current = worker.read(INCIDENT)
    return worker.change(INCIDENT, actor, action, {
        "expectedRevision": current["record"]["revision"] if current["record"] else 0,
        "sourceSha256": current["sourceSha256"], "note": "Human coordination fixture.", **fields})


def pending_draft(worker):
    change(worker, "claim")
    change(worker, "acknowledge")
    change(worker, "transition", stage="triage")
    change(worker, "transition", stage="investigating")
    change(worker, "draft", content="FIXTURE: failed sign-ins observed; plant impact remains unknown.")
    return change(worker, "transition", stage="awaiting-approval")["record"]["drafts"][-1]["draftSha256"]


def approve(worker):
    sha = pending_draft(worker)
    change(worker, "review", APPROVER, draftSha256=sha, decision="approve",
           contentReviewed=True, expiresAt=(NOW + timedelta(hours=1)).isoformat())
    return sha


def test_read_does_not_create_coordination_or_dispatch_work(coordinator):
    worker, container, _ = coordinator
    result = worker.read(INCIDENT)
    assert result["record"] is None and result["activeDraft"] is None
    assert result["source"]["assessmentGaps"] == ["Missing readings."]
    assert result["externalEscalation"] == "not-authorized-not-sent"
    assert not container.documents and [item[0] for item in container.operations] == ["GET"]


def test_full_human_lifecycle_preserves_original_ack_review_and_action_provenance(coordinator):
    worker, _, _ = coordinator
    sha = approve(worker)
    first = deepcopy(worker.read(INCIDENT)["record"]["acknowledgements"])
    change(worker, "acknowledge")
    assert worker.read(INCIDENT)["record"]["acknowledgements"] == first
    change(worker, "record-action", draftSha256=sha, proofReference="Human work record 1")
    change(worker, "verify", APPROVER, draftSha256=sha, proofReference="Independent human check 1")
    closed = change(worker, "close")
    assert closed["record"]["stage"] == "closed" and closed["deadlineStatus"] == "closed"
    assert closed["activeDraft"] is None
    draft = closed["record"]["drafts"][-1]
    assert draft["author"] == ACTOR and draft["review"]["actor"] == APPROVER
    assert draft["action"]["actor"] == ACTOR and draft["verification"]["actor"] == APPROVER
    assert change(worker, "reopen")["record"]["stage"] == "investigating"


@pytest.mark.parametrize("action,extra", [
    ("transition", {"stage": "verified"}), ("close", {}), ("record-action", {"draftSha256": "a" * 64, "proofReference": "x"}),
])
def test_lifecycle_gates_cannot_be_skipped(coordinator, action, extra):
    worker, _, _ = coordinator
    change(worker, "claim"); change(worker, "acknowledge")
    before = worker.read(INCIDENT)["record"]
    with pytest.raises((CyberReviewDenied, CyberReviewConflict)):
        change(worker, action, **extra)
    assert worker.read(INCIDENT)["record"] == before


def test_different_owner_must_acknowledge_and_cannot_erase_prior_acknowledgement(coordinator):
    worker, _, _ = coordinator
    change(worker, "claim"); change(worker, "acknowledge")
    with pytest.raises(CyberReviewDenied):
        change(worker, "follow-up", VIEWER, dueAt=(NOW + timedelta(hours=1)).isoformat())
    change(worker, "claim", VIEWER)
    with pytest.raises(CyberReviewDenied):
        change(worker, "transition", VIEWER, stage="triage")
    change(worker, "acknowledge", VIEWER)
    assert set(worker.read(INCIDENT)["record"]["acknowledgements"]) == {ACTOR, VIEWER}


@pytest.mark.parametrize("damage", ["self", "no-attestation", "expired", "too-long", "wrong-hash"])
def test_exact_independent_review_and_expiry_are_mandatory(coordinator, damage):
    worker, _, _ = coordinator
    sha = pending_draft(worker)
    expiry = NOW + (timedelta(hours=25) if damage == "too-long" else timedelta(hours=-1) if damage == "expired" else timedelta(hours=1))
    with pytest.raises((CyberReviewDenied, CyberReviewConflict)):
        change(worker, "review", ACTOR if damage == "self" else APPROVER,
            draftSha256="a" * 64 if damage == "wrong-hash" else sha, decision="approve",
            contentReviewed=damage != "no-attestation", expiresAt=expiry.isoformat())
    assert worker.read(INCIDENT)["record"]["drafts"][-1]["review"] is None


def test_expired_approval_suppresses_active_draft_and_prevents_new_manual_action(coordinator):
    worker, _, control = coordinator
    sha = approve(worker)
    control["now"] = NOW + timedelta(hours=2)
    assert worker.read(INCIDENT)["activeDraft"] is None
    with pytest.raises(CyberReviewDenied):
        change(worker, "record-action", draftSha256=sha, proofReference="Late claimed action")


def test_independent_verification_is_required_not_a_same_actor_checkbox(coordinator):
    worker, _, _ = coordinator
    sha = approve(worker)
    change(worker, "record-action", draftSha256=sha, proofReference="Human work record")
    with pytest.raises(CyberReviewDenied):
        change(worker, "verify", draftSha256=sha, proofReference="Self verification")
    with pytest.raises(CyberReviewDenied):
        change(worker, "close")


def test_changed_sources_require_deliberate_rebind_and_new_immutable_draft(coordinator):
    worker, _, control = coordinator
    sha = approve(worker)
    original = worker.read(INCIDENT)["record"]["drafts"][0]
    control["source"]["assessmentStatus"] = "completed"
    result = worker.read(INCIDENT)
    assert not result["sourceCurrent"] and result["activeDraft"] is None
    with pytest.raises(CyberReviewDenied):
        change(worker, "record-action", draftSha256=sha, proofReference="Old source")
    change(worker, "rebind")
    assert worker.read(INCIDENT)["record"]["drafts"][0] == original
    change(worker, "draft", content="Revised human coordination summary.")
    assert len(worker.read(INCIDENT)["record"]["drafts"]) == 2


def test_rejected_draft_is_retained_and_requires_another_version(coordinator):
    worker, _, _ = coordinator
    sha = pending_draft(worker)
    change(worker, "review", APPROVER, draftSha256=sha, decision="reject", contentReviewed=False, expiresAt=None)
    assert worker.read(INCIDENT)["record"]["stage"] == "investigating"
    change(worker, "draft", content="Corrected complete human draft.")
    assert worker.read(INCIDENT)["record"]["drafts"][0]["review"]["decision"] == "reject"


def test_deadline_is_computed_without_queue_or_mutation_and_can_be_explicitly_cancelled(coordinator):
    worker, container, control = coordinator
    change(worker, "claim"); change(worker, "acknowledge")
    change(worker, "follow-up", dueAt=(NOW + timedelta(minutes=10)).isoformat())
    before = deepcopy(container.documents)
    control["now"] = NOW + timedelta(minutes=11)
    assert worker.read(INCIDENT)["deadlineStatus"] == "overdue" and container.documents == before
    assert change(worker, "follow-up", dueAt=None)["deadlineStatus"] == "none"


def test_competing_owners_get_a_revision_conflict_not_silent_overwrite(coordinator):
    worker, _, _ = coordinator
    source_hash = worker.read(INCIDENT)["sourceSha256"]
    def claim(actor):
        try:
            return worker.change(INCIDENT, actor, "claim", {"expectedRevision": 0,
                "sourceSha256": source_hash, "note": "Explicit claim."})["record"]["owner"]
        except CyberReviewConflict:
            return "conflict"
    with ThreadPoolExecutor(max_workers=2) as executor:
        result = list(executor.map(claim, [ACTOR, APPROVER]))
    assert result.count("conflict") == 1


def test_lost_write_response_is_not_retried_and_reload_reveals_durable_outcome(coordinator):
    worker, container, _ = coordinator
    original = container.operation
    def lost(method, *args):
        result = original(method, *args)
        if method == "POST":
            raise WorkflowUnavailable("Fixture response lost after persistence")
        return result
    container.operation = lost
    with pytest.raises(WorkflowUnavailable):
        change(worker, "claim")
    container.operation = original
    assert worker.read(INCIDENT)["record"]["revision"] == 1
    assert [item[0] for item in container.operations].count("POST") == 1


def test_full_history_refuses_writes_without_eviction(coordinator):
    worker, _, _ = coordinator
    change(worker, "claim"); change(worker, "acknowledge")
    for count in range(30):
        change(worker, "follow-up", dueAt=(NOW + timedelta(minutes=count + 1)).isoformat())
    before = worker.read(INCIDENT)["record"]
    with pytest.raises(WorkflowCapacity):
        change(worker, "follow-up", dueAt=None)
    assert worker.read(INCIDENT)["record"] == before


def test_real_native_and_audit_adapters_do_not_invoke_or_modify_source_cases():
    review, packet, container, _, _ = setup_review()
    review.submit(ACTOR, 0, packet)
    before = deepcopy(container.documents)
    source = CoordinatorSources(review).read(INCIDENT)
    assert source["sourceKind"] == "native-report" and source["reviewStatus"] == "unreviewed"
    assert source["assessmentStatus"] == "not-performed" and container.documents == before
    impact, _, review, _ = audit_setup()
    admit(impact)
    audit = impact.failed_signins.status()["cases"][0]
    before = deepcopy(impact.store.container.documents)
    source = CoordinatorSources(review, impact).read(audit["id"])
    assert source["sourceKind"] == "hmi-failed-signins" and source["reviewStatus"] == "audit-derived-not-native"
    assert impact.store.container.documents == before and source["assessmentSha256"] is None


def test_unknown_source_does_not_create_upstream_or_coordination_documents():
    review, _, container, _, _ = setup_review()
    with pytest.raises(CyberReviewNotFound):
        CoordinatorSources(review).read(INCIDENT)
    assert not container.documents


def test_signed_api_grants_are_separate_and_caller_cannot_supply_actor(coordinator, signed_identity):
    worker, container, _ = coordinator
    reader, token = signed_identity
    client = create_cyber_review_app(settings(), None, {
        ACTOR: {UTILITY: ROLES}, APPROVER: {UTILITY: ["view", "coordinate-view", "coordinate-review"]},
        VIEWER: {UTILITY: ["view", "submit", "review", "coach"]}}, reader=reader, coordinator=worker).test_client()
    origin = settings().origin
    def get(actor):
        return client.get(PATH, base_url=origin, headers={"Authorization": "Bearer " + token(oid=actor)})
    assert get(VIEWER).status_code == 403
    snapshot = get(ACTOR).json
    body = {"expectedRevision": 0, "sourceSha256": snapshot["sourceSha256"], "note": "Human case claim."}
    headers = {"Authorization": "Bearer " + token(), "Origin": origin}
    assert client.post(PATH + "/claim", base_url=origin, headers=headers,
                       json={**body, "actor": APPROVER}).status_code == 400
    assert client.post(PATH + "/claim", base_url=origin, headers=headers, json=body).status_code == 200
    assert client.post(PATH + "/claim", base_url=origin, headers={
        "Authorization": "Bearer " + token(oid=APPROVER), "Origin": origin}, json=body).status_code == 403
    assert get(ACTOR).json["record"]["owner"] == ACTOR
    assert client.get("/api/access", base_url=origin, headers=headers).json["coordinatorEnabled"] is True
    assert len(container.documents) == 1


@pytest.mark.parametrize("permissions", [["view", "coordinate"], ["view", "coordinate-review"]])
def test_coordination_changes_require_explicit_coordinate_view(permissions):
    with pytest.raises(ValueError):
        checked_assignments({ACTOR: {UTILITY: permissions}})


def ai_ready(coordinator, *, damage=None, fail=False):
    worker, container, control = coordinator
    control["source"].update(reviewStatus="audit-derived-not-native", evidenceIds=[INCIDENT])
    model = ResponseCoordinatorAssessor(
        "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        None, agent_version="1", workspace=WORKSPACE)
    calls = []
    def invoke(payload):
        calls.append(json.loads(payload))
        if fail:
            raise WorkflowUnavailable("Fixture unknown inference outcome")
        result = {"outcome": "coordination-brief", "summary": "Fixture concern; plant evidence is missing.",
                  "evidenceIds": [INCIDENT], "followUpMinutes": 30}
        if damage:
            damage(result)
        return {"status": "completed", "output": [{"type": "message", "role": "assistant",
                  "content": [{"type": "output_text", "text": json.dumps(result)}]}]}
    model._invoke = invoke
    worker.assessor = model
    change(worker, "claim"); change(worker, "acknowledge")
    change(worker, "transition", stage="triage"); change(worker, "transition", stage="investigating")
    def generate():
        state = worker.read(INCIDENT)
        return worker.generate(INCIDENT, ACTOR, {"expectedRevision": state["record"]["revision"],
            "sourceSha256": state["sourceSha256"], "note": "Explicit bounded AI request."})
    return worker, container, control, calls, generate


def test_separate_pinned_agent_is_advisory_and_never_auto_adopts_draft_or_deadline(coordinator):
    worker, container, control, calls, generate = ai_ready(coordinator)
    result = generate()
    assert len(calls) == 1 and calls[0]["agent_reference"]["name"] == "target-response-coordinator"
    assert calls[0]["agent_reference"]["version"] == "1" and calls[0]["store"] is False
    assert calls[0]["reasoning"] == {"effort": "medium"} and calls[0]["max_output_tokens"] == 8192
    assert "tools" not in calls[0]
    assert result["agentProposal"]["result"]["evidenceIds"] == [INCIDENT]
    assert not result["record"]["drafts"] and result["record"]["followUp"] is None
    assert result["record"]["stage"] == "investigating" and result["activeDraft"] is None
    assert result["source"]["assessmentGaps"] == ["Missing readings."]
    with pytest.raises(CyberReviewDenied):
        generate()
    assert len(calls) == 1
    control["source"]["assessmentSummary"] = "Changed fixture evidence."
    assert worker.read(INCIDENT)["agentProposal"] is None


@pytest.mark.parametrize("damage", ["foreign", "duplicate", "empty", "action", "budget", "bool", "extra"])
def test_ai_output_contract_blocks_invented_evidence_actions_and_unbounded_intervals(coordinator, damage):
    def mutate(result):
        if damage == "foreign": result["evidenceIds"] = [ACTOR]
        elif damage == "duplicate": result["evidenceIds"] *= 2
        elif damage == "empty": result["evidenceIds"] = []
        elif damage == "action": result["outcome"] = "equipment-action"
        elif damage == "budget": result["followUpMinutes"] = 1441
        elif damage == "bool": result["followUpMinutes"] = True
        else: result["execute"] = True
    worker, _, _, calls, generate = ai_ready(coordinator, damage=mutate)
    with pytest.raises(RuntimeError):
        generate()
    assert worker.read(INCIDENT)["record"]["aiProposal"]["status"] == "unknown"
    with pytest.raises(CyberReviewDenied):
        generate()
    assert len(calls) == 1 and worker.read(INCIDENT)["agentProposal"] is None


def test_unknown_ai_response_does_not_replay_and_human_state_changes_suppress_completed_proposal(coordinator):
    worker, _, _, calls, generate = ai_ready(coordinator, fail=True)
    with pytest.raises(WorkflowUnavailable):
        generate()
    with pytest.raises(CyberReviewDenied):
        generate()
    assert len(calls) == 1


def test_ai_generation_requires_evidence_acknowledgement_and_explicit_daily_budget(coordinator):
    worker, _, control, calls, generate = ai_ready(coordinator)
    control["source"]["evidenceIds"] = []
    change(worker, "rebind")
    with pytest.raises(ValueError):
        generate()
    assert not calls


def test_full_ai_proposal_is_suppressed_after_owner_changes_or_human_draft_is_saved(coordinator):
    worker, _, _, _, generate = ai_ready(coordinator)
    generate()
    change(worker, "draft", content="Human-edited reviewed proposal candidate.")
    assert worker.read(INCIDENT)["agentProposal"] is None


def test_malformed_stored_lifecycle_fails_closed(coordinator):
    worker, container, _ = coordinator
    change(worker, "claim")
    container.documents[UTILITY]["cases"][INCIDENT]["stage"] = "verified"
    with pytest.raises(WorkflowUnavailable):
        worker.read(INCIDENT)


def test_real_production_mount_loads_separate_pinned_agent_without_invoking_it(monkeypatch, signed_identity):
    from target import evidence_api, monitoring_state
    mount_fixture(monkeypatch, signed_identity, False)
    prior = monitoring_state.PrivateWorkflowContainer
    container = MemoryContainer(); container.document_id = "response-coordinator"
    def transport(endpoint, credential, *, document_id):
        return container if document_id == "response-coordinator" else prior(endpoint, credential, document_id=document_id)
    monkeypatch.setattr(monitoring_state, "PrivateWorkflowContainer", transport)
    monkeypatch.setenv("EVIDENCE_CYBER_REVIEW_ASSIGNMENTS", json.dumps(
        {ACTOR: {UTILITY: ["view", "coordinate-view", "coordinate-agent"]}}))
    monkeypatch.setenv("EVIDENCE_RESPONSE_COORDINATOR", json.dumps({
        "enabled": True, "agentEnabled": True,
        "projectEndpoint": "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        "agentVersion": "1", "dailyLimit": 1}))
    app = evidence_api.from_environment()
    assert app.config["RESPONSE_COORDINATOR"].assessor.agent_version == "1"
    assert not container.operations
    assert b"response_coordinator.js" in app.test_client().get("/", base_url=settings().origin).data


def test_model_admission_requires_its_own_signed_api_permission(coordinator, signed_identity):
    worker, _, _, calls, _ = ai_ready(coordinator)
    reader, token = signed_identity
    client = create_cyber_review_app(settings(), None,
        {ACTOR: {UTILITY: ["view", "coordinate-view", "coordinate"]}},
        reader=reader, coordinator=worker).test_client()
    current = worker.read(INCIDENT)
    response = client.post(PATH + "/generate-proposal", base_url=settings().origin,
        headers={"Authorization": "Bearer " + token(), "Origin": settings().origin},
        json={"expectedRevision": current["record"]["revision"], "sourceSha256": current["sourceSha256"],
              "note": "Not authorized for billed model use."})
    assert response.status_code == 403 and not calls


def test_new_coordinator_definition_reconciles_only_the_separate_tool_free_name():
    from pathlib import Path
    import foundry_reconcile
    manifest = json.loads((Path(__file__).resolve().parents[1] / "config" / "response-coordinator-agent.json").read_text())
    calls = []
    def request(method, path, body=None):
        calls.append((method, path))
        return {"data": []} if method == "GET" else {"definition": body["definition"], "version": "1"}
    result = foundry_reconcile.reconcile("https://fixture", manifest, "fixture-not-a-token", request=request)
    assert result["name"] == "target-response-coordinator" and result["version"] == "1"
    assert calls[-1] == ("POST", "/agents/target-response-coordinator/versions?api-version=v1")
