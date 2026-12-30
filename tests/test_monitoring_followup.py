"""Pure fixtures and fake model transports; never production invocation/delivery proof."""
from concurrent.futures import ThreadPoolExecutor
import base64
from copy import deepcopy
from datetime import timedelta
import json
import gzip
import os
from pathlib import Path
from threading import Event
from types import SimpleNamespace
import uuid

import pytest

from target import monitoring_followup as followup
from target.cyber_impact_contract import historical_packet, validate_result as validate_historical_result
from target.evidence import UTILITY, normalize, utc
from target.exposure_assessor import coverage_gaps, coverage_outcome
from target.monitoring_state import CosmosWorkflowStore, WorkflowCapacity
from target.monitoring_state import WorkflowUnavailable
from target.iq_read import UnifiedIQReader
from target.monitoring_foundry import FoundryAssessor
from target.monitoring_followup_agents import PlantIQTool, COACH_SCOPE, PLANT_SOURCE_FAMILIES
from target.operator_coach import OperatorCoachAssessor
from target.monitoring_workflow import MonitoringWorkflow, _identity
from target.utility_admin import create_admin_app
from target.utility_config import configuration_digest
from test_cyber_impact import HistoricalEvidence
from test_evidence import process_row, settings
from test_monitoring_context import NOW, WORKSPACE, sources
from test_monitoring_email import ENDPOINT, SENDER, sender as email_sender
from test_monitoring_workflow import MemoryContainer
from test_utility_configuration import ACTOR, APPROVER, VIEWER

FOUNDRY_HTTP_INVOKE = FoundryAssessor._invoke


def configuration(case_id=followup.CASE_ID, **changes):
    return {
        "enabled": True, "caseId": case_id, "configurationVersion": 3,
        "agentEndpoint": "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        "historicalAgentVersion": "1", "coachAgentVersion": "3", "coordinatorAgentVersion": "2",
        "exposureAgentVersion": "3", "emailEndpoint": ENDPOINT, "senderAddress": SENDER,
        "recipient": followup.RECIPIENT, **changes,
    }


class Sender:
    def __init__(self):
        self.calls, self.hook = [], None
        self.receipt = {"status": "submitted", "operationId": str(uuid.uuid4()), "serviceStatus": "Succeeded"}

    def send_monitoring_followup(self, entry):
        self.calls.append(deepcopy(entry))
        if self.hook:
            self.hook()
        return deepcopy(self.receipt)


def model_transport(model, kind, calls, controls):
    def invoke(payload):
        content = json.loads(payload)["input"][0]["content"]
        if isinstance(content, list):
            assert len(content) == 1 and content[0]["type"] == "input_text"
            content = content[0]["text"]
        packet = json.loads(content)
        calls.append((kind, deepcopy(packet)))
        if controls.get("hook"):
            controls["hook"](kind)
        if controls.get("failure") == kind:
            raise TimeoutError("Fixture model outcome unknown")
        if kind == "responseCoordinator":
            result = {"outcome": "needs-evidence", "summary": "Fixture advisory: historical coverage needs review.",
                      "evidenceIds": packet["source"]["evidenceIds"], "followUpMinutes": 30}
        elif kind == "exposureAssessment":
            gaps = coverage_gaps(packet)
            result = {"outcome": coverage_outcome(packet, gaps), "summary": "Fixture historical coverage only.",
                      "evidenceIds": packet["evidenceIds"], "gaps": gaps}
        elif kind == "historical":
            tool_results = [item for item in json.loads(payload)["input"] if item.get("type") == "function_call_output"]
            if not tool_results:
                return {"status": "completed", "output": [{
                    "type": "function_call", "name": "utility_iq_read", "call_id": "call_fixture_plant",
                    "arguments": json.dumps({"sourceFamilies": ["process"],
                        "windowStart": packet["windows"]["before"][0],
                        "windowEnd": packet["windows"]["after"][1]})}]}
            ids = list(dict.fromkeys(item["eventId"] for item in packet["observations"] + packet["audit"]))
            partial = packet["gaps"] or json.loads(tool_results[0]["output"])["status"] != "available"
            result = {"outcome": "insufficient-evidence" if partial else "observed-operational-anomaly", "severity": "medium",
                      "summary": "Fixture checked historical low-chlorine anomaly.", "evidenceIds": ids}
        else:
            result = {"outcome": "not-applicable", "references": []}
        if controls.get("invalid") == kind:
            result = {"outcome": "resolved", "summary": "Not an admitted output"}
        return {"status": "completed", "output": [{
            "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": json.dumps(result)}]}]}
    def identified(payload):
        response = invoke(payload)
        response["id"] = "resp_fixture_" + uuid.uuid4().hex
        return response
    model._fixture_invoke = identified
    return model


@pytest.fixture
def setup(monkeypatch):
    context, configurations, policy, control, _ = sources(monitoring=True)
    policy["assets"][0]["limits"] = [{"tag": "ClResidual", "unit": "mg/L", "minimum": 0.2, "maximum": 4}]
    policy["monitoring"]["enabled"] = True
    policy["notifications"]["recipients"] = [followup.RECIPIENT]
    policy["playbooks"] = [{"documentId": "failed-login-review", "version": "1.0.0"}]
    context.knowledge = SimpleNamespace(read=lambda utility, document_id, version: {
        "utilityId": utility, "documentId": document_id, "version": version, "approvalVerified": True,
        "content": "Fixture approved failed-login applicability reference, not a chlorine response procedure.",
        "contentSha256": "a" * 64})
    for revision in (3, 6):
        configurations.change(UTILITY, ACTOR, "save", revision, policy)
        configurations.change(UTILITY, APPROVER, "approve", revision + 1)
        configurations.change(UTILITY, ACTOR, "publish", revision + 2)
    # Production accepts only CASE_ID. A deterministic fixture policy has its own different case UUID.
    case_id = _identity("monitoring-concern", UTILITY, 3, configuration_digest(policy),
                        "tank-01", "ClResidual", "below-minimum")
    monkeypatch.setattr(followup, "CASE_ID", case_id)
    evidence = HistoricalEvidence()
    center = NOW - timedelta(minutes=7)
    evidence.records["process"] = []
    for offset in (-10, 0, 10):
        at = center + timedelta(seconds=offset)
        row = process_row(at, NOW)
        payload = json.loads(row[5])
        payload["ClResidual"] = 0.1
        row[5] = json.dumps(payload)
        evidence.records["process"].append(normalize(row, WORKSPACE, NOW))
    evidence.records["health"] = [
        evidence.record("hmi-health", "hmi", center + timedelta(seconds=offset), {"auditCursor": 100})
        for offset in (-10, 0, 10)]
    evidence.records["audit"] = []
    container, models, calls, controls = MemoryContainer(), {}, [], {}
    store = CosmosWorkflowStore(container, [UTILITY])
    initial_id = _identity("monitoring-initial-notification", case_id)
    follow_id = _identity("monitoring-follow-up", case_id)
    refs = [{"id": "reading-" + item["eventId"], "assetId": "tank-01", "tag": "ClResidual",
             "observedAt": item["observedAt"], "provenance": {
                 key: item["provenance"][key] for key in ("workspaceId", "table", "recordId")}}
            for item in evidence.records["process"]]
    def seed(document):
        document["cases"][case_id] = {
            "id": case_id, "utilityId": UTILITY, "configurationVersion": 3, "assetId": "tank-01",
            "tag": "ClResidual", "condition": "below-minimum", "kind": "potential-concern",
            "incidentStatus": "not-confirmed", "operatorResolution": "not-recorded",
            "firstObservedAt": refs[0]["observedAt"], "lastObservedAt": refs[-1]["observedAt"],
            "notificationId": initial_id, "summary": "Fixture observed low chlorine.",
            "severity": "medium", "references": refs,
        }
        document["notifications"][initial_id] = {
            "messageId": initial_id, "concernId": case_id, "utilityId": UTILITY,
            "kind": "potential-concern", "recipient": followup.RECIPIENT, "severity": "medium",
            "status": "submitted", "attempts": 1, "serviceStatus": "Succeeded", "lease": None}
        document["followUps"][follow_id] = {
            "id": follow_id, "concernId": case_id, "utilityId": UTILITY, "status": "pending-mon07",
            "createdAt": NOW.isoformat()}
    store.mutate(UTILITY, seed)
    configured = configuration(case_id)
    for kind, cls, pin in (
            ("operatorCoach", followup.OperationalCoachAssessor, "coachAgentVersion"),
            ("responseCoordinator", followup.FollowupCoordinatorAssessor, "coordinatorAgentVersion"),
            ("exposureAssessment", followup.FollowupExposureAssessor, "exposureAgentVersion")):
        model = cls(configured["agentEndpoint"], None, agent_version=configured[pin], workspace=WORKSPACE)
        models[kind] = model_transport(model, kind, calls, controls)
    iq_reader = UnifiedIQReader(context, evidence, clock=lambda: NOW)
    model = followup.PlantAssessmentAssessor(configured["agentEndpoint"], None,
                                             agent_version="1", workspace=WORKSPACE, iq_reader=iq_reader)
    monkeypatch.setattr(FoundryAssessor, "_invoke", lambda self, payload: self._fixture_invoke(payload))
    models["historical"] = model_transport(model, "historical", calls, controls)
    sender, clock, paused = Sender(), {"now": NOW}, {"value": True}
    runtime = followup.MonitoringFollowup(configured, store, context, evidence, models, sender,
                                         paused=lambda: paused["value"], clock=lambda: clock["now"])
    return SimpleNamespace(runtime=runtime, store=store, container=container, context=context,
        configured=configured, evidence=evidence, models=models, calls=calls, controls=controls,
        sender=sender, clock=clock, paused=paused, case_id=case_id, center=center,
        initial_id=initial_id, follow_id=follow_id, iq_reader=iq_reader, context_control=control)


def run(s):
    view = s.runtime.snapshot()
    return s.runtime.run(view["workflowRevision"], view["sourceSha256"])


def notify(s, view=None):
    view = view or s.runtime.snapshot()
    return s.runtime.notify(view["workflowRevision"], view["sourceSha256"], view["followUp"]["findingsSha256"])


def review(s, view=None, **changes):
    view = view or s.runtime.snapshot()
    return s.runtime.review(**{
        "actor": APPROVER, "revision": view["workflowRevision"], "source_hash": view["sourceSha256"],
        "findings": view["followUp"]["findingsSha256"], "decision": "approve",
        "content_reviewed": True, "note": "Fixture actual review decision.", **changes})


def complete_history(s):
    source = s.evidence
    originals = {item["observedAt"]: item for item in source.records["process"]}
    source.records["process"] = []
    offsets = (-310, -250, -190, -130, -70, -20, -10, 0, 10, 20, 70, 130, 190, 250, 310)
    for offset in offsets:
        at = s.center + timedelta(seconds=offset)
        if at.isoformat() in originals:
            source.records["process"].append(originals[at.isoformat()])
        else:
            row = process_row(at, NOW)
            source.records["process"].append(normalize(row, WORKSPACE, NOW))
    source.records["health"] = [
        source.record("hmi-health", "hmi", s.center + timedelta(seconds=offset),
                      {"auditCursor": 100 if offset < 0 else 101})
        for offset in offsets]
    historical = HistoricalEvidence()
    source.records["audit"] = historical.records["audit"]
    start = s.center - timedelta(seconds=310)
    end = s.center + timedelta(seconds=310)
    for family in source.records:
        source.records[family] = [item for item in source.records[family] if start <= utc(item["observedAt"]) <= end]


def test_sparse_original_case_saves_honest_stages_then_separate_notice_then_human_review(setup):
    s = setup
    original = s.store.read_existing(UTILITY)
    ready = run(s)
    follow = ready["followUp"]
    assert ready["status"] == "awaiting-human-review"
    assert follow["stages"]["historical"]["assessmentMethod"] == "pinned-agent"
    assert follow["stages"]["historical"]["result"]["outcome"] == "insufficient-evidence"
    assert follow["stages"]["operatorCoach"]["result"]["outcome"] == "not-applicable"
    assert [kind for kind, _ in s.calls] == [
        "historical", "historical", "operatorCoach", "responseCoordinator", "exposureAssessment"]
    assert all(record["agentInvoked"] is True and record["skipped"] is False
               for record in follow["stages"].values())
    assert follow["stages"]["historical"]["agentName"] == "target-plant-assessment"
    assert follow["stages"]["historical"]["agentVersion"] == "1"
    assert follow["stages"]["operatorCoach"]["agentVersion"] == "3"
    assert all(record["responseId"].startswith("resp_fixture_") for record in follow["stages"].values())
    assert all(record["actualModelCalls"] == len(record["responseIds"]) for record in follow["stages"].values())
    trace = follow["stages"]["historical"]["toolTrace"]
    assert len(trace) == 1 and trace[0]["toolName"] == "utility_iq_read"
    assert trace[0]["result"]["request"]["assetIds"] == ["tank-01"]
    assert trace[0]["result"]["evidence"]["process"]
    assert all(follow["stages"][key]["status"] == "completed" for key in ("responseCoordinator", "exposureAssessment"))
    assert follow["review"] is None and follow["draft"]["reviewRequired"] is True
    assert follow["notification"]["kind"] == followup.KIND and not s.sender.calls
    assert ready["capabilities"]["canNotify"] and ready["capabilities"]["canReview"]
    assert not ready["capabilities"]["canRun"]
    assert len(s.store.read_existing(UTILITY)["notifications"]) == 2
    sent = notify(s)
    assert sent["followUp"]["review"] is None and sent["status"] == "awaiting-human-review"
    assert sent["followUp"]["notification"]["status"] == "submitted"
    assert sent["followUp"]["notification"]["recipientDeliveryConfirmed"] is False
    decided = review(s)
    assert decided["followUp"]["review"]["actorId"] == APPROVER
    assert decided["followUp"]["review"]["findingsSha256"] == follow["findingsSha256"]
    assert decided["followUp"]["review"]["adoption"] == "not-executed"
    current = s.store.read_existing(UTILITY)
    for key in ("cases", "tasks", "scheduler", "lastEvaluation"):
        assert current[key] == original[key]
    assert current["notifications"][s.initial_id] == original["notifications"][s.initial_id]
    assert len(s.sender.calls) == 1
    assert not s.runtime.snapshot()["capabilities"]["canReview"]


def test_read_only_snapshot_never_creates_workflow_or_mutates_existing_state(setup):
    s = setup
    before = len(s.container.operations)
    s.runtime.snapshot()
    assert all(item[0] == "GET" for item in s.container.operations[before:])
    del s.container.documents[UTILITY]
    before = len(s.container.operations)
    with pytest.raises(followup.FollowupUnavailable):
        s.runtime.snapshot()
    assert all(item[0] == "GET" for item in s.container.operations[before:])


def test_absolute_windows_and_legitimate_process_intake_do_not_invent_report_or_review(setup):
    s = setup
    view = run(s)
    packet = view["followUp"]["evidencePacket"]
    assert packet["sourceKind"] == "monitoring-concern" and packet["reviewStatus"] == "pending-human-review"
    assert not {"nativeReport", "reportVersion", "packetSha256"} & packet.keys()
    assert packet["activityStart"] == (s.center - timedelta(seconds=10)).isoformat()
    assert packet["windows"]["before"][0] == (s.center - timedelta(minutes=5, seconds=10)).isoformat()
    assert packet["windows"]["after"][1] == (s.center + timedelta(minutes=5, seconds=10)).isoformat()
    assert {call[2] for call in s.evidence.calls} == {packet["windows"]["before"][0]}
    assert {call[3] for call in s.evidence.calls} == {packet["windows"]["after"][1]}
    assert all(call[0] == UTILITY for call in s.evidence.calls)


@pytest.mark.parametrize("changes", [
    {"caseId": str(uuid.uuid4())}, {"configurationVersion": 2}, {"configurationVersion": True},
    {"recipient": "other@example.test"}, {"enabled": False}, {"coachAgentVersion": "latest"},
    {"coordinatorAgentVersion": ""}, {"exposureAgentVersion": "0"}, {"historicalAgentVersion": "v1"},
    {"historicalAgentVersion": ""},
])
def test_configuration_cannot_expand_case_policy_recipient_or_use_mutable_pins(changes):
    with pytest.raises(ValueError):
        followup.checked_configuration(configuration(**changes))


@pytest.mark.parametrize("damage", ["workspace", "policy", "initial-kind", "namespace", "pin", "worker"])
def test_wrong_binding_never_reserves_or_invokes(setup, damage):
    s = setup
    view = s.runtime.snapshot()
    if damage == "workspace":
        s.context.workspace = str(uuid.uuid4())
    elif damage == "policy":
        s.store.mutate(UTILITY, lambda d: d["cases"][s.case_id].update(configurationVersion=2))
        view["workflowRevision"] += 1
    elif damage == "initial-kind":
        s.store.mutate(UTILITY, lambda d: d["notifications"][s.initial_id].update(kind=followup.KIND))
        view["workflowRevision"] += 1
    elif damage == "namespace":
        s.runtime.store.document_id = "cyber-impact"
    elif damage == "pin":
        s.models["responseCoordinator"].agent_version = "99"
    else:
        s.paused["value"] = False
    with pytest.raises(WorkflowUnavailable):
        s.runtime.run(view["workflowRevision"], view["sourceSha256"])
    assert not s.calls and not s.sender.calls


def test_duplicate_runs_and_sends_do_not_reinvoke_or_consume_initial_outbox(setup):
    s = setup
    ready = run(s)
    with pytest.raises(followup.FollowupConflict):
        s.runtime.run(ready["workflowRevision"], ready["sourceSha256"])
    notify(s)
    with pytest.raises(followup.FollowupConflict):
        notify(s)
    assert len(s.calls) == 5 and len(s.sender.calls) == 1
    assert s.sender.calls[0]["messageId"] != s.initial_id


@pytest.mark.parametrize("stage", ["responseCoordinator", "exposureAssessment"])
def test_unknown_or_invalid_model_result_remains_held_with_no_retry(setup, stage):
    s = setup
    s.controls["failure"] = stage
    with pytest.raises(followup.FollowupUnavailable, match="held"):
        run(s)
    held = s.runtime.snapshot()
    assert held["status"] == "held-unknown"
    assert held["followUp"]["stages"][stage]["status"] == "held-unknown"
    assert "draft" not in held["followUp"] and len(s.store.read_existing(UTILITY)["notifications"]) == 1
    count = len(s.calls)
    with pytest.raises(followup.FollowupConflict):
        run(s)
    assert len(s.calls) == count
    assert not any(held["capabilities"][key] for key in ("canRun", "canNotify", "canReview"))


def test_invalid_model_output_is_not_saved_as_validated_findings(setup):
    s = setup
    s.controls["invalid"] = "responseCoordinator"
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    record = s.runtime.snapshot()["followUp"]["stages"]["responseCoordinator"]
    assert record["status"] == "held-unknown" and record["result"] is None


def test_changed_source_after_model_holds_result_and_never_uses_changed_findings(setup):
    s = setup
    def hook(kind):
        s.store.mutate(UTILITY, lambda d: d["cases"][s.case_id].update(summary="Fixture source changed"))
    s.controls["hook"] = hook
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    held = s.runtime.snapshot()
    assert held["status"] == "held-stale"
    assert held["followUp"]["stages"]["historical"]["result"] is None
    assert len(s.calls) == 1 and not s.sender.calls


def test_changed_history_after_model_is_held_without_weakening_coverage(setup):
    s = setup
    s.controls["hook"] = lambda _: s.evidence.records["health"].clear()
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    assert s.runtime.snapshot()["status"] == "held-stale"
    assert len(s.calls) == 1


def test_missing_operational_pin_fails_before_invocation_not_cyber_proxy(setup):
    s = setup
    complete_history(s)
    view = s.runtime.snapshot()
    s.models["historical"] = None
    with pytest.raises(followup.FollowupUnavailable, match="pin"):
        s.runtime.run(view["workflowRevision"], view["sourceSha256"])
    assert not s.calls and not s.sender.calls


def test_complete_history_uses_separately_pinned_operational_assessor(setup):
    s = setup
    complete_history(s)
    ready = run(s)
    assert ready["status"] == "awaiting-human-review"
    assert [kind for kind, _ in s.calls] == [
        "historical", "historical", "operatorCoach", "responseCoordinator", "exposureAssessment"]
    assert ready["followUp"]["stages"]["historical"]["assessmentMethod"] == "pinned-agent"
    assert ready["followUp"]["stages"]["historical"]["result"]["outcome"] == "observed-operational-anomaly"
    assert ready["followUp"]["stages"]["operatorCoach"]["result"]["outcome"] == "not-applicable"


@pytest.mark.parametrize("change", ["revision", "source", "findings", "draft", "history"])
def test_stale_review_and_notice_bindings_are_conflicts_without_external_effects(setup, change):
    s = setup
    ready = run(s)
    args = [ready["workflowRevision"], ready["sourceSha256"], ready["followUp"]["findingsSha256"]]
    if change == "revision":
        args[0] -= 1
    elif change == "source":
        args[1] = "f" * 64
    elif change == "findings":
        args[2] = "f" * 64
    elif change == "history":
        s.evidence.records["health"].clear()
    else:
        s.store.mutate(UTILITY, lambda d: d["followUps"][s.follow_id]["draft"].update(reviewRequired=False))
        args[0] = s.store.read_existing(UTILITY)["revision"]
    with pytest.raises(followup.FollowupConflict):
        s.runtime.notify(*args)
    with pytest.raises(followup.FollowupConflict):
        s.runtime.review(APPROVER, *args, "approve", True, "")
    assert not s.sender.calls


@pytest.mark.parametrize("value", [False, 1, "true", None, []])
def test_review_requires_literal_checkbox_and_records_no_invented_actor(setup, value):
    s = setup
    run(s)
    with pytest.raises(ValueError):
        review(s, content_reviewed=value)
    assert s.runtime.snapshot()["followUp"]["review"] is None
    with pytest.raises(ValueError):
        review(s, actor="someone@example.test")


@pytest.mark.parametrize("decision", ["reject", "request-changes"])
def test_review_never_sends_or_closes_even_when_notice_is_still_pending(setup, decision):
    s = setup
    run(s)
    decided = review(s, decision=decision)
    assert decided["status"] == "human-reviewed-" + decision
    assert decided["followUp"]["notification"]["status"] == "pending"
    assert decided["case"]["operatorResolution"] == "not-recorded"
    assert not s.sender.calls and s.paused["value"] is True
    # The notice says assessment-ready, not approval; no decision gates its delivery.
    assert decided["capabilities"]["canNotify"] is True


@pytest.mark.parametrize("status", ["unknown", "failed", "exception"])
def test_one_reserved_uncertain_send_is_held_never_retried(setup, status):
    s = setup
    run(s)
    if status == "exception":
        s.sender.hook = lambda: (_ for _ in ()).throw(TimeoutError("Fixture send outcome unknown"))
    else:
        s.sender.receipt.update(status=status, serviceStatus="unknown" if status == "unknown" else "Failed")
    with pytest.raises(followup.FollowupUnavailable):
        notify(s)
    with pytest.raises(followup.FollowupConflict):
        notify(s)
    assert len(s.sender.calls) == 1
    notice = s.runtime.snapshot()["followUp"]["notification"]
    assert notice["held"] is True and notice["attempts"] == 1
    assert notice["recipientDeliveryConfirmed"] is False


def test_concurrent_runs_reserve_once_before_any_model_call(setup):
    s = setup
    started, release = Event(), Event()
    view = s.runtime.snapshot()
    def hook(_):
        started.set()
        assert release.wait(10)
    s.controls["hook"] = hook
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(s.runtime.run, view["workflowRevision"], view["sourceSha256"])
        try:
            assert started.wait(10)
            with pytest.raises(followup.FollowupConflict):
                s.runtime.run(view["workflowRevision"], view["sourceSha256"])
            state = s.store.read_existing(UTILITY)
            assert state["followUps"][s.follow_id]["stages"]["historical"]["status"] == "running"
            assert state["assessmentDays"][NOW.date().isoformat()] == 3
        finally:
            release.set()
        assert first.result()["status"] == "awaiting-human-review"
    assert len(s.calls) == 5


def test_concurrent_notices_reserve_exactly_once_before_send(setup):
    s = setup
    ready = run(s)
    started, release = Event(), Event()
    def hook():
        started.set()
        assert release.wait(10)
    s.sender.hook = hook
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(notify, s, ready)
        try:
            assert started.wait(10)
            with pytest.raises(followup.FollowupConflict):
                notify(s, ready)
            assert s.store.read_existing(UTILITY)["notifications"][s.runtime.message_id]["status"] == "sending"
        finally:
            release.set()
        assert first.result()["followUp"]["notification"]["status"] == "submitted"
    assert len(s.sender.calls) == 1


def test_budget_or_capacity_failure_never_invokes_or_evicts_history(setup, monkeypatch):
    s = setup
    s.store.mutate(UTILITY, lambda d: d["assessmentDays"].update({NOW.date().isoformat(): 128}))
    with pytest.raises(followup.FollowupUnavailable, match="budget"):
        run(s)
    assert not s.calls
    assert not s.runtime.snapshot()["followUp"]["stages"]
    original = s.store.read_existing(UTILITY)
    monkeypatch.setattr("target.monitoring_state.MAX_BYTES", 1)
    with pytest.raises(WorkflowCapacity):
        s.store.mutate(UTILITY, lambda d: d["followUps"][s.follow_id].update(error="fixture"))
    monkeypatch.undo()
    assert s.store.read_existing(UTILITY) == original


def test_interrupted_reservation_is_visible_as_unknown_and_not_resumable(setup):
    s = setup
    s.store.mutate(UTILITY, lambda d: d["followUps"][s.follow_id].update(
        status="running", reservation=str(uuid.uuid4()), leaseUntil=(NOW - timedelta(seconds=1)).isoformat()))
    assert s.runtime.snapshot()["status"] == "held-unknown"
    with pytest.raises(followup.FollowupConflict):
        run(s)
    assert not s.calls


def client_for(s):
    assignments = {
        ACTOR: {UTILITY: ["view", "edit"]}, APPROVER: {UTILITY: ["view", "approve"]},
        VIEWER: {UTILITY: ["view"]}}
    app = create_admin_app(settings(), None, assignments,
        reader=SimpleNamespace(identity=lambda token, **_: token), monitoring_followup=s.runtime)
    return app.test_client()


def request_api(client, s, action=None, body=None, actor=ACTOR, **kwargs):
    path = f"/api/configuration/utilities/{UTILITY}/monitoring-followup/{s.case_id}"
    if action:
        path += "/" + action
    return client.open(path, method="POST" if action else "GET", base_url=settings().origin,
        headers={"Authorization": "Bearer " + actor, "Origin": settings().origin},
        **({"json": body} if action else {}), **kwargs)


def test_administration_http_contract_and_actual_scoped_reviewer_identity(setup):
    s = setup
    client = client_for(s)
    assert client.get("/admin-config", base_url=settings().origin).json["monitoringFollowupEnabled"] is True
    view = request_api(client, s, actor=VIEWER)
    assert view.status_code == 200 and view.json["capabilities"]["canRun"]
    body = {"expectedRevision": view.json["workflowRevision"], "sourceSha256": view.json["sourceSha256"]}
    assert request_api(client, s, "run", body, actor=VIEWER).status_code == 403
    assert request_api(client, s, "run", {**body, "caseId": s.case_id}).status_code == 400
    ready = request_api(client, s, "run", body)
    assert ready.status_code == 200
    payload = {"expectedRevision": ready.json["workflowRevision"], "sourceSha256": ready.json["sourceSha256"],
               "findingsSha256": ready.json["followUp"]["findingsSha256"],
               "decision": "approve", "contentReviewed": True, "note": "Fixture actual reviewer."}
    assert request_api(client, s, "review", payload).status_code == 403
    assert request_api(client, s, "review", {**payload, "actor": ACTOR}, actor=APPROVER).status_code == 400
    assert request_api(client, s, "review", {**payload, "contentReviewed": 1}, actor=APPROVER).status_code == 400
    reviewed = request_api(client, s, "review", payload, actor=APPROVER)
    assert reviewed.status_code == 200 and reviewed.json["followUp"]["review"]["actorId"] == APPROVER
    assert not s.sender.calls


def test_api_wrong_scope_stale_revision_and_unavailable_are_explicit_errors(setup):
    s = setup
    client = client_for(s)
    path = f"/api/configuration/utilities/{UTILITY}/monitoring-followup/{uuid.uuid4()}"
    assert client.get(path, base_url=settings().origin, headers={"Authorization": "Bearer " + ACTOR}).status_code == 403
    view = request_api(client, s).json
    body = {"expectedRevision": view["workflowRevision"] - 1, "sourceSha256": view["sourceSha256"]}
    assert request_api(client, s, "run", body).status_code == 409
    s.paused["value"] = False
    body["expectedRevision"] = view["workflowRevision"]
    response = request_api(client, s, "run", body)
    assert response.status_code == 503 and "paused" in response.json["error"]
    assert not s.calls


def test_original_consumer_never_claims_assessment_ready_notice(setup):
    s = setup
    run(s)
    worker = MonitoringWorkflow(s.store, None, None, utility=UTILITY, configuration_version=3,
                                recipient=followup.RECIPIENT, clock=lambda: NOW)
    assert worker.deliver(SimpleNamespace(send=lambda _: pytest.fail("Must not send follow-up as initial")))["status"] == "idle"
    assert worker.poll(SimpleNamespace(status=lambda _: pytest.fail("Must not poll follow-up as initial")))["status"] == "idle"


def test_dedicated_email_is_bound_to_step10_not_human_approval_and_never_claims_delivery(setup, monkeypatch):
    s = setup
    ready = run(s)
    client, calls = email_sender(monkeypatch, state="Succeeded")
    s.runtime.sender = client
    notice = notify(s)["followUp"]["notification"]
    assert notice["status"] == "submitted" and notice["recipientDeliveryConfirmed"] is False
    body = next(item[2] for item in calls if isinstance(item, tuple))
    assert body["content"]["subject"] == "Target POC: assessment ready - human review required"
    content = body["content"]["plainText"]
    assert "saved step-10" in content and "step-11 HUMAN REVIEW" in content
    assert "historical" in content.lower() and "not human approval" in content
    assert body["recipients"] == {"to": [{"address": followup.RECIPIENT}]}
    assert ready["followUp"]["findingsSha256"] in content
    assert s.runtime.snapshot()["followUp"]["review"] is None


def plant_tool(s):
    _, case, _, joined, binding, digest = s.runtime._source()
    packet = s.runtime._history(case, binding, digest, joined, NOW)
    return PlantIQTool(s.iq_reader, joined, packet, lambda: None, lambda: "call_fixture_plant"), packet


@pytest.mark.parametrize("damage", ["utility", "caseId", "assetIds", "endpoint", "family", "window"])
def test_plant_iq_adapter_rejects_source_selected_scope_and_unbounded_windows_before_backend(setup, damage):
    s = setup
    tool, packet = plant_tool(s)
    values = {"sourceFamilies": ["process"], "windowStart": packet["windows"]["before"][0],
              "windowEnd": packet["windows"]["after"][1]}
    if damage in ("utility", "caseId", "assetIds", "endpoint"):
        values[damage] = "untrusted"
    elif damage == "family":
        values["sourceFamilies"] = ["sentinel"]
    else:
        values["windowEnd"] = NOW.isoformat()
    count = len(s.evidence.calls)
    with pytest.raises(ValueError):
        tool.read(json.dumps(values))
    assert len(s.evidence.calls) == count and tool.calls == 0


def test_plant_iq_adapter_enforces_two_actual_reads_and_retains_exact_trace(setup):
    s = setup
    tool, packet = plant_tool(s)
    values = {"sourceFamilies": ["process"], "windowStart": packet["windows"]["before"][0],
              "windowEnd": packet["windows"]["after"][1]}
    output = json.loads(tool.read(json.dumps(values)))
    tool.read(json.dumps({**values, "sourceFamilies": ["audit", "health"]}))
    with pytest.raises(ValueError, match="budget"):
        tool.read(json.dumps(values))
    assert tool.calls == 2 and len(tool.trace) == 2
    assert tool.trace[0]["callId"] == "call_fixture_plant"
    assert tool.trace[0]["result"]["readId"] == output["readId"]
    assert tool.trace[0]["resultSha256"] == configuration_digest(output)
    assert output["configuration"]["version"] == 3 and output["workspaceId"] == WORKSPACE
    assert output["request"]["assetIds"] == ["tank-01"]


@pytest.mark.parametrize("damage", ["unauthorized", "unavailable", "context", "hash", "oversized"])
def test_plant_iq_auth_context_or_invalid_data_never_becomes_usable_model_input(setup, damage):
    s = setup
    tool, packet = plant_tool(s)
    original = s.iq_reader.read
    def corrupted(*args):
        body = original(*args)
        if damage in ("unauthorized", "unavailable"):
            body["coverage"][0]["status"] = damage
        elif damage == "context":
            body["context"]["approvalVerified"] = False
        elif damage == "oversized":
            body["knowledge"].append({"content": "x" * 64_000})
        body["contentSha256"] = configuration_digest({key: value for key, value in body.items() if key != "contentSha256"})
        if damage == "hash":
            body["contentSha256"] = "f" * 64
        return body
    s.iq_reader.read = corrupted
    with pytest.raises(ValueError):
        tool.read(json.dumps({"sourceFamilies": ["process"], "windowStart": packet["windows"]["before"][0],
                              "windowEnd": packet["windows"]["after"][1]}))
    assert tool.trace[0]["status"] == "held-unknown" and tool.trace[0]["result"] is None


@pytest.mark.parametrize("damage", ["no-read", "unknown-tool", "third-read"])
def test_real_plant_exchange_requires_iq_and_never_runs_arbitrary_or_extra_tools(setup, damage):
    s = setup
    model = s.models["historical"]
    invoke = model._fixture_invoke
    def damaged(payload):
        body = json.loads(payload)
        result = invoke(payload)
        if damage == "no-read":
            return {"id": "resp_fixture_no_read", "status": "completed", "output": [{
                "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "{}"}]}]}
        if damage == "unknown-tool" and result["output"][0]["type"] == "function_call":
            result["output"][0]["name"] = "operate_equipment"
        if damage == "third-read":
            packet = json.loads(body["input"][0]["content"])
            count = len([item for item in body["input"] if item.get("type") == "function_call_output"])
            return {"id": f"resp_fixture_third_read_{count}", "status": "completed", "output": [{
                "type": "function_call", "name": "utility_iq_read", "call_id": f"call_fixture_{count}",
                "arguments": json.dumps({"sourceFamilies": ["process"],
                    "windowStart": packet["windows"]["before"][0], "windowEnd": packet["windows"]["after"][1]})}]}
        return result
    model._fixture_invoke = damaged
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    record = s.runtime.snapshot()["followUp"]["stages"]["historical"]
    assert record["status"] == "held-unknown"
    assert len(record["modelCallTrace"]) <= 3 and len(record["toolTrace"]) <= 2
    assert record["agentInvoked"] is True and "draft" not in s.runtime.snapshot()["followUp"]
    assert len(record["toolTrace"]) == (2 if damage == "third-read" else 0)


def test_gap_case_cannot_be_promoted_to_positive_plant_verdict_after_real_iq_read(setup):
    s = setup
    model = s.models["historical"]
    invoke = model._fixture_invoke
    def invalid(payload):
        result = invoke(payload)
        if result["output"][0]["type"] == "message":
            content = result["output"][0]["content"][0]
            candidate = json.loads(content["text"])
            candidate["outcome"] = "observed-operational-anomaly"
            content["text"] = json.dumps(candidate)
        return result
    model._fixture_invoke = invalid
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    record = s.runtime.snapshot()["followUp"]["stages"]["historical"]
    assert record["status"] == "held-unknown" and record["result"] is None
    assert len(record["toolTrace"]) == 1 and len(record["modelCallTrace"]) == 2


def test_operational_coach_mode_does_not_relax_legacy_coach_gaps_or_claim_procedures(setup):
    s = setup
    ready = run(s)
    coach_packet = next(packet for key, packet in s.calls if key == "operatorCoach")
    assert coach_packet["guidanceScope"] == COACH_SCOPE
    assert coach_packet["assessment"]["gaps"]
    legacy = OperatorCoachAssessor(s.configured["agentEndpoint"], None, agent_version="2", workspace=WORKSPACE)
    with pytest.raises(ValueError):
        legacy.prepare(coach_packet)
    without_scope = deepcopy(coach_packet)
    del without_scope["guidanceScope"]
    with pytest.raises(ValueError):
        legacy.prepare(without_scope)
    result = ready["followUp"]["stages"]["operatorCoach"]["result"]
    assert result["outcome"] == "not-applicable" and result["checklist"] == []
    assert result["guidanceScope"] == COACH_SCOPE


def test_missing_approved_procedures_is_an_explicit_blocker_not_fake_coach_execution(setup):
    s = setup
    s.context.knowledge = None
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    held = s.runtime.snapshot()
    record = held["followUp"]["stages"]["operatorCoach"]
    assert record["status"] == "unavailable" and record["agentInvoked"] is False
    assert record["skipped"] is True and "result" not in record
    assert all(key == "historical" for key, _ in s.calls)
    assert "draft" not in held["followUp"] and len(s.store.read_existing(UTILITY)["notifications"]) == 1


def test_changed_source_during_send_is_held_even_if_provider_succeeded(setup):
    s = setup
    run(s)
    s.sender.hook = lambda: s.evidence.records["health"].clear()
    with pytest.raises(followup.FollowupUnavailable):
        notify(s)
    notice = s.runtime.snapshot()["followUp"]["notification"]
    assert notice["status"] == "unknown" and notice["serviceStatus"] == "Succeeded"
    assert notice["held"] is True and notice["recipientDeliveryConfirmed"] is False
    with pytest.raises(followup.FollowupConflict):
        notify(s)
    assert len(s.sender.calls) == 1


def test_tampered_assessment_ready_text_is_not_sent_even_with_valid_draft_hash(setup):
    s = setup
    run(s)
    s.store.mutate(UTILITY, lambda d: d["notifications"][s.runtime.message_id].update(historicalSummary="Tampered text"))
    with pytest.raises(followup.FollowupConflict):
        notify(s)
    assert not s.sender.calls


def test_factory_rejects_foreign_endpoints_without_accessing_services(setup):
    s = setup
    for changed in (
            {"agentEndpoint": "https://foreign.services.ai.azure.com/api/projects/target-monitoring"},
            {"emailEndpoint": "https://foreign.communication.azure.com"},
            {"senderAddress": "other@example.test"}):
        with pytest.raises(ValueError):
            followup.create_followup({**s.configured, **changed}, "https://cosmos-target-fixture.documents.azure.com",
                None, s.context, s.evidence, paused=lambda: True, iq_reader=s.iq_reader)


def test_current_retrieval_timestamps_are_not_backdated_or_mistaken_for_source_changes(setup):
    s = setup
    def advance(_):
        s.clock["now"] += timedelta(seconds=1)
    s.controls["hook"] = advance
    ready = run(s)
    assert ready["status"] == "awaiting-human-review"
    reads = {utc(call[4]) for call in s.evidence.calls}
    assert NOW in reads and max(reads) == s.clock["now"] and len(reads) > 1
    original_retrieval = ready["followUp"]["evidencePacket"]["retrievedAt"]
    s.clock["now"] += timedelta(minutes=1)
    assert review(s)["followUp"]["evidencePacket"]["retrievedAt"] == original_retrieval
    assert max(utc(call[4]) for call in s.evidence.calls) == s.clock["now"]


def test_from_environment_wires_opt_in_admin_flag_and_scoped_agents_without_starting_or_connecting(monkeypatch):
    import socket
    import sys
    import verify_evidence_image
    from target.evidence_api import from_environment, settings_from_environment

    commands = []
    monkeypatch.setattr(sys, "argv", ["verify", "--image", "fixture"])
    monkeypatch.setattr(verify_evidence_image.subprocess, "run",
                        lambda command, **kwargs: commands.append(command))
    verify_evidence_image.main()
    for index, value in enumerate(commands[0]):
        if value == "--env":
            key, value = commands[0][index + 1].split("=", 1)
            monkeypatch.setenv(key, value)
    runtime = json.loads(os.environ["EVIDENCE_MONITORING_RUNTIME"])
    configured = configuration(**{key: runtime[key] for key in (
        "agentEndpoint", "emailEndpoint", "senderAddress", "recipient")})
    monkeypatch.setenv("EVIDENCE_MONITORING_FOLLOWUP", json.dumps(configured))
    def forbidden(*args, **kwargs):
        raise AssertionError("Opt-in manual continuation startup/admin metadata must not connect")
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    app = from_environment()
    service = app.config["MONITORING_FOLLOWUP"]
    assert isinstance(service.models["historical"], followup.PlantAssessmentAssessor)
    assert service.models["historical"].iq_reader is app.config["IQ_READ_PROVIDER"]
    assert service.models["operatorCoach"].agent_version == configured["coachAgentVersion"]
    assert service.paused() is True and not hasattr(service, "start")
    app.config["MONITORING_RUNTIME"].start()
    assert app.config["MONITORING_RUNTIME"].thread is None
    client = app.test_client()
    response = client.get("/administration/admin-config", base_url=settings_from_environment().origin,
                          headers={"X-Forwarded-Proto": "https"})
    assert response.status_code == 200 and response.json["monitoringFollowupEnabled"] is True
    bad = {**configured, "agentEndpoint": "https://ai-swutgt-foreign.services.ai.azure.com/api/projects/target-monitoring"}
    monkeypatch.setenv("EVIDENCE_MONITORING_FOLLOWUP", json.dumps(bad))
    with pytest.raises(ValueError, match="same owned"):
        from_environment()


def test_missing_service_response_id_is_unknown_not_invented_and_never_retried(setup):
    s = setup
    model = s.models["responseCoordinator"]
    invoke = model._fixture_invoke
    def without_id(payload):
        response = invoke(payload)
        del response["id"]
        return response
    model._fixture_invoke = without_id
    with pytest.raises(followup.FollowupUnavailable, match="response ID"):
        run(s)
    record = s.runtime.read()["followUp"]["stages"]["responseCoordinator"]
    assert record["status"] == "held-unknown" and record["responseIds"] == []
    assert record["modelCallTrace"][0]["responseId"] is None
    assert record["agentInvoked"] is True and "draft" not in s.runtime.read()["followUp"]


@pytest.mark.parametrize("family", PLANT_SOURCE_FAMILIES)
def test_plant_adapter_accepts_each_existing_historical_family_with_reviewed_scope(setup, family):
    s = setup
    tool, packet = plant_tool(s)
    result = json.loads(tool.read(json.dumps({
        "sourceFamilies": [family], "windowStart": packet["activityStart"], "windowEnd": packet["activityEnd"]})))
    assert result["request"]["sourceFamilies"] == [family]
    assert result["request"]["assetIds"] == ["tank-01"]
    assert result["request"]["configurationVersion"] == 3
    assert result["utilityId"] == UTILITY and result["workspaceId"] == WORKSPACE
    assert result["context"]["approvalVerified"] is True
    assert tool.trace[0]["status"] == "completed"


def test_actual_orchestration_accepts_real_plant_manifest_tool_flow_without_schema_mismatch(setup):
    s = setup
    manifest = json.loads((Path(__file__).resolve().parents[1]
                           / "config" / "plant-assessment-agent.json").read_text(encoding="utf-8"))
    definition = manifest["definition"]
    tool_schema = definition["tools"][0]
    parameters = tool_schema["parameters"]
    assert manifest["name"] == "target-plant-assessment"
    assert tool_schema["name"] == "utility_iq_read" and tool_schema["strict"] is True
    assert parameters["additionalProperties"] is False
    assert set(parameters["required"]) == {"sourceFamilies", "windowStart", "windowEnd"}
    assert set(parameters["properties"]["sourceFamilies"]["items"]["enum"]) == set(PLANT_SOURCE_FAMILIES)
    assert "subwindows" in definition["instructions"] and "sourceConcern" in definition["instructions"]
    model = s.models["historical"]
    original_invoke, requests = model._fixture_invoke, []
    selections = [["windows", "linux"], ["process", "audit", "health", "firewall", "vpn"]]

    def invoke(payload):
        body = json.loads(payload)
        requests.append(deepcopy(body))
        packet = json.loads(body["input"][0]["content"])
        assert packet["sourceConcern"] == packet["concern"]
        assert packet["sourceConcern"]["id"] == s.case_id
        assert body["agent_reference"] == {
            "type": "agent_reference", "name": manifest["name"], "version": "1"}
        assert body["store"] is False and body["parallel_tool_calls"] is False
        assert "tools" not in body
        state = s.store.read_existing(UTILITY)["followUps"][s.follow_id]
        assert state["status"] == "running" and state["stages"]["historical"]["reservedModelCalls"] == 3
        count = len([item for item in body["input"] if item.get("type") == "function_call_output"])
        if count == 2:
            return original_invoke(payload)
        arguments = {
            "sourceFamilies": selections[count],
            "windowStart": packet["activityStart"] if count == 0 else packet["windows"]["before"][0],
            "windowEnd": packet["activityEnd"] if count == 0 else packet["windows"]["after"][1],
        }
        assert set(arguments) == set(parameters["required"])
        assert set(arguments["sourceFamilies"]) <= set(parameters["properties"]["sourceFamilies"]["items"]["enum"])
        return {"id": f"resp_fixture_manifest_{count}", "status": "completed", "output": [{
            "type": "function_call", "name": tool_schema["name"], "call_id": f"call_fixture_manifest_{count}",
            "arguments": json.dumps(arguments)}]}

    model._fixture_invoke = invoke
    ready = run(s)
    stage = ready["followUp"]["stages"]["historical"]
    assert ready["status"] == "awaiting-human-review"
    assert stage["actualModelCalls"] == 3 and len(stage["toolTrace"]) == 2
    assert stage["result"]["outcome"] == "insufficient-evidence"
    assert stage["iqPartial"] is True
    assert all(record["agentInvoked"] is True and record["status"] == "completed"
               for record in ready["followUp"]["stages"].values())
    assert requests[0]["tool_choice"] == {"type": "function", "name": tool_schema["name"]}
    assert requests[2]["tool_choice"] == "none"
    for index, trace in enumerate(stage["toolTrace"]):
        assert trace["callId"] == f"call_fixture_manifest_{index}"
        package = trace["result"]
        assert package["request"]["sourceFamilies"] == sorted(selections[index])
        assert set(package["evidence"]) == set(selections[index])
        assert package["request"]["assetIds"] == ["tank-01"]
        assert package["context"]["approvalVerified"] is True
        echoed = requests[index + 1]["input"][-1]
        assert echoed["type"] == "function_call_output" and echoed["call_id"] == trace["callId"]
        assert json.loads(echoed["output"]) == package
    assert len(s.store.read_existing(UTILITY)["notifications"]) == 2 and not s.sender.calls


def test_real_monitoring_writer_citations_admit_without_migration_and_match_checked_history(setup, monkeypatch):
    s = setup
    s.context_control["rows"] = [[
        item["eventId"], item["observedAt"], item["ingestedAt"], "plant", "process",
        json.dumps(item["payload"]), ""] for item in s.evidence.records["process"]]
    joined = s.context.read(UTILITY, 3)
    request, policy = joined["evaluation"], joined["configuration"]["configuration"]
    for reading in request["observations"]:
        # Both encodings occur in the observed legacy contract; they denote the same UTC instant.
        reading["observedAt"] = reading["observedAt"].replace("+00:00", "Z")
        assert set(reading["provenance"]) == {"workspaceId", "table", "recordId"}
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY])
    worker = MonitoringWorkflow(store, s.context, None, utility=UTILITY, configuration_version=3,
                                recipient=followup.RECIPIENT, clock=lambda: NOW)
    assessment = {"outcome": "potential-concern", "severity": "medium",
                  "summary": "Fixture low-chlorine concern from the real Monitoring writer.",
                  "evidenceIds": [item["id"] for item in request["observations"]]}
    store.mutate(UTILITY, lambda d: worker._apply_result(d, assessment, request, policy, NOW))
    # Pure fixture submission represents the already-sent initial outbox; no ACS/network transport.
    initial = worker.deliver(SimpleNamespace(send=lambda _: {
        "status": "submitted", "operationId": "00000000-0000-4000-8000-000000000001"}))
    assert initial["status"] == "submitted"
    s.runtime.store = s.store = store
    before = store.read_existing(UTILITY)
    case = before["cases"][s.case_id]
    assert case["references"][0]["observedAt"].endswith("Z") and case["firstObservedAt"].endswith("+00:00")
    assert all("service" not in item["provenance"] for item in case["references"])
    assert before["followUps"] == {s.follow_id: {
        "id": s.follow_id, "concernId": s.case_id, "utilityId": UTILITY,
        "status": "pending-mon07", "createdAt": NOW.isoformat()}}
    projection = s.runtime.read()
    assert projection["capabilities"]["canRun"] is True
    ready = run(s)
    assert ready["status"] == "awaiting-human-review"
    assert "original-concern-observation-not-in-checked-history" not in ready["followUp"]["evidencePacket"]["gaps"]
    assert ready["followUp"]["stages"]["historical"]["result"]["outcome"] == "insufficient-evidence"
    client, calls = email_sender(monkeypatch, state="Succeeded")
    s.runtime.sender = client
    notice = notify(s)["followUp"]["notification"]
    assert notice["status"] == "submitted" and notice["recipientDeliveryConfirmed"] is False
    assert len([item for item in calls if isinstance(item, tuple)]) == 1
    after = store.read_existing(UTILITY)
    assert set(after["followUps"]) == {s.follow_id}
    assert after["followUps"][s.follow_id]["id"] == before["followUps"][s.follow_id]["id"]
    assert after["cases"] == before["cases"]
    assert after["notifications"][s.initial_id] == before["notifications"][s.initial_id]


@pytest.mark.parametrize("changes", [
    {"service": "OtherService"}, {"workspaceId": "00000000-0000-4000-8000-000000000001"},
    {"table": "Event"},
])
def test_real_monitoring_reference_contract_does_not_admit_extra_service_or_foreign_sources(setup, changes):
    s = setup
    document = s.store.read_existing(UTILITY)
    document["cases"][s.case_id]["references"][0]["provenance"].update(changes)
    with pytest.raises(followup.FollowupUnavailable):
        s.runtime._selected(document)
    assert not s.calls and not s.sender.calls


@pytest.mark.parametrize("polls", [1, 3])
def test_point_event_queries_real_history_at_actual_case_time_and_98_minute_run_delta(setup, polls):
    s = setup
    activity = utc("2026-12-16T23:31:06.267205Z")
    retrieved = utc("2026-12-17T01:08:32.663710Z")
    s.clock["now"] = retrieved
    s.iq_reader.clock = lambda: s.clock["now"]
    s.evidence.records = {family: [] for family in s.evidence.records}
    for offset in range(-(polls - 1) * 10, 1, 10):
        observed = activity + timedelta(seconds=offset)
        ingested = observed + timedelta(seconds=1)
        row = process_row(observed, ingested)
        payload = json.loads(row[5])
        payload["ClResidual"] = 0.1
        row[5] = json.dumps(payload)
        s.evidence.records["process"].append(normalize(row, WORKSPACE, retrieved))
        s.evidence.records["health"].append(normalize([
            str(uuid.uuid4()), observed.isoformat(), ingested.isoformat(), "hmi", "hmi-health",
            json.dumps({"auditCursor": 100}), ""], WORKSPACE, retrieved))
    trigger = s.evidence.records["process"][-1]
    def point_case(document):
        document["cases"][s.case_id].update(
            firstObservedAt=activity.isoformat(), lastObservedAt=activity.isoformat(), references=[{
                "id": "reading-" + trigger["eventId"], "assetId": "tank-01", "tag": "ClResidual",
                "observedAt": trigger["observedAt"].replace("+00:00", "Z"),
                "provenance": {key: trigger["provenance"][key]
                               for key in ("workspaceId", "table", "recordId")}}])
    s.store.mutate(UTILITY, point_case)
    original = s.store.read_existing(UTILITY)
    ready = run(s)
    packet = ready["followUp"]["evidencePacket"]
    assert 97 < (retrieved - activity).total_seconds() / 60 < 99
    assert packet["activityStart"] == packet["activityEnd"] == activity.isoformat()
    assert packet["windows"]["before"] == [
        "2026-12-16T23:26:06.267205+00:00", activity.isoformat()]
    assert packet["windows"]["during"] == [activity.isoformat(), activity.isoformat()]
    assert packet["windows"]["after"] == [
        activity.isoformat(), "2026-12-16T23:36:06.267205+00:00"]
    assert len(packet["observations"]) == polls and len(packet["coverage"]) == 7
    assert "historical-window-not-yet-available-or-outside-lookback" not in packet["gaps"]
    assert "original-concern-observation-not-in-checked-history" not in packet["gaps"]
    assert packet["gaps"] and "hmi-action-audit-continuity-unverified" in packet["gaps"]
    process = next(item for item in packet["coverage"] if item["family"] == "process")
    assert process["during"]["complete"] is False
    assert process["during"]["bracketingEventIds"] == []
    assert process["during"]["inPhaseSampleCount"] == 1
    stage = ready["followUp"]["stages"]["historical"]
    assert stage["result"]["outcome"] == "insufficient-evidence"
    assert stage["actualModelCalls"] == 2 and len(stage["toolTrace"]) == 1
    assert set(stage["result"]["evidenceIds"]) <= {
        item["eventId"] for item in s.evidence.records["process"]}
    assert len(stage["toolTrace"][0]["result"]["evidence"]["process"]) == polls
    for outcome in ("observed-operational-anomaly", "no-impact-observed-in-available-evidence"):
        with pytest.raises(ValueError, match="Incomplete history"):
            validate_historical_result({**stage["result"], "outcome": outcome}, packet)
    assert s.store.read_existing(UTILITY)["cases"] == original["cases"]
    assert not s.sender.calls


def test_complete_point_event_requires_distinct_real_brackets_and_all_existing_positive_gates(setup):
    s = setup
    complete_history(s)
    first, last = s.center - timedelta(minutes=5), s.center + timedelta(minutes=5)
    for family in s.evidence.records:
        s.evidence.records[family] = [
            item for item in s.evidence.records[family] if first <= utc(item["observedAt"]) <= last]
    trigger = next(item for item in s.evidence.records["process"] if utc(item["observedAt"]) == s.center)
    def point_case(document):
        case = document["cases"][s.case_id]
        case.update(firstObservedAt=s.center.isoformat(), lastObservedAt=s.center.isoformat(),
                    references=[item for item in case["references"]
                                if item["provenance"]["recordId"] == trigger["eventId"]])
    s.store.mutate(UTILITY, point_case)
    ready = run(s)
    packet, stage = ready["followUp"]["evidencePacket"], ready["followUp"]["stages"]["historical"]
    assert packet["gaps"] == [] and stage["result"]["outcome"] == "observed-operational-anomaly"
    for family in ("process", "health"):
        coverage = next(item for item in packet["coverage"] if item["family"] == family)
        brackets = coverage["during"]["bracketingEventIds"]
        assert coverage["during"]["complete"] is True and len(set(brackets)) == 2
        records = {item["eventId"]: item for item in s.evidence.records[family]}
        assert utc(records[brackets[0]]["observedAt"]) < s.center < utc(records[brackets[1]]["observedAt"])
    candidate = {**stage["result"], "evidenceIds": [
        item for item in stage["result"]["evidenceIds"] if item != trigger["eventId"]]}
    with pytest.raises(ValueError, match="before/during/after"):
        validate_historical_result(candidate, packet)


def test_zero_duration_monitoring_support_does_not_change_native_report_admission(setup):
    s = setup
    _, _, _, joined, binding, _ = s.runtime._source()
    handoff = {
        "caseId": s.case_id, "reportVersion": 1, "handoff": {"packetSha256": "a" * 64},
        "packet": {"binding": binding, "assetIds": ["tank-01"],
                   "activityStart": s.center.isoformat(), "activityEnd": s.center.isoformat()}}
    count = len(s.evidence.calls)
    packet = historical_packet(handoff, joined, s.evidence, NOW)
    assert packet["gaps"] == ["historical-window-not-yet-available-or-outside-lookback"]
    assert not packet["coverage"] and len(s.evidence.calls) == count


def test_held_plant_response_is_not_replayed_or_repaired_by_reading_fixed_code(setup):
    s = setup
    s.controls["invalid"] = "historical"
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    retained = s.store.read_existing(UTILITY)
    record = retained["followUps"][s.follow_id]["stages"]["historical"]
    assert len(record["modelCallTrace"]) == 2 and len(record["toolTrace"]) == 1
    assert record["result"] is None
    del s.controls["invalid"]
    count = len(s.calls)
    assert s.runtime.read()["status"] == "held-unknown"
    with pytest.raises(followup.FollowupConflict):
        run(s)
    with pytest.raises(followup.FollowupConflict):
        held = s.runtime.read()
        s.runtime.notify(held["workflowRevision"], held["sourceSha256"], "a" * 64)
    assert s.store.read_existing(UTILITY) == retained
    assert len(s.calls) == count and not s.sender.calls


def known_rejected_fixture(s, monkeypatch):
    s.controls["invalid"] = "historical"
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    del s.controls["invalid"]
    # The original production attempt predates rejected-output retention.
    s.store.mutate(UTILITY, lambda d: d["followUps"][s.follow_id]["stages"]["historical"].pop(
        "untrustedRejectedResponse"))
    s.clock["now"] += timedelta(minutes=16)
    s.iq_reader.clock = lambda: s.clock["now"]
    for family in ("process", "audit", "health"):
        s.evidence.records[family] = [
            normalize([item["eventId"], item["observedAt"], item["ingestedAt"],
                       "plant" if family == "process" else "hmi", item["kind"],
                       json.dumps(item["payload"]), ""], WORKSPACE, s.clock["now"])
            for item in s.evidence.records[family]]
    original = deepcopy(s.store.read_existing(UTILITY)["followUps"][s.follow_id])
    monkeypatch.setattr(followup, "KNOWN_REJECTED_ATTEMPT_SHA256", configuration_digest(original))
    monkeypatch.setattr(followup, "KNOWN_REJECTED_TRANSCRIPT_SHA256", configuration_digest(original))
    return original


def authorize_recovery(s, view=None, **changes):
    view = view or s.runtime.read()
    return s.runtime.authorize_recovery(**{
        "revision": view["workflowRevision"], "source_hash": view["sourceSha256"],
        "attempt_hash": view["followUpSha256"],
        "authorization_reference": "Fixture parent task message explicitly authorizing one fresh attempt",
        "reason": "Fixture known point-event history defect fixed; rejected final output unavailable.",
        **changes})


def test_authorized_single_recovery_preserves_original_attempt_budget_and_human_review_gate(setup, monkeypatch):
    s = setup
    original = known_rejected_fixture(s, monkeypatch)
    before = s.store.read_existing(UTILITY)
    view = s.runtime.read()
    assert view["followUpSha256"] == configuration_digest(original)
    count = len(s.calls)
    authorized = authorize_recovery(s, view)
    assert authorized["status"] == "recovery-authorized" and authorized["capabilities"]["canRun"]
    assert not authorized["capabilities"]["canNotify"] and not authorized["capabilities"]["canReview"]
    archive = authorized["followUp"]["recovery"]
    assert archive["originalAttempt"] == original
    assert archive["originalAttemptSha256"] == configuration_digest(original)
    assert "untrustedRejectedResponse" not in archive["originalAttempt"]["stages"]["historical"]
    audit = archive["authorization"]
    assert audit["kind"] == "explicit-task-request" and audit["requestText"] == followup.RECOVERY_REQUEST
    assert audit["actorId"] is None and audit["humanFindingsApproval"] is False
    assert audit["sourceWorkflowRevision"] == before["revision"]
    assert audit["sourceSha256"] == view["sourceSha256"] and audit["reason"]
    after_authorization = s.store.read_existing(UTILITY)
    for key in before.keys() - {"revision", "followUps"}:
        assert after_authorization[key] == before[key]
    assert len(s.calls) == count and not s.sender.calls
    ready = run(s)
    assert ready["status"] == "awaiting-human-review"
    assert ready["followUp"]["review"] is None and ready["followUp"]["draft"]["reviewRequired"] is True
    assert ready["followUp"]["recovery"] == archive
    assert ready["followUp"]["recoveryExecution"]["reservation"] != original["reservation"]
    assert all(ready["followUp"]["stages"][key]["agentInvoked"] is True for key in followup.STAGES)
    assert [kind for kind, _ in s.calls[count:]] == [
        "historical", "historical", "operatorCoach", "responseCoordinator", "exposureAssessment"]
    assert sum(s.store.read_existing(UTILITY)["assessmentDays"].values()) == (
        sum(before["assessmentDays"].values()) + 6)
    assert not s.sender.calls
    with pytest.raises(followup.FollowupConflict):
        authorize_recovery(s)
    sent = notify(s)
    assert sent["followUp"]["review"] is None and sent["status"] == "awaiting-human-review"
    assert len(s.sender.calls) == 1 and s.sender.calls[0]["messageId"] != s.initial_id
    decided = review(s)
    assert decided["followUp"]["recovery"] == archive
    for key in ("cases", "tasks", "scheduler"):
        assert s.store.read_existing(UTILITY)[key] == before[key]
    assert s.store.read_existing(UTILITY)["notifications"][s.initial_id] == before["notifications"][s.initial_id]


@pytest.mark.parametrize("damage", [
    "attempt-hash", "revision", "source", "lease", "worker", "pin", "context",
    "later-stage", "notice", "alternate-notice", "review", "draft", "uncertain", "tool-uncertain", "packet",
    "workflow-lease", "notification-lease", "request-reference", "reason",
])
def test_recovery_authorization_rejects_stale_unsafe_or_unbound_attempts_without_effects(
        setup, monkeypatch, damage):
    s = setup
    known_rejected_fixture(s, monkeypatch)
    view = s.runtime.read()
    changes = {}
    if damage in ("attempt-hash", "source"):
        changes["attempt_hash" if damage == "attempt-hash" else "source_hash"] = "a" * 64
    elif damage == "revision":
        changes["revision"] = view["workflowRevision"] - 1
    elif damage == "lease":
        s.clock["now"] -= timedelta(minutes=16)
    elif damage == "worker":
        s.paused["value"] = False
    elif damage == "pin":
        s.runtime.configuration["coachAgentVersion"] = "4"
        s.models["operatorCoach"].agent_version = "4"
    elif damage == "context":
        s.context_control["context"]["relationships"][0]["relationship"] = "fixture changed"
    elif damage in ("request-reference", "reason"):
        changes["authorization_reference" if damage == "request-reference" else "reason"] = " " * 1025
    else:
        def mutate(document):
            f = document["followUps"][s.follow_id]
            if damage == "later-stage":
                f["stages"]["operatorCoach"] = {"status": "running", "agentInvoked": True}
            elif damage in ("notice", "alternate-notice"):
                message_id = s.runtime.message_id if damage == "notice" else str(uuid.uuid4())
                document["notifications"][message_id] = {
                    **document["notifications"][s.initial_id], "messageId": message_id}
            elif damage in ("review", "draft"):
                f[damage] = {"fixture": "must not be discarded"}
            elif damage == "uncertain":
                f["stages"]["historical"]["modelCallTrace"][-1]["status"] = "held-unknown"
            elif damage == "tool-uncertain":
                f["stages"]["historical"]["toolTrace"][0]["status"] = "held-unknown"
            elif damage == "packet":
                f["evidencePacket"]["gaps"].append("fixture changed")
            elif damage == "workflow-lease":
                document["lease"] = {"until": (s.clock["now"] + timedelta(minutes=1)).isoformat()}
            elif damage == "notification-lease":
                document["notifications"][s.initial_id]["pollLease"] = {
                    "until": (s.clock["now"] + timedelta(minutes=1)).isoformat()}
        s.store.mutate(UTILITY, mutate)
        view = s.runtime.read()
    before, calls = s.store.read_existing(UTILITY), len(s.calls)
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable, ValueError)):
        authorize_recovery(s, view, **changes)
    assert s.store.read_existing(UTILITY) == before
    assert len(s.calls) == calls and not s.sender.calls


def test_only_the_production_pinned_rejected_attempt_can_be_authorized(setup, monkeypatch):
    s = setup
    production_hash = followup.KNOWN_REJECTED_ATTEMPT_SHA256
    known_rejected_fixture(s, monkeypatch)
    monkeypatch.setattr(followup, "KNOWN_REJECTED_ATTEMPT_SHA256", production_hash)
    before = s.store.read_existing(UTILITY)
    with pytest.raises(followup.FollowupConflict, match="exact retained"):
        authorize_recovery(s)
    assert s.store.read_existing(UTILITY) == before


def test_concurrent_recovery_authorizations_only_archive_once(setup, monkeypatch):
    s = setup
    original = known_rejected_fixture(s, monkeypatch)
    view = s.runtime.read()
    def authorize():
        try:
            return authorize_recovery(s, view)["status"]
        except followup.FollowupConflict:
            return "conflict"
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: authorize(), range(2)))
    assert sorted(outcomes) == ["conflict", "recovery-authorized"]
    assert s.runtime.read()["followUp"]["recovery"]["originalAttempt"] == original
    assert len(s.calls) == 2 and not s.sender.calls


@pytest.mark.parametrize("damage", ["archive", "authorization", "pin"])
def test_changed_recovery_archive_or_authorization_cannot_start_a_model(setup, monkeypatch, damage):
    s = setup
    known_rejected_fixture(s, monkeypatch)
    authorize_recovery(s)
    if damage == "pin":
        s.runtime.configuration["coachAgentVersion"] = "4"
        s.models["operatorCoach"].agent_version = "4"
    else:
        def tamper(document):
            recovery = document["followUps"][s.follow_id]["recovery"]
            if damage == "archive":
                recovery["originalAttempt"]["error"] = "fixture tampering"
            else:
                recovery["authorization"]["humanFindingsApproval"] = True
        s.store.mutate(UTILITY, tamper)
    before, calls = s.store.read_existing(UTILITY), len(s.calls)
    assert not s.runtime.read()["capabilities"]["canRun"]
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        run(s)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == calls


@pytest.mark.parametrize("failure", ["historical", "operatorCoach", "responseCoordinator", "exposureAssessment"])
def test_recovery_failure_never_authorizes_a_second_attempt_or_creates_a_notice(setup, monkeypatch, failure):
    s = setup
    original = known_rejected_fixture(s, monkeypatch)
    authorize_recovery(s)
    s.controls["failure"] = failure
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    held = s.store.read_existing(UTILITY)
    assert held["followUps"][s.follow_id]["recovery"]["originalAttempt"] == original
    calls = len(s.calls)
    with pytest.raises(followup.FollowupConflict):
        authorize_recovery(s)
    with pytest.raises(followup.FollowupConflict):
        run(s)
    assert s.store.read_existing(UTILITY) == held and len(s.calls) == calls
    assert len(held["notifications"]) == 1 and not s.sender.calls


def test_rejected_future_plant_response_is_retained_as_untrusted_not_validated_findings(setup):
    s = setup
    s.controls["invalid"] = "historical"
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    stage = s.runtime.read()["followUp"]["stages"]["historical"]
    rejected = stage["untrustedRejectedResponse"]
    assert rejected["classification"] == "untrusted-rejected-agent-response" and rejected["retained"] is True
    assert rejected["responseSha256"] == configuration_digest(rejected["response"])
    assert rejected["responseSha256"] == stage["modelCallTrace"][-1]["responseSha256"]
    assert rejected["validationError"] and stage["result"] is None
    assert not s.runtime.read()["capabilities"]["canNotify"] and not s.sender.calls


@pytest.mark.parametrize("damage", ["first-input", "final-input", "tool-content", "tool-call", "uncertain"])
def test_recovery_independently_verifies_original_request_and_tool_transcript(setup, monkeypatch, damage):
    s = setup
    known_rejected_fixture(s, monkeypatch)
    def damage_transcript(document):
        stage = document["followUps"][s.follow_id]["stages"]["historical"]
        if damage in ("first-input", "final-input"):
            stage["modelCallTrace"][0 if damage == "first-input" else -1]["inputSha256"] = "0" * 64
        elif damage == "tool-call":
            stage["toolTrace"][0]["callId"] = "call_fixture_foreign"
        elif damage == "tool-content":
            tool = stage["toolTrace"][0]
            tool["result"]["contentSha256"] = "0" * 64
            tool["resultSha256"] = configuration_digest(tool["result"])
        else:
            stage["modelCallTrace"][-1]["status"] = "held-unknown"
    s.store.mutate(UTILITY, damage_transcript)
    before = s.store.read_existing(UTILITY)
    monkeypatch.setattr(followup, "KNOWN_REJECTED_ATTEMPT_SHA256",
                        configuration_digest(before["followUps"][s.follow_id]))
    monkeypatch.setattr(followup, "KNOWN_REJECTED_TRANSCRIPT_SHA256",
                        configuration_digest(before["followUps"][s.follow_id]))
    with pytest.raises(followup.FollowupConflict):
        authorize_recovery(s)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 2


def test_recovery_archive_capacity_failure_does_not_evict_or_partially_reset_attempt(setup, monkeypatch):
    s = setup
    known_rejected_fixture(s, monkeypatch)
    before = s.store.read_existing(UTILITY)
    monkeypatch.setattr("target.monitoring_state.MAX_BYTES", len(followup.encoded(before).encode()) + 10)
    with pytest.raises(WorkflowCapacity):
        authorize_recovery(s)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 2


def test_authorized_recovery_run_is_reserved_once_under_concurrency(setup, monkeypatch):
    s = setup
    original = known_rejected_fixture(s, monkeypatch)
    view = authorize_recovery(s)
    entered, release = Event(), Event()
    def hook(kind):
        if kind == "historical":
            entered.set()
            assert release.wait(5)
    s.controls["hook"] = hook
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(s.runtime.run, view["workflowRevision"], view["sourceSha256"])
        try:
            assert entered.wait(5)
            with pytest.raises(followup.FollowupConflict):
                s.runtime.run(view["workflowRevision"], view["sourceSha256"])
        finally:
            release.set()
        ready = future.result(timeout=10)
    assert ready["status"] == "awaiting-human-review"
    assert ready["followUp"]["recovery"]["originalAttempt"] == original
    assert len(s.calls) == 7 and not s.sender.calls


def test_recovery_maintenance_is_not_exposed_as_a_browser_actor_spoofing_route(setup, monkeypatch):
    s = setup
    known_rejected_fixture(s, monkeypatch)
    client, before = client_for(s), s.store.read_existing(UTILITY)
    for action in ("recover", "authorize-recovery", "followup-recover"):
        response = request_api(client, s, action, {"actor": APPROVER, "authorization": "approved"})
        assert response.status_code == 404
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 2


@pytest.mark.parametrize("damage", ["review", "notice", "lease"])
def test_new_review_or_outbox_after_authorization_blocks_recovery_before_external_calls(setup, monkeypatch, damage):
    s = setup
    known_rejected_fixture(s, monkeypatch)
    authorize_recovery(s)
    def tamper(document):
        if damage == "review":
            document["followUps"][s.follow_id]["review"] = {"fixture": "must not be discarded"}
        elif damage == "lease":
            document["lease"] = {"until": (s.clock["now"] + timedelta(minutes=1)).isoformat()}
        else:
            message_id = str(uuid.uuid4())
            document["notifications"][message_id] = {
                **document["notifications"][s.initial_id], "messageId": message_id}
    s.store.mutate(UTILITY, tamper)
    before = s.store.read_existing(UTILITY)
    assert not s.runtime.read()["capabilities"]["canRun"]
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        run(s)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 2


def test_oversized_rejected_diagnostic_is_explicitly_not_retained_or_truncated(setup):
    s = setup
    original = s.models["historical"]._fixture_invoke
    def oversized(payload):
        reply = original(payload)
        if reply["output"][0]["type"] == "message":
            reply["output"][0]["content"][0]["text"] = "x" * 64_001
        return reply
    s.models["historical"]._fixture_invoke = oversized
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    stage = s.runtime.read()["followUp"]["stages"]["historical"]
    rejected = stage["untrustedRejectedResponse"]
    assert rejected["retained"] is False and rejected["response"] is None
    assert rejected["retentionReason"] == "response-exceeds-64000-byte-audit-bound"
    assert rejected["responseSha256"] == stage["modelCallTrace"][-1]["responseSha256"]
    assert stage["result"] is None and not s.sender.calls


def native_production_attempt():
    # Exact revision-14 existingFollowUpsCanonical, compressed as inert JSON test data.
    path = Path(__file__).parent / "fixtures" / "monitoring-followup-native.json.gz.b64"
    records = json.loads(gzip.decompress(base64.b64decode(path.read_bytes())))
    return records["20729de4-cfc0-5f0b-85c9-ca987f68591b"]


def test_exact_native_cosmos_record_admits_and_verifies_original_transcript_without_mutation():
    native = native_production_attempt()
    before = deepcopy(native)
    assert configuration_digest(native) == followup.KNOWN_REJECTED_ATTEMPT_SHA256
    tool = native["stages"]["historical"]["toolTrace"][0]
    assert configuration_digest(tool["result"]) != tool["resultSha256"]
    assert type(tool["result"]["evidence"]["process"][0]["payload"]["TankLevelPct"]) is int
    verified = followup.MonitoringFollowup._rejected_attempt(native, native["sourceSha256"])
    assert verified == followup.KNOWN_REJECTED_TRANSCRIPT_SHA256
    assert verified != configuration_digest(native)
    assert native == before


@pytest.mark.parametrize("damage", ["native-hash", "transcript-hash", "iq-hash", "request-hash", "value"])
def test_exact_native_reconstruction_is_not_a_hash_or_value_bypass(monkeypatch, damage):
    native = native_production_attempt()
    if damage == "native-hash":
        monkeypatch.setattr(followup, "KNOWN_REJECTED_ATTEMPT_SHA256", followup.KNOWN_REJECTED_TRANSCRIPT_SHA256)
    elif damage == "transcript-hash":
        monkeypatch.setattr(followup, "KNOWN_REJECTED_TRANSCRIPT_SHA256", "0" * 64)
    else:
        stage = native["stages"]["historical"]
        if damage == "iq-hash":
            stage["toolTrace"][0]["resultSha256"] = "0" * 64
        elif damage == "request-hash":
            stage["modelCallTrace"][-1]["inputSha256"] = "0" * 64
        else:
            stage["toolTrace"][0]["result"]["evidence"]["process"][0]["payload"]["TankLevelPct"] += 1
        monkeypatch.setattr(followup, "KNOWN_REJECTED_ATTEMPT_SHA256", configuration_digest(native))
    with pytest.raises(followup.FollowupConflict):
        followup.MonitoringFollowup._rejected_attempt(native, native["sourceSha256"])


def cosmos_native_container(s, monkeypatch):
    original = s.container.operation
    def numeric_projection(value):
        return json.loads(json.dumps(value), parse_float=lambda value: (
            int(float(value)) if float(value).is_integer() else float(value)))
    def operation(method, utility, body=None, etag=None):
        # Cosmos preserves numeric values but drops integral float representations.
        return numeric_projection(original(method, utility, numeric_projection(body), etag))
    monkeypatch.setattr(s.container, "operation", operation)


def test_native_recovery_archives_exact_stored_numbers_not_reconstructed_transcript_numbers(setup, monkeypatch):
    s = setup
    for index, item in enumerate(s.evidence.records["process"]):
        payload = {
            "ClDoseSetpoint": 1.0, "ClResidual": 0.1, "DoseRate": 1.0, "FlowPctPerMin": 3.6,
            "Mode": 0, "PumpHighSetpoint": 70, "PumpLowSetpoint": 30, "PumpOverride": 0,
            "PumpState": 1, "TankLevelPct": (50.0, 50.6, 51.2)[index]}
        at = utc(item["observedAt"]) + timedelta(microseconds=267205)
        s.evidence.records["process"][index] = normalize([
            item["eventId"], at.isoformat(), item["ingestedAt"], "plant", "process", json.dumps(payload), ""],
            WORKSPACE, NOW)
    def update_times(document):
        case = document["cases"][s.case_id]
        for ref, item in zip(case["references"], s.evidence.records["process"]):
            ref["observedAt"] = item["observedAt"]
        case["firstObservedAt"] = case["references"][0]["observedAt"]
        case["lastObservedAt"] = case["references"][-1]["observedAt"]
    s.store.mutate(UTILITY, update_times)
    original = known_rejected_fixture(s, monkeypatch)
    native = json.loads(json.dumps(original), parse_float=lambda value: (
        int(float(value)) if float(value).is_integer() else float(value)))
    assert configuration_digest(native) != configuration_digest(original)
    s.store.mutate(UTILITY, lambda d: d["followUps"].update({s.follow_id: native}))
    monkeypatch.setattr(followup, "KNOWN_REJECTED_ATTEMPT_SHA256", configuration_digest(native))
    cosmos_native_container(s, monkeypatch)
    view = s.runtime.read()
    assert view["followUpSha256"] == configuration_digest(native)
    authorized = authorize_recovery(s, view)
    audit = authorized["followUp"]["recovery"]
    assert audit["originalAttempt"] == native
    assert type(audit["originalAttempt"]["stages"]["historical"]["toolTrace"][0]
                ["result"]["evidence"]["process"][0]["payload"]["ClDoseSetpoint"]) is int
    assert audit["originalAttemptSha256"] == configuration_digest(native)
    assert audit["authorization"]["verifiedTranscriptSha256"] == configuration_digest(original)
    ready = run(s)
    assert ready["capabilities"]["canNotify"] and ready["followUp"]["recovery"] == audit
    assert len(s.calls) == 7 and not s.sender.calls


def test_exact_packet_and_iq_json_survive_native_number_normalization_through_notice_and_review(setup, monkeypatch):
    s = setup
    for item in s.evidence.records["process"]:
        item["payload"]["ClResidual"] = 0.0
    cosmos_native_container(s, monkeypatch)
    ready = run(s)
    assert ready["capabilities"]["canNotify"] and ready["capabilities"]["canReview"]
    follow = ready["followUp"]
    exact = json.loads(follow["evidencePacketJson"])
    assert type(exact["observations"][0]["value"]) is float
    assert type(follow["evidencePacket"]["observations"][0]["value"]) is int
    assert configuration_digest(exact) == follow["evidencePacketSha256"]
    assert configuration_digest(follow["evidencePacket"]) != follow["evidencePacketSha256"]
    tool = follow["stages"]["historical"]["toolTrace"][0]
    assert configuration_digest(json.loads(tool["resultJson"])) == tool["resultSha256"]
    assert configuration_digest(tool["result"]) != tool["resultSha256"]
    assert notify(s)["followUp"]["review"] is None
    assert review(s)["followUp"]["review"]["actorId"] == APPROVER
    assert len(s.calls) == 5 and len(s.sender.calls) == 1


@pytest.mark.parametrize("damage", ["value", "boolean", "wire-json"])
def test_native_packet_projection_must_match_exact_hashed_evidence_not_just_number_equality(setup, monkeypatch, damage):
    s = setup
    for item in s.evidence.records["process"]:
        item["payload"]["ClResidual"] = 0.0
    cosmos_native_container(s, monkeypatch)
    run(s)
    def tamper(document):
        follow = document["followUps"][s.follow_id]
        if damage == "wire-json":
            packet = json.loads(follow["evidencePacketJson"])
            packet["observations"][0]["value"] = 1
            follow["evidencePacketJson"] = followup.encoded(packet)
        else:
            follow["evidencePacket"]["observations"][0]["value"] = False if damage == "boolean" else 1
    if damage == "boolean":
        with s.container.lock:
            tamper(s.container.documents[UTILITY])
            s.container.documents[UTILITY]["_etag"] = '"etag-tampered"'
    else:
        s.store.mutate(UTILITY, tamper)
    assert not s.runtime.read()["capabilities"]["canNotify"]
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        notify(s)
    assert not s.sender.calls


def correctable_recovery_fixture(s, monkeypatch):
    known_rejected_fixture(s, monkeypatch)
    authorize_recovery(s)
    transport = s.models["historical"]._fixture_invoke
    def positive_despite_partial(payload):
        response = transport(payload)
        if response["output"][0]["type"] == "function_call":
            call = response["output"][0]
            arguments = json.loads(call["arguments"])
            arguments["sourceFamilies"] = ["process", "audit", "health"]
            call["arguments"] = json.dumps(arguments)
        else:
            content = response["output"][0]["content"][0]
            result = json.loads(content["text"])
            result["outcome"] = "observed-operational-anomaly"
            result["summary"] = "Fixture unsupported positive assessment despite actual coverage gaps."
            content["text"] = json.dumps(result)
        return response
    s.models["historical"]._fixture_invoke = positive_despite_partial
    with pytest.raises(followup.FollowupUnavailable, match="coverage/citation"):
        run(s)
    s.models["historical"]._fixture_invoke = transport
    s.clock["now"] += timedelta(minutes=16)
    held = deepcopy(s.store.read_existing(UTILITY)["followUps"][s.follow_id])
    assert held["stages"]["historical"]["untrustedRejectedResponse"]["validationError"] == (
        "Partial scoped IQ can support only insufficient-evidence")
    monkeypatch.setattr(followup, "KNOWN_CORRECTION_ATTEMPT_SHA256", configuration_digest(held))
    return held


def authorize_correction(s, view=None, **changes):
    view = view or s.runtime.read()
    return s.runtime.authorize_historical_correction(**{
        "revision": view["workflowRevision"], "source_hash": view["sourceSha256"],
        "attempt_hash": view["followUpSha256"],
        "authorization_reference": "Fixture actual parent go-ahead task reference",
        "reason": "One correction in reserved third slot; six fresh requests maximum; no new IQ or assessment.",
        **changes})


def test_one_third_slot_correction_preserves_attempts_and_completes_all_four_actual_roles(setup, monkeypatch):
    s = setup
    held = correctable_recovery_fixture(s, monkeypatch)
    before = s.store.read_existing(UTILITY)
    authorized = authorize_correction(s)
    audit = authorized["followUp"]["historicalCorrection"]
    assert authorized["status"] == "correction-authorized" and authorized["capabilities"]["canRun"]
    assert audit["heldAttempt"] == held and audit["heldAttemptSha256"] == configuration_digest(held)
    assert audit["execution"] is None
    assert audit["authorization"]["actorId"] is None
    assert audit["authorization"]["humanFindingsApproval"] is False
    assert audit["authorization"]["freshRequestLimit"] == 6
    assert audit["authorization"]["additionalIQCalls"] == 0
    assert before["assessmentDays"] == s.store.read_existing(UTILITY)["assessmentDays"]
    assert len(s.calls) == 4 and not s.sender.calls
    payload = json.loads(audit["requestJson"])
    assert payload["tool_choice"] == "none"
    assert "text" not in payload
    assert "Only insufficient-evidence is allowed" in payload["input"][-1]["content"][0]["text"]
    assert payload["input"][-2] == (
        held["stages"]["historical"]["untrustedRejectedResponse"]["response"]["output"][0])
    assert "unsupported causal exclusions" in payload["input"][-1]["content"][0]["text"]
    for model in s.models.values():
        invoke = model._fixture_invoke
        def provider_contract(payload, invoke=invoke):
            body = json.loads(payload)
            assert "agent_reference" in body and "text" not in body
            if body["agent_reference"]["name"] == "target-plant-assessment":
                assert all(item.get("type") == "message" and isinstance(item["content"], list)
                           for item in body["input"] if "role" in item)
            return invoke(payload)
        model._fixture_invoke = provider_contract
    monkeypatch.setattr(s.iq_reader, "read", lambda *args, **kwargs: pytest.fail("No new IQ read is authorized"))
    ready = run(s)
    follow = ready["followUp"]
    stage = follow["stages"]["historical"]
    assert ready["status"] == "awaiting-human-review" and ready["capabilities"]["canNotify"]
    assert stage["actualModelCalls"] == stage["reservedModelCalls"] == 3
    assert stage["result"]["outcome"] == "insufficient-evidence"
    assert stage["modelCallTrace"][:2] == held["stages"]["historical"]["modelCallTrace"]
    assert stage["toolTrace"] == held["stages"]["historical"]["toolTrace"]
    assert stage["untrustedRejectedResponse"] == held["stages"]["historical"]["untrustedRejectedResponse"]
    assert stage["modelCallTrace"][-1]["inputSha256"] == audit["authorization"]["inputSha256"]
    assert follow["recovery"] == held["recovery"] and follow["recoveryExecution"] == held["recoveryExecution"]
    assert follow["reservation"] == held["reservation"] and follow["admittedAt"] == held["admittedAt"]
    assert follow["historicalCorrection"]["heldAttempt"] == held
    assert follow["historicalCorrection"]["execution"]["status"] == "returned-valid"
    assert follow["review"] is None and follow["draft"]["reviewRequired"] is True
    assert [kind for kind, _ in s.calls[4:]] == [
        "historical", "operatorCoach", "responseCoordinator", "exposureAssessment"]
    document = s.store.read_existing(UTILITY)
    assert document["cases"] == before["cases"]
    assert document["notifications"][s.initial_id] == before["notifications"][s.initial_id]
    assert len(document["notifications"]) == 2 and not s.sender.calls
    assert sum(document["assessmentDays"].values()) == sum(before["assessmentDays"].values()) + 3
    assert notify(s)["followUp"]["review"] is None
    assert len(s.sender.calls) == 1
    with pytest.raises(followup.FollowupConflict):
        authorize_correction(s)
    with pytest.raises(followup.FollowupConflict):
        run(s)
    assert len(s.calls) == 8


def test_legacy_corrective_wire_audit_remains_readable_but_is_never_submitted(setup, monkeypatch):
    s = setup
    correctable_recovery_fixture(s, monkeypatch)
    model = s.models["historical"]
    prepare = model.prepare_correction
    monkeypatch.setattr(model, "prepare_correction",
        lambda packet, stage, **kwargs: prepare(packet, stage, _audit_legacy_format=True))
    legacy = authorize_correction(s)
    before = s.store.read_existing(UTILITY)
    assert "text" in json.loads(legacy["followUp"]["historicalCorrection"]["requestJson"])
    monkeypatch.setattr(model, "prepare_correction", prepare)
    view = s.runtime.read()
    assert view["followUp"] == legacy["followUp"]
    with pytest.raises(followup.FollowupConflict, match="rejected wire format"):
        run(s)
    assert s.store.read_existing(UTILITY) == before and not s.sender.calls


@pytest.mark.parametrize("protocol_repair", [False, True])
def test_archived_reasoning_override_is_readable_without_reauthorization_or_replay(setup, monkeypatch, protocol_repair):
    s = setup
    if protocol_repair:
        protocol_failure_fixture(s, monkeypatch)
    else:
        correctable_recovery_fixture(s, monkeypatch)
    if protocol_repair:
        authorize_protocol_repair(s)
    else:
        authorize_correction(s)
    audit_key = "historicalProtocolRepair" if protocol_repair else "historicalCorrection"
    def archived_wire(document):
        audit = document["followUps"][s.follow_id][audit_key]
        body = json.loads(audit["requestJson"])
        body["reasoning"] = {"effort": "medium"}
        audit["requestJson"] = followup.encoded(body)
        audit["authorization"]["inputSha256"] = configuration_digest(body)
        audit["authorizationSha256"] = configuration_digest(audit["authorization"])
    s.store.mutate(UTILITY, archived_wire)
    before = s.store.read_existing(UTILITY)
    legacy = s.runtime.read()
    assert json.loads(legacy["followUp"][audit_key]["requestJson"])["reasoning"] == {"effort": "medium"}
    assert s.runtime.read()["followUp"] == legacy["followUp"]
    with pytest.raises(followup.FollowupConflict, match="rejected wire format"):
        run(s)
    assert s.store.read_existing(UTILITY) == before and not s.sender.calls


def protocol_failure_fixture(s, monkeypatch):
    from target.monitoring_foundry import AssessmentUnavailable
    held = correctable_recovery_fixture(s, monkeypatch)
    authorize_correction(s)
    model = s.models["historical"]
    transport = model._fixture_invoke
    def rejected_protocol(payload):
        transport(payload)
        raise AssessmentUnavailable("Foundry assessment returned HTTP 400")
    model._fixture_invoke = rejected_protocol
    with pytest.raises(followup.FollowupUnavailable, match="HTTP 400"):
        run(s)
    model._fixture_invoke = transport
    def legacy_receipt(document):
        follow = document["followUps"][s.follow_id]
        correction = follow["historicalCorrection"]
        wire = model.prepare_correction(followup._saved_packet(held), held["stages"]["historical"],
                                        _audit_legacy_format=True).decode()
        digest = configuration_digest(json.loads(wire))
        correction["requestJson"] = wire
        correction["authorization"]["inputSha256"] = digest
        correction["authorizationSha256"] = configuration_digest(correction["authorization"])
        correction["execution"]["inputSha256"] = digest
        follow["stages"]["historical"]["modelCallTrace"][-1]["inputSha256"] = digest
    s.store.mutate(UTILITY, legacy_receipt)
    s.clock["now"] += timedelta(minutes=16)
    original = deepcopy(s.store.read_existing(UTILITY)["followUps"][s.follow_id])
    monkeypatch.setattr(followup, "KNOWN_PROTOCOL_FAILURE_SHA256", configuration_digest(original))
    return original


def authorize_protocol_repair(s, **changes):
    view = s.runtime.read()
    return s.runtime.authorize_protocol_repair(**{
        "revision": view["workflowRevision"], "source_hash": view["sourceSha256"],
        "attempt_hash": view["followUpSha256"], "authorization_reference": "Actual task request to fix400",
        "reason": "Single additional charged request using the proven provider protocol repair, no new IQ or review.",
        **changes})


def test_protocol_repair_preserves_failed_request_charges_fourth_call_and_reaches_genuine_review(setup, monkeypatch):
    s = setup
    original = protocol_failure_fixture(s, monkeypatch)
    before = s.store.read_existing(UTILITY)
    authorized = authorize_protocol_repair(s)
    assert authorized["status"] == "protocol-repair-authorized" and authorized["capabilities"]["canRun"]
    audit = authorized["followUp"]["historicalProtocolRepair"]
    assert audit["execution"] is None
    assert s.runtime._protocol_repair_attempt(authorized["followUp"]) == original
    assert audit["authorization"]["additionalRequestLimit"] == 1
    assert audit["authorization"]["additionalIQCalls"] == 0
    assert audit["authorization"]["humanFindingsApproval"] is False
    assert before["assessmentDays"] == s.store.read_existing(UTILITY)["assessmentDays"]
    monkeypatch.setattr(s.iq_reader, "read", lambda *args, **kwargs: pytest.fail("No new IQ read allowed"))
    ready = run(s)
    follow = ready["followUp"]
    stage = follow["stages"]["historical"]
    assert ready["status"] == "awaiting-human-review" and ready["capabilities"]["canReview"]
    assert stage["actualModelCalls"] == 4 and stage["reservedModelCalls"] == 3
    assert stage["modelCallTrace"][:3] == original["stages"]["historical"]["modelCallTrace"]
    assert stage["toolTrace"] == original["stages"]["historical"]["toolTrace"]
    assert stage["result"]["outcome"] == "insufficient-evidence"
    assert len(stage["responseIds"]) == 3 and stage["modelCallTrace"][2]["responseId"] is None
    assert s.runtime._protocol_repair_attempt(follow) == original
    assert follow["historicalProtocolRepair"]["execution"]["status"] == "returned-valid"
    assert follow["historicalCorrection"] == original["historicalCorrection"]
    assert set(follow["stages"]) == set(followup.STAGES)
    assert len(s.calls) == 9 and not s.sender.calls and follow["review"] is None
    after = s.store.read_existing(UTILITY)
    assert sum(after["assessmentDays"].values()) == sum(before["assessmentDays"].values()) + 4
    assert after["cases"] == before["cases"]
    assert after["notifications"][s.initial_id] == before["notifications"][s.initial_id]
    assert notify(s)["followUp"]["review"] is None and len(s.sender.calls) == 1
    with pytest.raises(followup.FollowupConflict):
        authorize_protocol_repair(s)
    with pytest.raises(followup.FollowupConflict):
        run(s)
    assert review(s)["followUp"]["review"]["actorId"] == APPROVER


@pytest.mark.parametrize("failure", ["timeout", "invalid"])
def test_protocol_repair_failure_preserves_its_new_charge_and_cannot_replay(setup, monkeypatch, failure):
    s = setup
    original = protocol_failure_fixture(s, monkeypatch)
    authorize_protocol_repair(s)
    s.controls["failure" if failure == "timeout" else "invalid"] = "historical"
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    state = s.store.read_existing(UTILITY)
    follow = state["followUps"][s.follow_id]
    assert s.runtime._protocol_repair_attempt(follow) == original
    assert follow["historicalProtocolRepair"]["execution"]["status"] == "held-without-retry"
    assert len(follow["stages"]["historical"]["modelCallTrace"]) == 4
    assert set(follow["stages"]) == {"historical"} and len(state["notifications"]) == 1
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        run(s)
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        authorize_protocol_repair(s)
    assert s.store.read_existing(UTILITY) == state and len(s.calls) == 6 and not s.sender.calls


@pytest.mark.parametrize("damage", ["archive", "authorization", "calls", "wire", "source", "budget"])
def test_protocol_repair_tampering_or_budget_failure_cannot_submit_a_request(setup, monkeypatch, damage):
    s = setup
    protocol_failure_fixture(s, monkeypatch)
    authorize_protocol_repair(s)
    def tamper(document):
        follow = document["followUps"][s.follow_id]
        repair = follow["historicalProtocolRepair"]
        if damage == "archive":
            repair["heldState"]["error"] = "Tampered"
        elif damage == "authorization":
            repair["authorization"]["additionalRequestLimit"] = 2
            repair["authorizationSha256"] = configuration_digest(repair["authorization"])
        elif damage == "calls":
            follow["stages"]["historical"]["modelCallTrace"].pop()
        elif damage == "wire":
            repair["requestJson"] = "{}"
        elif damage == "source":
            document["cases"][s.case_id]["summary"] = "Tampered"
        else:
            document["assessmentDays"][s.clock["now"].date().isoformat()] = followup.DAILY_ASSESSMENT_LIMIT
    s.store.mutate(UTILITY, tamper)
    before = s.store.read_existing(UTILITY)
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        run(s)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 5 and not s.sender.calls


@pytest.mark.parametrize("damage", ["first-input", "final-input", "response", "tool-json", "tool-status", "wrong-error"])
def test_correction_independently_verifies_exact_inputs_iq_and_rejected_response(setup, monkeypatch, damage):
    s = setup
    held = correctable_recovery_fixture(s, monkeypatch)
    packet, stage = followup._saved_packet(held), deepcopy(held["stages"]["historical"])
    if damage in ("first-input", "final-input"):
        stage["modelCallTrace"][0 if damage == "first-input" else 1]["inputSha256"] = "0" * 64
    elif damage == "response":
        stage["untrustedRejectedResponse"]["response"]["id"] = "resp_foreign"
    elif damage == "tool-json":
        stage["toolTrace"][0]["resultJson"] = "{}"
    elif damage == "tool-status":
        stage["toolTrace"][0]["status"] = "held-unknown"
    else:
        stage["untrustedRejectedResponse"]["validationError"] = "Unknown output"
    with pytest.raises((ValueError, KeyError)):
        s.models["historical"].prepare_correction(packet, stage)
    assert len(s.calls) == 4 and not s.sender.calls


def interrupted_completed_protocol_fixture(s, monkeypatch):
    protocol_failure_fixture(s, monkeypatch)
    authorize_protocol_repair(s)
    complete = s.runtime._finish_draft
    def interrupted(*args):
        raise SystemExit("Fixture management channel closed before final save")
    monkeypatch.setattr(s.runtime, "_finish_draft", interrupted)
    with pytest.raises(SystemExit):
        run(s)
    monkeypatch.setattr(s.runtime, "_finish_draft", complete)
    return deepcopy(s.store.read_existing(UTILITY))


def finalize_completed(s, **changes):
    view = s.runtime.read()
    return s.runtime.finalize_completed(**{
        "revision": view["workflowRevision"], "source_hash": view["sourceSha256"],
        "attempt_hash": view["followUpSha256"], "authorization_reference": "Actual task to finish all roles",
        "reason": "Persist the four already completed actual responses after the management channel closed.",
        **changes})


def test_interrupted_final_save_uses_all_saved_results_without_any_model_iq_or_email_replay(setup, monkeypatch):
    s = setup
    before = interrupted_completed_protocol_fixture(s, monkeypatch)
    assert len(s.calls) == 9
    with pytest.raises(followup.FollowupConflict, match="expired"):
        finalize_completed(s)
    assert s.store.read_existing(UTILITY) == before
    s.clock["now"] += timedelta(minutes=16)
    monkeypatch.setattr(s.iq_reader, "read", lambda *args, **kwargs: pytest.fail("No new IQ tool allowed"))
    ready = finalize_completed(s)
    follow = ready["followUp"]
    assert ready["status"] == "awaiting-human-review" and ready["capabilities"]["canNotify"]
    assert follow["stages"] == before["followUps"][s.follow_id]["stages"]
    assert follow["completionRecovery"]["modelRequestsSubmitted"] == 0
    assert follow["completionRecovery"]["iqToolCalls"] == 0
    assert follow["completionRecovery"]["humanFindingsApproval"] is False
    assert follow["review"] is None and len(s.calls) == 9 and not s.sender.calls
    after = s.store.read_existing(UTILITY)
    assert after["assessmentDays"] == before["assessmentDays"]
    assert after["cases"] == before["cases"]
    assert after["notifications"][s.initial_id] == before["notifications"][s.initial_id]
    with pytest.raises(followup.FollowupConflict):
        finalize_completed(s)
    assert s.store.read_existing(UTILITY) == after
    assert notify(s)["followUp"]["review"] is None and len(s.sender.calls) == 1
    assert review(s)["followUp"]["review"]["actorId"] == APPROVER


@pytest.mark.parametrize("damage", ["revision", "source", "hash", "missing-stage", "result", "response", "pin"])
def test_interrupted_final_save_rejects_stale_or_incomplete_findings_without_effects(setup, monkeypatch, damage):
    s = setup
    interrupted_completed_protocol_fixture(s, monkeypatch)
    s.clock["now"] += timedelta(minutes=16)
    changes = {}
    if damage in ("revision", "source", "hash"):
        view = s.runtime.read()
        changes[{"revision": "revision", "source": "source_hash", "hash": "attempt_hash"}[damage]] = (
            view["workflowRevision"] - 1 if damage == "revision" else "0" * 64)
    else:
        def tamper(document):
            stages = document["followUps"][s.follow_id]["stages"]
            if damage == "missing-stage":
                del stages["exposureAssessment"]
            elif damage == "result":
                stages["operatorCoach"]["resultSha256"] = "0" * 64
            elif damage == "response":
                stages["operatorCoach"]["modelCallTrace"] = []
            else:
                stages["operatorCoach"]["agentVersion"] = "999"
        s.store.mutate(UTILITY, tamper)
    before = s.store.read_existing(UTILITY)
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        finalize_completed(s, **changes)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 9 and not s.sender.calls


@pytest.mark.parametrize("damage", ["revision", "source", "hash", "lease", "worker", "review", "notice", "later-stage",
                                   "empty-reference", "long-reason"])
def test_correction_authorization_fails_closed_without_any_external_or_durable_effect(setup, monkeypatch, damage):
    s = setup
    correctable_recovery_fixture(s, monkeypatch)
    view, changes = s.runtime.read(), {}
    if damage == "revision":
        changes["revision"] = view["workflowRevision"] - 1
    elif damage == "source":
        changes["source_hash"] = "0" * 64
    elif damage == "hash":
        changes["attempt_hash"] = "0" * 64
    elif damage == "empty-reference":
        changes["authorization_reference"] = ""
    elif damage == "long-reason":
        changes["reason"] = "x" * 1001
    elif damage == "worker":
        s.paused["value"] = False
    elif damage == "lease":
        s.clock["now"] = utc(view["followUp"]["leaseUntil"]) - timedelta(seconds=1)
    else:
        def mutate(document):
            selected = document["followUps"][s.follow_id]
            if damage == "review":
                selected["review"] = {"mustRemain": True}
            elif damage == "later-stage":
                selected["stages"]["operatorCoach"] = {"status": "reserved"}
            else:
                document["notifications"][s.runtime.message_id] = {
                    **document["notifications"][s.initial_id], "messageId": s.runtime.message_id}
        s.store.mutate(UTILITY, mutate)
        view = s.runtime.read()
    before = s.store.read_existing(UTILITY)
    with pytest.raises((ValueError, followup.FollowupConflict, followup.FollowupUnavailable)):
        authorize_correction(s, view, **changes)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 4 and not s.sender.calls


@pytest.mark.parametrize("failure", ["timeout", "invalid", "changed-source"])
def test_correction_uncertainty_or_rejection_preserves_both_failures_and_never_replays(setup, monkeypatch, failure):
    s = setup
    held = correctable_recovery_fixture(s, monkeypatch)
    authorize_correction(s)
    if failure == "timeout":
        s.controls["failure"] = "historical"
    elif failure == "invalid":
        s.controls["invalid"] = "historical"
    else:
        s.controls["hook"] = lambda kind: s.store.mutate(
            UTILITY, lambda d: d["cases"][s.case_id].update(summary="Fixture source changed during inference"))
    with pytest.raises(followup.FollowupUnavailable):
        run(s)
    stored = s.store.read_existing(UTILITY)
    follow = stored["followUps"][s.follow_id]
    stage = follow["stages"]["historical"]
    assert follow["historicalCorrection"]["heldAttempt"] == held
    assert follow["recovery"] == held["recovery"]
    assert stage["untrustedRejectedResponse"] == held["stages"]["historical"]["untrustedRejectedResponse"]
    assert len(stage["modelCallTrace"]) == 3 and stage["result"] is None
    if failure == "invalid":
        assert stage["untrustedCorrectionRejectedResponse"]["retained"] is True
    assert set(follow["stages"]) == {"historical"}
    assert len(stored["notifications"]) == 1 and len(s.calls) == 5 and not s.sender.calls
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        authorize_correction(s)
    with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
        run(s)
    assert s.store.read_existing(UTILITY) == stored and len(s.calls) == 5


def test_concurrent_correction_runs_reserve_only_the_unused_third_slot(setup, monkeypatch):
    s = setup
    correctable_recovery_fixture(s, monkeypatch)
    view = authorize_correction(s)
    entered, release = Event(), Event()
    def hook(kind):
        if kind == "historical":
            entered.set()
            assert release.wait(5)
    s.controls["hook"] = hook
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(s.runtime.run, view["workflowRevision"], view["sourceSha256"])
        try:
            assert entered.wait(5)
            with pytest.raises(followup.FollowupConflict):
                s.runtime.run(view["workflowRevision"], view["sourceSha256"])
        finally:
            release.set()
        assert future.result(timeout=10)["status"] == "awaiting-human-review"
    assert len(s.calls) == 8 and not s.sender.calls


def test_correction_authorization_has_no_browser_identity_spoofing_route(setup, monkeypatch):
    s = setup
    correctable_recovery_fixture(s, monkeypatch)
    client, before = client_for(s), s.store.read_existing(UTILITY)
    for action in ("correct", "authorize-historical-correction", "followup-correct"):
        assert request_api(client, s, action, {"actor": APPROVER}).status_code == 404
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 4


@pytest.mark.parametrize("damage", ["archive", "authorization", "packet", "counter", "source", "new-notice"])
def test_changed_correction_authorization_or_transcript_cannot_start_any_request(setup, monkeypatch, damage):
    s = setup
    correctable_recovery_fixture(s, monkeypatch)
    authorize_correction(s)
    def tamper(document):
        selected = document["followUps"][s.follow_id]
        if damage == "archive":
            selected["historicalCorrection"]["heldAttempt"]["error"] = "Fixture tampering"
        elif damage == "authorization":
            selected["historicalCorrection"]["authorization"]["additionalIQCalls"] = 1
            selected["historicalCorrection"]["authorizationSha256"] = configuration_digest(
                selected["historicalCorrection"]["authorization"])
        elif damage == "packet":
            selected["evidencePacket"]["gaps"].append("Fixture changed")
        elif damage == "counter":
            selected["stages"]["historical"]["modelCallTrace"].pop()
        elif damage == "source":
            document["cases"][s.case_id]["summary"] = "Fixture changed source"
        else:
            document["notifications"][s.runtime.message_id] = {
                **document["notifications"][s.initial_id], "messageId": s.runtime.message_id}
    s.store.mutate(UTILITY, tamper)
    before = s.store.read_existing(UTILITY)
    assert not s.runtime.read()["capabilities"]["canRun"]
    with pytest.raises((followup.FollowupUnavailable, followup.FollowupConflict)):
        run(s)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 4 and not s.sender.calls


def test_correction_archive_capacity_failure_does_not_evict_or_reset_anything(setup, monkeypatch):
    s = setup
    correctable_recovery_fixture(s, monkeypatch)
    before = s.store.read_existing(UTILITY)
    monkeypatch.setattr("target.monitoring_state.MAX_BYTES", len(followup.encoded(before).encode()) + 10)
    with pytest.raises(WorkflowCapacity):
        authorize_correction(s)
    assert s.store.read_existing(UTILITY) == before and len(s.calls) == 4


def test_concurrent_correction_authorizations_preserve_exactly_one_audit_without_model_calls(setup, monkeypatch):
    s = setup
    held = correctable_recovery_fixture(s, monkeypatch)
    view = s.runtime.read()
    def authorize():
        try:
            return authorize_correction(s, view)["status"]
        except followup.FollowupConflict:
            return "conflict"
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: authorize(), range(2))) == ["conflict", "correction-authorized"]
    assert s.runtime.read()["followUp"]["historicalCorrection"]["heldAttempt"] == held
    assert len(s.calls) == 4 and not s.sender.calls


def test_corrective_http_400_preserves_safe_transport_diagnostics_without_replay(setup, monkeypatch, caplog):
    from test_monitoring_foundry import failed_transport
    s = setup
    held = correctable_recovery_fixture(s, monkeypatch)
    authorize_correction(s)
    before = s.store.read_existing(UTILITY)
    request_id = "req_" + "a" * 32
    client, reads, requests, closed = failed_transport(monkeypatch, status=400,
        headers={"x-request-id": request_id},
        body=b'{"error":{"code":"invalid_request_error","param":"PRIVATE","message":"PRIVATE provider detail"}}')
    monkeypatch.setattr(s.models["historical"], "_fixture_invoke",
                        lambda payload: FOUNDRY_HTTP_INVOKE(client, payload))
    with pytest.raises(followup.FollowupUnavailable, match="HTTP 400"):
        run(s)
    document = s.store.read_existing(UTILITY)
    follow = document["followUps"][s.follow_id]
    stage = follow["stages"]["historical"]
    call = stage["modelCallTrace"][-1]
    assert call["httpFailure"] == {
        "httpStatus": 400, "errorCode": "invalid_request_error",
        "requestId": request_id, "diagnosticStatus": "captured"}
    assert call["status"] == "held-unknown" and call["responseId"] is None
    assert stage["actualModelCalls"] == len(stage["modelCallTrace"]) == 3
    assert len(stage["toolTrace"]) == 1 and set(follow["stages"]) == {"historical"}
    assert follow["historicalCorrection"]["heldAttempt"] == held
    assert follow["historicalCorrection"]["execution"]["status"] == "held-without-retry"
    assert stage["untrustedRejectedResponse"] == held["stages"]["historical"]["untrustedRejectedResponse"]
    assert document["assessmentDays"] == before["assessmentDays"]
    assert document["cases"] == before["cases"] and document["notifications"] == before["notifications"]
    assert reads == [4097] and len(requests) == 1 and closed == [True]
    assert "PRIVATE" not in followup.encoded(document) + caplog.text
    view = s.runtime.read()
    assert not any(view["capabilities"][key] for key in ("canRun", "canNotify", "canReview"))
    for action in (run, authorize_correction, authorize_recovery):
        with pytest.raises((followup.FollowupConflict, followup.FollowupUnavailable)):
            action(s)
    assert s.store.read_existing(UTILITY) == document and len(requests) == 1 and not s.sender.calls


def test_unrecognized_exception_metadata_is_not_persisted_as_trusted_http_diagnostics(setup, monkeypatch):
    from target.monitoring_foundry import AssessmentUnavailable
    s = setup
    correctable_recovery_fixture(s, monkeypatch)
    authorize_correction(s)
    def fail(payload):
        raise AssessmentUnavailable("Foundry assessment returned HTTP 400", http_status=400,
            error_code="PRIVATE unrecognized code", request_id="PRIVATE\r\nforged",
            diagnostic_status="PRIVATE unrecognized status")
    monkeypatch.setattr(s.models["historical"], "_fixture_invoke", fail)
    with pytest.raises(followup.FollowupUnavailable, match="HTTP 400"):
        run(s)
    document = s.store.read_existing(UTILITY)
    diagnostics = document["followUps"][s.follow_id]["stages"]["historical"]["modelCallTrace"][-1]["httpFailure"]
    assert diagnostics == {"httpStatus": 400, "errorCode": None, "requestId": None, "diagnosticStatus": None}
    assert "PRIVATE" not in followup.encoded(document)
