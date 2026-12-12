"""Offline UC-01 plumbing evidence, never a native investigation or inbox receipt."""
from copy import deepcopy
from datetime import timedelta
import json
from types import SimpleNamespace
import uuid

import pytest

from target.cyber_impact import CyberImpact
from target.cyber_impact_runtime import CyberImpactRuntime
from target.cyber_review import CyberReviewDenied
from target.cyber_review_api import create_cyber_review_app
from target.evidence import UTILITY, normalize, utc
from target.evidence_query import SourceUnavailable
from target.failed_signins import FailedSignInFlow, KIND, finding_records
from target.monitoring_email import RECIPIENT
from target.monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from target.monitoring_state import CosmosWorkflowStore
from test_cyber_impact import HistoricalEvidence
from test_cyber_review import INCIDENT, setup_review
from test_evidence import process_row, settings
from test_monitoring_context import NOW, WORKSPACE
from test_monitoring_workflow import MemoryContainer
from test_utility_configuration import ACTOR, APPROVER


class Evidence(HistoricalEvidence):
    def historical_window(self, utility, family, start, end, retrieved_at):
        body = super().historical_window(utility, family, start, end, retrieved_at)
        body["records"] = [item for item in body["records"]
                           if utc(start) <= utc(item["observedAt"]) <= utc(end)]
        return body


def setup(*, missing_process=False, anomaly=False, notifications=True):
    review, packet, _, _, _ = setup_review()
    native_case = review.submit(ACTOR, 0, packet)
    source, center = Evidence(), NOW - timedelta(minutes=7)
    source.records["audit"] = []
    for offset in range(-2, 3):
        source.records["audit"].append(source.record("hmi-audit", "hmi", center + timedelta(seconds=offset), {
            "actor": "", "session": "", "path": "/login", "method": "POST", "result": 401,
            "source": "fixture-reported-peer", "requestId": str(uuid.uuid4()), "action": {},
        }))
    source.records["process"] = []
    source.records["health"] = []
    for seconds in range(-900, 1, 10):
        at = NOW + timedelta(seconds=seconds)
        if not missing_process or at != center:
            row = process_row(at, NOW)
            record = normalize(row, WORKSPACE, NOW)
            if anomaly and at == center:
                record["payload"]["TankLevelPct"] = 99
            source.records["process"].append(record)
        source.records["health"].append(source.record("hmi-health", "hmi", at, {
            "auditCursor": 100 if at < center else 105}))
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY], document_id="cyber-impact")
    impact = CyberImpact(store, review, source, None, enabled=True,
                         notifications_enabled=notifications, clock=lambda: NOW)
    impact.failed_signins = FailedSignInFlow(impact, 2)
    return impact, source, review, native_case


def admit(impact):
    return impact.failed_signins.admit((NOW - timedelta(minutes=10)).isoformat(), NOW.isoformat())


def sender(sent):
    return SimpleNamespace(
        send_cyber=lambda entry: sent.append(deepcopy(entry)) or {
            "status": "submitted", "operationId": str(uuid.uuid5(uuid.NAMESPACE_URL, entry["messageId"])),
            "serviceStatus": "Succeeded"},
        status=lambda operation: {"status": "submitted", "operationId": operation, "serviceStatus": "Succeeded"})


@pytest.mark.parametrize("missing,anomaly,outcome", [
    (False, False, "no-impact-observed-in-available-evidence"),
    (False, True, "observed-operational-anomaly"),
    (True, False, "insufficient-evidence"),
])
def test_source_to_initial_to_combined_assessment_to_final_without_perception(
        monkeypatch, missing, anomaly, outcome):
    impact, source, review, native_case = setup(missing_process=missing, anomaly=anomaly)
    if missing:
        for family in ("windows", "linux", "firewall", "vpn"):
            source.add_security(family)
    monkeypatch.setattr(review, "handoff", lambda *_: pytest.fail("No Perception handoff or review required"))
    admit(impact)
    first = impact.failed_signins.status()["cases"][0]
    assert first["id"] != INCIDENT and first["sourceKind"] == KIND
    assert len(first["sourceFinding"]["records"]) == 5
    assert all(item["provenance"]["table"] == "TargetEvidence_CL" for item in first["sourceFinding"]["records"])
    sent = []
    transport = sender(sent)
    impact.deliver(transport)
    assert len(sent) == 1 and sent[0]["kind"] == "cybersecurity-initial"
    assert {call[1] for call in source.calls} == {"audit"}  # No impact query before initial send.
    impact.failed_signins.enqueue_assessments()
    assert impact.tick()["status"] == "completed"
    impact.deliver(transport)
    impact.deliver(transport)
    case = impact.failed_signins.status()["cases"][0]
    result = case["assessment"]["result"]
    assert result["outcome"] == outcome
    assert result["agentName"] is None and result["agentVersion"] is None
    assert result["assessmentMethod"] == (
        "historical-evidence-gate-no-model" if missing else "deterministic-configured-limits")
    assert result["sourceFinding"] == first["sourceFinding"]
    assert result["operatorGuidance"]["status"] == "not-configured"
    assert {item["family"] for item in result["coverage"]} == {
        "process", "audit", "health", "windows", "linux", "firewall", "vpn"}
    if missing:
        assert "process-during-no-actual-observation" in result["gaps"]
    assert [entry["kind"] for entry in sent] == ["cybersecurity-initial", "utility-impact-final"]
    assert all(entry["sourceKind"] == KIND for entry in sent)
    assert case["assessment"]["reportVersion"] is None
    assert not impact.store.read(UTILITY)["assessmentDays"]
    assert review.read(INCIDENT) == native_case and native_case["review"] is None
    admit(impact)
    impact.failed_signins.enqueue_assessments()
    impact.deliver(transport)
    assert len(impact.failed_signins.status()["cases"]) == 1 and len(sent) == 2
    assert impact.tick()["status"] == "idle"


def test_initial_notification_does_not_wait_for_context_or_impact_readiness(monkeypatch):
    impact, _, review, _ = setup()
    monkeypatch.setattr(review, "configuration", lambda *_: (_ for _ in ()).throw(CyberReviewDenied("unreviewed")))
    admit(impact)
    impact.failed_signins.enqueue_assessments()
    sent = []
    impact.deliver(sender(sent))
    case = impact.failed_signins.status()["cases"][0]
    assert len(sent) == 1 and case["assessmentAdmission"] == "context-unavailable"
    assert case["assessment"] is None and not impact.store.read(UTILITY)["tasks"]


@pytest.mark.parametrize("damage", ["truncated", "foreign", "duplicate", "corrupt", "outage"])
def test_invalid_or_partial_hmi_source_does_not_admit_a_case_or_outbox(damage):
    impact, source, _, _ = setup()
    source.damage = damage
    with pytest.raises((SourceUnavailable, ValueError, KeyError)):
        admit(impact)
    assert impact.store.container.operations == []


def test_detection_matches_rolling_five_minutes_not_only_fixed_time_buckets():
    impact, source, _, _ = setup()
    start, end = NOW - timedelta(minutes=10), NOW
    source.records["audit"][0]["observedAt"] = (NOW - timedelta(minutes=9)).isoformat()
    source.records["audit"][-1]["observedAt"] = (NOW - timedelta(minutes=4)).isoformat()
    for record in source.records["audit"]:
        record.update(normalize([record["eventId"], record["observedAt"], record["ingestedAt"],
                                 "hmi", "hmi-audit", json.dumps(record["payload"]), ""], WORKSPACE, NOW))
    body = source.historical_window(UTILITY, "audit", start.isoformat(), end.isoformat(), NOW.isoformat())
    assert len(finding_records(body, WORKSPACE, start, end, NOW)) == 1
    source.records["audit"][-1]["observedAt"] = (NOW - timedelta(minutes=3, seconds=59)).isoformat()
    record = source.records["audit"][-1]
    record.update(normalize([record["eventId"], record["observedAt"], record["ingestedAt"],
                             "hmi", "hmi-audit", json.dumps(record["payload"]), ""], WORKSPACE, NOW))
    body = source.historical_window(UTILITY, "audit", start.isoformat(), end.isoformat(), NOW.isoformat())
    assert finding_records(body, WORKSPACE, start, end, NOW) == []


def test_overlapping_poll_deduplication_survives_cas_conflict_and_does_not_reset_delivery():
    impact, source, _, _ = setup()
    admit(impact)
    sent = []
    impact.deliver(sender(sent))
    source.records["audit"].append(source.record("hmi-audit", "hmi", NOW - timedelta(minutes=6), {
        **source.records["audit"][0]["payload"], "requestId": str(uuid.uuid4())}))
    impact.store.container.conflicts = 1
    admit(impact)
    assert len(impact.failed_signins.status()["cases"]) == 1
    impact.deliver(sender(sent))
    assert len(sent) == 1


def test_full_assessment_backlog_does_not_prevent_existing_tasks_from_draining():
    impact, source, _, _ = setup(notifications=False)
    original = deepcopy(source.records["audit"])
    for group in range(32):
        source.records["audit"].extend(source.record("hmi-audit", "hmi", utc(item["observedAt"]), {
            **item["payload"], "source": f"fixture-peer-{group}", "requestId": str(uuid.uuid4())}) for item in original)
    admit(impact)
    impact.failed_signins.enqueue_assessments()
    state = impact.store.read(UTILITY)
    assert len(state["tasks"]) == 32 and len(state["cases"]) == 33
    assert sum(case["assessmentAdmission"] == "capacity-held" for case in state["cases"].values()) == 1
    assert impact.tick()["status"] == "completed"
    impact.failed_signins.enqueue_assessments()
    assert len(impact.store.read(UTILITY)["tasks"]) == 33


def test_trigger_rows_cannot_silently_change_between_admission_and_assessment():
    impact, source, _, _ = setup()
    admit(impact)
    impact.failed_signins.enqueue_assessments()
    source.records["audit"][0]["payload"]["source"] = "changed"
    assert impact.tick()["status"] == "completed"
    result = impact.failed_signins.status()["cases"][0]["assessment"]["result"]
    assert result["outcome"] == "insufficient-evidence"
    assert "failed-signin-trigger-history-differs" in result["gaps"]


def test_changed_context_suppresses_result_and_final_send():
    impact, _, review, _ = setup()
    admit(impact)
    impact.failed_signins.enqueue_assessments()
    impact.tick()
    review.context.reviews = {}
    sent = []
    impact.deliver(sender(sent))
    impact.deliver(sender(sent))
    assert len(sent) == 1 and sent[0]["kind"] == "cybersecurity-initial"
    case = impact.failed_signins.status()["cases"][0]
    assert case["assessment"]["result"] is None
    assert case["notifications"][-1]["status"] == "suppressed"


def test_disabled_and_unauthorized_paths_cannot_admit_or_start_a_task():
    impact, _, review, _ = setup()
    app = create_cyber_review_app(settings(), review, {ACTOR: {UTILITY: ["view"]}},
        reader=SimpleNamespace(identity=lambda *args, **kwargs: ACTOR), impact=impact)
    client, origin = app.test_client(), settings().origin
    path = f"/api/utilities/{UTILITY}/failed-signins"
    assert client.get(path, base_url=origin).status_code == 200
    headers = {"Authorization": "Bearer fixture", "Origin": origin}
    assert client.post(path, headers=headers, base_url=origin,
                       json={"windowStart": NOW.isoformat(), "windowEnd": NOW.isoformat()}).status_code == 403
    impact.enabled = False
    with pytest.raises(CyberReviewDenied):
        admit(impact)
    assert not impact.store.read(UTILITY)["cases"]


def test_authorized_historical_admission_only_queues_real_audit_derived_work():
    impact, _, review, native_case = setup()
    app = create_cyber_review_app(settings(), review, {ACTOR: {UTILITY: ["view", "submit"]}},
        reader=SimpleNamespace(identity=lambda *args, **kwargs: ACTOR), impact=impact)
    client, origin = app.test_client(), settings().origin
    path = f"/api/utilities/{UTILITY}/failed-signins"
    headers = {"Authorization": "Bearer fixture", "Origin": origin}
    body = {"windowStart": (NOW - timedelta(minutes=10)).isoformat(), "windowEnd": NOW.isoformat()}
    assert client.post(path, headers={**headers, "Origin": "https://foreign.test"},
                       base_url=origin, json=body).status_code == 403
    assert client.post(path, headers=headers, base_url=origin, json={**body, "report": "fake"}).status_code == 400
    response = client.post(path, headers=headers, base_url=origin, json=body)
    assert response.status_code == 202
    case = response.json["cases"][0]
    assert case["assessment"] is None and case["notifications"][0]["status"] == "pending"
    assert review.read(INCIDENT) == native_case
    assert client.get(path.replace(UTILITY, "utility-other"), headers=headers, base_url=origin).status_code == 403
    assert client.put(path, headers=headers, base_url=origin, json=body).status_code == 405


def test_unknown_send_is_never_requeued_by_repeated_detection():
    impact, _, _, _ = setup()
    admit(impact)
    sent = []
    transport = SimpleNamespace(send_cyber=lambda entry: sent.append(entry) or {"status": "unknown"})
    impact.deliver(transport)
    for _ in range(3):
        admit(impact)
        impact.deliver(transport)
    assert len(sent) == 1
    assert impact.failed_signins.status()["cases"][0]["notifications"][0]["status"] == "unknown"


def test_selected_fixed_window_cannot_be_expanded_or_replaced():
    impact, source, _, _ = setup()
    impact.failed_signins.window = {"start": (NOW - timedelta(minutes=10)).isoformat(), "end": NOW.isoformat()}
    with pytest.raises(CyberReviewDenied):
        impact.failed_signins.admit((NOW - timedelta(minutes=9)).isoformat(), NOW.isoformat())
    assert not source.calls


@pytest.mark.parametrize("available", [True, False])
def test_operator_guidance_uses_only_published_exact_versions_and_discloses_missing_knowledge(available):
    impact, _, review, _ = setup()
    configurations = review.context.configurations
    policy = configurations.read_published(UTILITY, 2)["configuration"]
    policy["playbooks"] = [{"documentId": "hmi-access-response", "version": "1.0.0"}]
    configurations.change(UTILITY, ACTOR, "save", 6, policy)
    configurations.change(UTILITY, APPROVER, "approve", 7)
    configurations.change(UTILITY, ACTOR, "publish", 8)
    reads = []
    def read(utility, document_id, edition):
        reads.append((utility, document_id, edition))
        return {"utilityId": utility, "documentId": document_id, "version": edition,
                "approvalVerified": True, "content": "FIXTURE approved text; not live guidance.",
                "contentSha256": "a" * 64}
    review.context.knowledge = SimpleNamespace(read=read) if available else None
    impact.failed_signins.configuration_version = 3
    admit(impact)
    impact.failed_signins.enqueue_assessments()
    assert impact.tick()["status"] == "completed"
    guidance = impact.failed_signins.status()["cases"][0]["assessment"]["result"]["operatorGuidance"]
    assert guidance["status"] == ("complete" if available else "unavailable")
    assert guidance["documents"][0]["status"] == ("available" if available else "not-configured")
    assert reads == ([(UTILITY, "hmi-access-response", "1.0.0")] if available else [])
    assert "not an incident-specific authorized action plan" in guidance["limitations"][0]


def test_fixed_window_runtime_requires_monitoring_agent_without_constructing_another_model(monkeypatch):
    from target import cyber_impact_runtime as runtime
    impact, source, review, native_case = setup(missing_process=True)
    container, sent = MemoryContainer(), []
    container.document_id = "cyber-impact"
    monkeypatch.setattr(runtime, "PrivateWorkflowContainer", lambda *args, **kwargs: container)
    monkeypatch.setattr(runtime, "CyberImpactAssessor", lambda *args, **kwargs: pytest.fail("No model"))
    transport = sender(sent)
    monkeypatch.setattr(runtime, "AcsEmailSender", lambda *args, **kwargs: transport)
    configuration = {
        "enabled": True, "notificationsEnabled": True, "agentEndpoint": "", "agentVersion": "",
        "emailEndpoint": "fixture", "senderAddress": "fixture", "recipient": RECIPIENT,
        "failedSignInConfigurationVersion": 2,
        "failedSignInWindow": {"start": (NOW - timedelta(minutes=10)).isoformat(), "end": NOW.isoformat()},
    }
    with pytest.raises(ValueError, match="pinned Monitoring Agent"):
        CyberImpactRuntime(configuration, "fixture", None, review, source, clock=lambda: NOW)
    assert not sent and not source.calls
    assert review.read(INCIDENT) == native_case


def monitoring_signal(impact, response=None):
    model = FoundryAssessor("https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
                            None, agent_version="3", workspace=WORKSPACE)
    calls = []
    def invoke(raw):
        request = json.loads(raw)
        calls.append(request)
        finding = json.loads(request["input"][0]["content"])["sourceFinding"]
        candidate = response if response is not None else {
            "outcome": "potential-concern", "severity": "medium",
            "summary": "Repeated local HMI failures require review; compromise and plant impact are not established.",
            "evidenceIds": [finding["records"][0]["eventId"]]}
        return {"status": "completed", "output": [{"type": "message", "role": "assistant",
            "content": [{"type": "output_text", "text": json.dumps(candidate)}]}]}
    model._invoke = invoke
    impact.monitoring_assessor = model
    return model, calls


def test_monitoring_agent_receives_signal_after_initial_notification_before_plant_assessment(monkeypatch):
    from target import cyber_impact_runtime as module
    impact, source, review, native_case = setup(missing_process=True)
    model, calls = monitoring_signal(impact)
    sent = []
    transport = sender(sent)
    invoke = model._invoke
    def after_initial(raw):
        assert len(sent) == 1 and sent[0]["kind"] == "cybersecurity-initial"
        assert {call[1] for call in source.calls} == {"audit"}
        return invoke(raw)
    model._invoke = after_initial
    container = MemoryContainer()
    container.document_id = "cyber-impact"
    monkeypatch.setattr(module, "PrivateWorkflowContainer", lambda *args, **kwargs: container)
    monkeypatch.setattr(module, "AcsEmailSender", lambda *args, **kwargs: transport)
    monkeypatch.setattr(module, "CyberImpactAssessor", lambda *args, **kwargs: pytest.fail("No second agent"))
    configuration = {
        "enabled": True, "notificationsEnabled": True, "agentEndpoint": "", "agentVersion": "",
        "emailEndpoint": "fixture", "senderAddress": "fixture", "recipient": RECIPIENT,
        "failedSignInConfigurationVersion": 2,
        "failedSignInWindow": {"start": (NOW - timedelta(minutes=10)).isoformat(), "end": NOW.isoformat()}}
    runtime = CyberImpactRuntime(configuration, "fixture", None, review, source,
                                clock=lambda: NOW, monitoring_assessor=model)
    impact = runtime.workflow
    assert runtime.thread is None and impact.assessor is None and impact.monitoring_assessor is model
    assert runtime.tick_once()["status"] == "completed"
    case = impact.failed_signins.status()["cases"][0]
    assert len(calls) == 1
    assert calls[0]["agent_reference"] == {
        "type": "agent_reference", "name": "target-monitoring", "version": "3"}
    assert calls[0]["store"] is False
    packet = json.loads(calls[0]["input"][0]["content"])
    iq = packet["utilityIQ"]
    assert iq["approvalVerified"] is True
    assert any(entity["id"] == "hmi-01" for entity in iq["context"]["entities"])
    assert any(link["source"] == "hmi-01" for link in iq["context"]["relationships"])
    assert iq["context"]["tags"] and iq["knowledgeStatus"] == "not-required"
    assert case["monitoringAssessment"]["status"] == "completed"
    assert case["monitoringAssessment"]["utilityIQ"]["contextSha256"] == iq["contentSha256"]
    assert case["monitoringAssessment"]["result"]["outcome"] == "potential-concern"
    assert case["assessment"]["result"]["outcome"] == "insufficient-evidence"
    assert "process-during-no-actual-observation" in case["assessment"]["result"]["gaps"]
    assert [entry["kind"] for entry in sent] == ["cybersecurity-initial", "utility-impact-final"]
    assert sum(impact.store.read(UTILITY)["assessmentDays"].values()) == 1
    assert runtime.tick_once()["status"] == "idle"
    assert len(calls) == 1 and len(sent) == 2 and review.read(INCIDENT) == native_case


def test_unknown_monitoring_call_never_retries_or_bypasses_agent_but_initial_remains_independent():
    impact, _, _, _ = setup()
    model, calls = monitoring_signal(impact)
    def unavailable(raw):
        calls.append(raw)
        raise AssessmentUnavailable("unknown model response")
    model._invoke = unavailable
    admit(impact)
    sent = []
    impact.deliver(sender(sent))
    for _ in range(2):
        impact.failed_signins.monitor()
        impact.failed_signins.enqueue_assessments()
    case = impact.failed_signins.status()["cases"][0]
    assert len(calls) == 1 and len(sent) == 1
    assert case["monitoringAssessment"]["status"] == "unknown"
    assert case["assessmentAdmission"] == "waiting-monitoring-agent"
    assert case["assessment"] is None


def test_context_revocation_during_monitoring_call_suppresses_interpretation_and_downstream_task():
    impact, _, review, _ = setup()
    model, _ = monitoring_signal(impact)
    invoke = model._invoke
    def revoke(raw):
        result = invoke(raw)
        review.context.reviews = {}
        return result
    model._invoke = revoke
    admit(impact)
    impact.failed_signins.monitor()
    impact.failed_signins.enqueue_assessments()
    case = impact.failed_signins.status()["cases"][0]
    assert case["monitoringAssessment"]["status"] in ("stale", "unknown")
    assert case["monitoringAssessment"]["result"] is None and case["assessment"] is None


def test_monitoring_daily_cap_preserves_initial_and_does_not_submit_a_model_request():
    from target.monitoring_state import DAILY_ASSESSMENT_LIMIT
    impact, _, _, _ = setup()
    _, calls = monitoring_signal(impact)
    admit(impact)
    impact.store.mutate(UTILITY, lambda document: document["assessmentDays"].update({
        NOW.date().isoformat(): DAILY_ASSESSMENT_LIMIT}))
    sent = []
    impact.deliver(sender(sent))
    impact.failed_signins.monitor()
    impact.failed_signins.enqueue_assessments()
    case = impact.failed_signins.status()["cases"][0]
    assert not calls and len(sent) == 1
    assert case["monitoringAssessment"]["status"] == "daily-assessment-cap-reached"
    assert case["assessment"] is None


def test_context_failure_cannot_overwrite_another_workers_durable_model_reservation(monkeypatch):
    impact, _, review, _ = setup()
    _, calls = monitoring_signal(impact)
    admit(impact)
    case_id = impact.failed_signins.status()["cases"][0]["id"]
    def racing_configuration(_):
        impact.store.mutate(UTILITY, lambda document: document["cases"][case_id].update(
            monitoringAssessment={"status": "running", "reservation": "other-worker"}))
        raise CyberReviewDenied("Context unavailable to this worker")
    monkeypatch.setattr(review, "configuration", racing_configuration)
    impact.failed_signins.monitor()
    impact.failed_signins.monitor()
    assert not calls
    assert impact.store.read(UTILITY)["cases"][case_id]["monitoringAssessment"] == {
        "status": "running", "reservation": "other-worker"}


def test_completed_monitoring_result_is_suppressed_and_cannot_admit_work_after_context_revocation():
    impact, _, review, _ = setup()
    _, calls = monitoring_signal(impact)
    admit(impact)
    impact.failed_signins.monitor()
    assert len(calls) == 1
    review.context.reviews = {}
    impact.failed_signins.enqueue_assessments()
    case = impact.failed_signins.status()["cases"][0]
    assert case["monitoringAssessment"]["result"] is None
    assert case["monitoringAssessment"]["visibility"] == "stale-context-result-suppressed"
    assert case["assessment"] is None


@pytest.mark.parametrize("damage", ["foreign-source", "changed-record", "unreviewed", "healthy", "foreign-citation",
                                  "changed-graph", "foreign-iq", "future-context"])
def test_monitoring_signal_validation_rejects_wrong_scope_and_false_healthy_interpretation(damage):
    impact, _, review, _ = setup()
    candidate = None
    if damage == "healthy":
        candidate = {"outcome": "no-concern", "severity": "none", "summary": "All fine", "evidenceIds": []}
    elif damage == "foreign-citation":
        candidate = {"outcome": "potential-concern", "severity": "medium",
                     "summary": "Concern", "evidenceIds": ["foreign-record"]}
    model, calls = monitoring_signal(impact, candidate)
    admit(impact)
    case = impact.failed_signins.status()["cases"][0]
    finding = case["sourceFinding"]
    joined = review.context.read_signal_context(UTILITY, case["configurationVersion"])
    if damage == "foreign-source":
        finding["workspaceId"] = str(uuid.uuid4())
    elif damage == "changed-record":
        finding["records"][0]["payload"]["result"] = 200
    elif damage == "unreviewed":
        joined["context"]["approvalVerified"] = False
    elif damage == "changed-graph":
        joined["utilityIQ"]["context"]["entities"][0]["label"] = "Unreviewed replacement"
    elif damage == "foreign-iq":
        joined["utilityIQ"]["utilityId"] = "utility-other"
    elif damage == "future-context":
        from target.utility_config import configuration_digest
        joined["utilityIQ"]["context"]["validFrom"] = NOW.isoformat()
        joined["utilityIQ"]["contentSha256"] = configuration_digest(joined["utilityIQ"]["context"])
        joined["context"]["reference"]["contentSha256"] = joined["utilityIQ"]["contentSha256"]
    with pytest.raises((AssessmentUnavailable, SourceUnavailable, ValueError)):
        model.evaluate_signal(finding, joined)
    assert len(calls) == (1 if damage in ("healthy", "foreign-citation") else 0)
