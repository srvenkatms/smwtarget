"""Fixture transports exercise isolation and actual adapters, not live model/email proof."""
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import uuid

import pytest

from target.configuration_cosmos import CosmosConfigurationStore
from target.evidence import UTILITY
from target.evidence_query import MonitorEvidence
from target.iq import CosmosContext
from target.iq_read import UnifiedIQReader
from target.monitoring_context import MonitoringContext
from target.monitoring_decision import DecisionAssessor
from target.monitoring_foundry import FoundryAssessor
from target.monitoring_followup import FollowupConflict, FollowupUnavailable
from target.monitoring_followup_agents import (
    PlantAssessmentAssessor, OperationalCoachAssessor, FollowupCoordinatorAssessor, FollowupExposureAssessor,
)
from target.monitoring_runtime import RuntimeContext
from target.monitoring_state import CosmosWorkflowStore
from target.monitoring_workflow import MonitoringWorkflow, _identity
from target.sync_followup import SyncFollowup
from target.synthetic_data import fixture
from target.utility_config import encoded
from target.utility_scope import UTILITY_SYNC
from test_configuration_cosmos import Container
from test_evidence import ACTOR, WORKSPACE, settings
from test_monitoring_decision import answer
from test_monitoring_email import RECIPIENT
from test_monitoring_followup import model_transport
from test_monitoring_workflow import MemoryContainer
from test_utility_configuration import APPROVER, VIEWER
from test_utility_sync import NOW, policy, rows


def setup_sync(monkeypatch, scenario="concern"):
    container = Container()
    configurations = CosmosConfigurationStore(
        container, [UTILITY, UTILITY_SYNC], publication_enabled=True, monitoring_supported=True)
    for utility in (UTILITY, UTILITY_SYNC):
        configurations.change(utility, ACTOR, "create", 0, policy(utility))
        configurations.change(utility, APPROVER, "approve", 1, context_reviewed=True)
        configurations.change(utility, APPROVER, "publish", 2)
    original = deepcopy(container.documents[UTILITY])
    clock, calls, controls = {"now": NOW}, [], {}
    plan = fixture(scenario, str(uuid.uuid4()), NOW - timedelta(seconds=1), policy(), labelled=True)
    evidence = MonitorEvidence(WORKSPACE, None, utility=UTILITY_SYNC)
    def query(statement, **kwargs):
        assert 'UtilityId == "utility-sync"' in statement and "utility-demo-001" not in statement
        kinds = {"hmi-health"} if 'Kind == "hmi-health"' in statement else {"process"}
        return [row for row in rows(plan) if row[4] in kinds]
    evidence._query = query
    context = MonitoringContext(
        UTILITY_SYNC, WORKSPACE, configurations, CosmosContext(None, utility=UTILITY_SYNC), evidence,
        clock=lambda: clock["now"])
    iq = UnifiedIQReader(context, evidence, clock=lambda: clock["now"])
    manifest_path = Path(__file__).parents[1] / "config" / "monitoring-agent.json"
    monkeypatch.setattr("target.monitoring_decision.POLICY_PATH", manifest_path)
    decision = DecisionAssessor(
        "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring", None,
        utility=UTILITY_SYNC, workspace=WORKSPACE, iq_reader=iq,
        policy_sha256=hashlib.sha256(encoded(json.loads(manifest_path.read_text())).encode()).hexdigest())
    paid = []
    def infer(payload):
        body = json.loads(payload)
        paid.append(body)
        assert "utility-demo-001" not in encoded(body)
        outcome = "potential-concern" if scenario == "concern" else "no-concern"
        return {"model": "microsoft-decision-1.1", "answers": {
            "outcome": answer(outcome, body["questions"]["outcome"]["criteria"]),
            "severity": answer("medium" if scenario == "concern" else "none", body["questions"]["severity"]["criteria"]),
        }}
    decision._invoke_decision = infer
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY, UTILITY_SYNC])
    store.mutate(UTILITY, lambda document: document["scheduler"].update(preserved={"history": True}))
    demo_state = store.read_existing(UTILITY)
    workflow = MonitoringWorkflow(
        store, RuntimeContext(context, RECIPIENT), decision, utility=UTILITY_SYNC,
        configuration_version=1, recipient=RECIPIENT, clock=lambda: clock["now"])
    result = workflow.tick()
    models = {}
    for key, cls in (
            ("historical", PlantAssessmentAssessor), ("operatorCoach", OperationalCoachAssessor),
            ("responseCoordinator", FollowupCoordinatorAssessor), ("exposureAssessment", FollowupExposureAssessor)):
        model = cls("https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring", None,
                    utility=UTILITY_SYNC, workspace=WORKSPACE, agent_version="2",
                    iq_reader=iq if key == "historical" else None)
        models[key] = model_transport(model, key, calls, controls)
    monkeypatch.setattr(FoundryAssessor, "_invoke", lambda self, payload: self._fixture_invoke(payload))
    engine = SyncFollowup(
        {"enabled": True, "configurationVersion": 1, "activatedAt": (NOW - timedelta(minutes=1)).isoformat(),
         "dailyLimit": 2}, workflow, context, evidence, models, clock=lambda: clock["now"])
    return SimpleNamespace(
        engine=engine, workflow=workflow, store=store, paid=paid, calls=calls, controls=controls,
        configurations=configurations, container=container, original=original, demo_state=demo_state,
        context=context, evidence=evidence, clock=clock, result=result, plan=plan)


def ready(s):
    s.clock["now"] += timedelta(minutes=6)
    def submitted(document):
        for notice in document["notifications"].values():
            notice.update(status="submitted", serviceStatus="Succeeded")
    s.store.mutate(UTILITY_SYNC, submitted)


def test_normal_worker_uses_own_reviewed_iq_and_saves_real_adapter_receipt_without_creating_case(monkeypatch):
    s = setup_sync(monkeypatch, "normal")
    assert s.result["status"] == "no-concern" and len(s.paid) == 1
    current = s.store.read_existing(UTILITY_SYNC)
    task = current["tasks"][s.result["taskId"]]
    assert task["assessment"]["utilityId"] == UTILITY_SYNC
    assert task["modelReceipt"]["evaluationId"] == task["id"]
    assert task["sourceReferences"] and not current["cases"]
    assert s.engine.tick()["status"] == "idle-or-waiting-eligibility" and s.calls == []
    assert s.container.documents[UTILITY] == s.original
    assert s.store.read_existing(UTILITY) == s.demo_state
    with pytest.raises(ValueError):
        s.context.read(UTILITY, 1)


def test_fresh_anomaly_continues_actual_adapters_once_and_preserves_gaps_and_human_authority(monkeypatch):
    s = setup_sync(monkeypatch)
    assert s.result["status"] == "potential-concern" and len(s.paid) == 1
    assert s.engine.tick()["status"] == "idle-or-waiting-eligibility"
    ready(s)
    result = s.engine.tick()
    assert result["status"] == "awaiting-human-review"
    snapshot = s.engine.snapshot(result["caseId"])
    follow = snapshot["followup"]
    assert follow["stages"]["historical"]["result"]["outcome"] == "insufficient-evidence"
    assert follow["stages"]["operatorCoach"]["status"] == "not-eligible"
    assert follow["stages"]["operatorCoach"]["agentInvoked"] is False
    assert [kind for kind, _ in s.calls] == ["historical", "historical", "responseCoordinator", "exposureAssessment"]
    assert all(packet["utilityId"] == UTILITY_SYNC and "utility-demo-001" not in encoded(packet) for _, packet in s.calls)
    assert {row["family"] for row in follow["evidencePacket"]["coverage"] if row.get("status") == "not-configured"} == {
        "audit", "windows", "linux", "firewall", "vpn"}
    assert follow["notification"]["status"] == "pending" and follow["review"] is None
    document = s.store.read_existing(UTILITY_SYNC)
    assert s.workflow.notification_allowed(document, follow["notification"])
    altered = deepcopy(follow["notification"])
    altered["findingsSha256"] = "0" * 64
    assert not s.workflow.notification_allowed(document, altered)
    assert s.engine.tick()["status"] == "idle-or-waiting-eligibility"
    assert len(s.calls) == 4 and len(s.paid) == 1
    with pytest.raises(FollowupConflict):
        s.engine.review(APPROVER, result["caseId"], snapshot["revision"], "0" * 64)
    reviewed = s.engine.review(APPROVER, result["caseId"], snapshot["revision"], follow["findingsSha256"])
    assert reviewed["followup"]["review"]["equipmentActionAuthorized"] is False
    assert reviewed["followup"]["review"]["closureAuthorized"] is False
    with pytest.raises(FollowupConflict):
        s.engine.review(APPROVER, result["caseId"], reviewed["revision"], follow["findingsSha256"])
    assert s.container.documents[UTILITY] == s.original and s.store.read_existing(UTILITY) == s.demo_state
    with pytest.raises(KeyError):
        s.engine.snapshot(_identity("monitoring-concern", UTILITY, result["caseId"]))


def test_unknown_model_attempt_is_held_without_automatic_continuation_or_notice(monkeypatch):
    s = setup_sync(monkeypatch)
    s.controls["failure"] = "historical"
    ready(s)
    with pytest.raises(FollowupUnavailable):
        s.engine.tick()
    saved = s.store.read_existing(UTILITY_SYNC)
    follow = next(iter(saved["followUps"].values()))
    assert follow["status"] == "held-unknown" and follow["stages"]["historical"]["status"] == "held-unknown"
    before = len(s.calls)
    assert s.engine.tick()["status"] == "idle-or-waiting-eligibility"
    assert len(s.calls) == before == 1 and len(saved["notifications"]) == len(saved["cases"])


@pytest.mark.parametrize("reason", ["activation-cutoff", "initial-notification-held", "expired-worker", "invalid-model"])
def test_no_historical_replay_or_fabricated_continuation(monkeypatch, reason):
    s = setup_sync(monkeypatch)
    ready(s)
    if reason == "activation-cutoff":
        s.engine.configuration["activatedAt"] = NOW.isoformat()
    elif reason == "initial-notification-held":
        s.store.mutate(UTILITY_SYNC, lambda document: [
            notice.update(held=True) for notice in document["notifications"].values()])
    elif reason == "expired-worker":
        s.store.mutate(UTILITY_SYNC, lambda document: [
            follow.update(status="running", engine="utility-sync-v1", reservation="fixture",
                          leaseUntil=(NOW - timedelta(seconds=1)).isoformat())
            for follow in document["followUps"].values()])
    else:
        s.controls["invalid"] = "historical"
    if reason == "invalid-model":
        with pytest.raises(FollowupUnavailable):
            s.engine.tick()
        assert len(s.calls) == 2
    else:
        assert s.engine.tick()["status"] == "idle-or-waiting-eligibility"
        assert not s.calls
    assert all(notice["kind"] == "potential-concern"
               for notice in s.store.read_existing(UTILITY_SYNC)["notifications"].values())


def test_exact_assessment_ready_notice_uses_own_sender_once_without_a_delivery_claim(monkeypatch):
    from target.monitoring_email import AcsEmailSender
    from test_monitoring_email import sender, ENDPOINT, SENDER
    s = setup_sync(monkeypatch)
    ready(s)
    result = s.engine.tick()
    base, calls = sender(monkeypatch)
    transport = AcsEmailSender(ENDPOINT, base.credential, sender_address=SENDER, recipient=RECIPIENT, utility=UTILITY_SYNC)
    s.workflow.deliver(transport)
    s.workflow.deliver(transport)
    sent = [call for call in calls if isinstance(call, tuple) and call[0] == "POST"]
    assert len(sent) == 1
    content = sent[0][2]["content"]
    assert "Utility-Sync assessment ready" in content["subject"]
    assert "SYNTHETIC" in content["plainText"] and "utility-demo-001" not in content["plainText"]
    assert "eligible advisory findings saved" in content["plainText"]
    assert "further assessment pending" not in content["plainText"]
    notice = s.engine.snapshot(result["caseId"])["followup"]["notification"]
    assert notice["status"] == "submitted" and notice["operationId"] and "serviceStatus" not in notice
    with pytest.raises(ValueError):
        base.send({**notice, "status": "sending"})


@pytest.mark.parametrize("attempt", ["fresh", "second-recovery"])
def test_review_api_is_utility_permission_and_shared_session_csrf_guarded(monkeypatch, attempt):
    from werkzeug.middleware.dispatcher import DispatcherMiddleware
    from target.evidence_api import create_app
    from target.utility_admin import create_admin_app
    from target.workspace_session import WorkspaceSession
    from test_workspace_session import Store, Identity, sign_in
    if attempt == "second-recovery":
        from test_sync_recovery_successor import second_attempt
        s = second_attempt(monkeypatch)
        case = s.successor.execute(s.successor.prepare())["caseId"]
    else:
        s = setup_sync(monkeypatch)
        ready(s)
        case = s.engine.tick()["caseId"]
    snap = s.engine.snapshot(case)
    config = settings()
    grants = {ACTOR: {UTILITY_SYNC: ["view", "approve"], UTILITY: ["view", "approve"]},
              VIEWER: {UTILITY_SYNC: ["view"]}}
    reader = SimpleNamespace(identity=lambda token, **kwargs: ACTOR if token == "fixture-server-held-token" else VIEWER)
    admin = create_admin_app(config, s.configurations, grants, reader)
    admin.config["UTILITY_SYNC_FOLLOWUP"] = s.engine
    root = create_app(config, SimpleNamespace())
    root.wsgi_app = DispatcherMiddleware(root.wsgi_app, {"/administration": admin.wsgi_app})
    identity, journal = Identity(), Store()
    session = WorkspaceSession(config, journal, "fixture-not-a-production-secret",
                               clock=lambda: 1000, client_factory=lambda: identity)
    session.install(root)
    shared = SimpleNamespace(client=root.test_client())
    sign_in(shared, "/utilities/utility-sync/")
    client = shared.client
    path = f"/administration/api/configuration/utilities/{UTILITY_SYNC}/advisory-followup/{case}"
    value = {"expectedRevision": snap["revision"], "findingsSha256": snap["followup"]["findingsSha256"],
             "contentReviewed": True}
    assert client.get(path, base_url=config.origin).status_code == 200
    headers = {"Origin": config.origin}
    assert client.post(path, base_url=config.origin, json=value, headers=headers).status_code == 403
    csrf = client.get("/auth/session", base_url=config.origin).json["csrfToken"]
    headers["X-WaterGuard-CSRF"] = csrf
    assert client.post(path.replace(UTILITY_SYNC, UTILITY), base_url=config.origin, json=value, headers=headers).status_code == 403
    assert client.post(path, base_url=config.origin, json={**value, "contentReviewed": False}, headers=headers).status_code == 400
    assert client.post(path, base_url=config.origin, json=value, headers=headers).status_code == 200
    assert client.post(path, base_url=config.origin, json=value, headers=headers).status_code == 409
    viewer = admin.test_client()
    assert viewer.post(path.removeprefix("/administration"), base_url=config.origin, json=value,
                       headers={"Origin": config.origin, "Authorization": "Bearer fixture-view-only"}).status_code == 403


def test_factory_requires_independent_published_review_before_constructing_worker(monkeypatch):
    from target.utility_sync import create_services
    from target.monitoring_context import PublishedConfigurationRequired
    from test_monitoring_email import ENDPOINT, SENDER
    s = setup_sync(monkeypatch, "normal")
    endpoint = "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring"
    runtime = {
        "enabled": True, "configurationVersion": 1, "scheduledEnabled": True, "notificationsEnabled": True,
        "agentEndpoint": endpoint, "agentVersion": "", "assessmentInterface": "microsoft-decision-v1",
        "decisionPolicySha256": s.workflow.assessor.policy_sha256, "emailEndpoint": ENDPOINT,
        "senderAddress": SENDER, "recipient": RECIPIENT}
    ingestion = {"configurationVersion": 1, "endpoint": "https://dce-target-fixture.westus3-1.ingest.monitor.azure.com",
                 "ruleId": "dcr-" + "a" * 32}
    configured = {"configurationVersion": 1, "monitoring": runtime, "synthetic": ingestion,
                  "followup": deepcopy(s.engine.configuration)}
    legacy = {key: runtime[key] for key in ("agentEndpoint", "emailEndpoint", "senderAddress", "recipient")}
    legacy.update(historicalAgentVersion="2", coachAgentVersion="4", coordinatorAgentVersion="3", exposureAgentVersion="3")
    arguments = dict(
        settings=settings(), endpoint="https://cosmos-target-fixture.documents.azure.com",
        credential=SimpleNamespace(get_token=lambda *a: pytest.fail("No network authority in factory fixtures")),
        configurations=s.configurations, contexts=None,
        monitoring_binding=runtime, ingestion_binding=ingestion, followup_binding=legacy)
    services = create_services(configured, **arguments)
    assert services["monitoring"].utility == services["synthetic"].utility == services["context"].utility == UTILITY_SYNC
    assert services["monitoring"].thread is None and services["followup"].configuration["configurationVersion"] == 1
    def missing(utility, version):
        assert utility == UTILITY_SYNC
        raise KeyError(utility)
    monkeypatch.setattr(s.configurations, "read_published", missing)
    monkeypatch.setattr("target.utility_sync.MonitoringRuntime",
                        lambda *a, **k: pytest.fail("Unpublished utility cannot construct/activate a worker"))
    with pytest.raises(PublishedConfigurationRequired):
        create_services(configured, **arguments)


def test_mismatched_advisory_model_scope_is_rejected_before_any_invocation(monkeypatch):
    s = setup_sync(monkeypatch, "normal")
    models = dict(s.engine.models)
    models["historical"] = SimpleNamespace(utility=UTILITY, workspace=WORKSPACE)
    with pytest.raises(ValueError, match="bindings"):
        SyncFollowup(s.engine.configuration, s.workflow, s.context, s.evidence, models, clock=lambda: NOW)
    assert s.calls == []


def test_full_environment_with_cyber_review_retains_sync_configuration_store(monkeypatch):
    import os
    import socket
    import sys
    import verify_evidence_image
    from target.evidence_api import from_environment
    from target.monitoring_followup import CASE_ID

    s = setup_sync(monkeypatch, "normal")
    commands = []
    monkeypatch.setattr(sys, "argv", ["verify", "--image", "fixture", "--decision"])
    monkeypatch.setattr(verify_evidence_image.subprocess, "run", lambda command, **kwargs: commands.append(command))
    verify_evidence_image.main()
    for index, value in enumerate(commands[0]):
        if value == "--env":
            key, value = commands[0][index + 1].split("=", 1)
            monkeypatch.setenv(key, value)
    readers = json.loads(os.environ["EVIDENCE_READERS"])
    actor = next(iter(readers))
    readers[actor].append(UTILITY_SYNC)
    monkeypatch.setenv("EVIDENCE_READERS", json.dumps(readers))
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_EDITORS", json.dumps({
        actor: {utility: ["view", "edit", "test-generate"] for utility in (UTILITY, UTILITY_SYNC)}}))
    monkeypatch.setenv("EVIDENCE_CYBER_REVIEW_ASSIGNMENTS", json.dumps({actor: {UTILITY: ["view"]}}))
    runtime = json.loads(os.environ["EVIDENCE_MONITORING_RUNTIME"])
    ingestion = {"configurationVersion": 1, "endpoint": "https://dce-target-fixture.westus3-1.ingest.monitor.azure.com",
                 "ruleId": "dcr-" + "a" * 32}
    monkeypatch.setenv("EVIDENCE_SYNTHETIC_DATA", json.dumps(ingestion))
    followup = {key: runtime[key] for key in ("agentEndpoint", "emailEndpoint", "senderAddress", "recipient")}
    followup.update(enabled=True, configurationVersion=3, caseId=CASE_ID,
                    historicalAgentVersion="2", coachAgentVersion="4",
                    coordinatorAgentVersion="3", exposureAgentVersion="3")
    monkeypatch.setenv("EVIDENCE_MONITORING_FOLLOWUP", json.dumps(followup))
    sync_runtime = {**runtime, "enabled": True, "configurationVersion": 1,
                    "scheduledEnabled": True, "notificationsEnabled": True}
    monkeypatch.setenv("EVIDENCE_UTILITY_SYNC", json.dumps({
        "configurationVersion": 1, "monitoring": sync_runtime, "synthetic": ingestion,
        "followup": s.engine.configuration}))
    monkeypatch.setattr("target.configuration_cosmos.PrivateConfigurationContainer", lambda *a, **k: s.container)
    monkeypatch.setattr(socket.socket, "connect", lambda *_: pytest.fail("Bootstrap cannot invoke external services"))
    app = from_environment()
    services = app.config["UTILITY_SYNC_SERVICES"]
    assert app.config["CYBER_REVIEW_ENABLED"] is True
    assert isinstance(services["context"].configurations, CosmosConfigurationStore)
    assert services["context"].read_binding(UTILITY_SYNC, 1)["context"]["approvalVerified"] is True
    assert services["monitoring"].utility == services["synthetic"].utility == UTILITY_SYNC
    assert services["monitoring"].thread is None
