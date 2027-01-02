from copy import deepcopy
from types import SimpleNamespace
import threading
import json

import jwt
import pytest

from target.evidence import UTILITY
from target.monitoring_state import CosmosWorkflowStore, WorkflowConflict, WorkflowUnavailable
from target.monitoring_workflow import APPROVED_RECIPIENT, MonitoringWorkflow
from target.monitoring_followup import FollowupConflict, FollowupUnavailable
from target.synthetic_execution import SyntheticExecution
from target.utility_config import configuration_digest
from test_monitoring_workflow import Assessor, Context, MemoryContainer
from test_synthetic_data import NOW, build, request
from test_evidence import ACTOR, settings
from target.utility_admin import create_admin_app


def setup(*, outcome="potential-concern", queue_only=False):
    from datetime import timedelta
    from target.targeted_case_followup import TargetedCaseFollowup
    from target.iq_read import UnifiedIQReader
    from target.monitoring_foundry import FoundryAssessor
    from target.evidence_query import MonitorEvidence
    from target.monitoring_followup import STAGES
    from target.monitoring_followup_agents import (
        PlantAssessmentAssessor, OperationalCoachAssessor, FollowupCoordinatorAssessor, FollowupExposureAssessor)
    from test_monitoring_context import sources
    from test_monitoring_followup import model_transport
    source, journal, uploads = build()
    source.evidence = MonitorEvidence(settings().workspace, None)
    clock = [NOW]
    source.clock = lambda: clock[0]
    context = Context(lambda: clock[0], UTILITY)
    context.policy = deepcopy(source.configurations.read_published(UTILITY, 3)["configuration"])
    context.policy["monitoring"]["enabled"] = True
    context.policy["notifications"]["recipients"] = [APPROVED_RECIPIENT]
    source.configurations.read_published = lambda utility, version: {
        "utilityId": utility, "version": version, "configuration": deepcopy(context.policy),
        "contentSha256": configuration_digest(context.policy), "publishedAt": NOW.isoformat()}
    original_read = context.read
    def read(utility, version):
        joined = original_read(utility, version)
        if uploads:
            template = joined["evaluation"]["observations"][0]
            joined["evaluation"]["observations"] = []
            for row in uploads[-1]["records"]:
                if row["Kind"] != "process":
                    continue
                payload = json.loads(row["Payload"])
                for limit in context.policy["assets"][0]["limits"]:
                    item = deepcopy(template)
                    item["id"] = "reading-" + row["EventId"] + "-" + limit["tag"].lower()
                    item["provenance"]["recordId"] = row["EventId"]
                    item["observedAt"] = row["ObservedAt"]
                    item.update(tag=limit["tag"], unit=limit["unit"], value=payload[limit["tag"]])
                    joined["evaluation"]["observations"].append(item)
        return joined
    context.read = read
    def query(statement, **kwargs):
        return [[row["EventId"], row["ObservedAt"], source.clock().isoformat(), row["Source"], row["Kind"], row["Payload"], ""]
                for plan in uploads for row in plan["records"]
                if ('"' + row["EventId"] + '"' in statement if "EventId in" in statement else
                    row["Kind"] in statement)]
    source.evidence._query = query
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY])
    store.read(UTILITY)
    class SelectedAssessor(Assessor):
        def evaluate(self, joined):
            value = super().evaluate(joined)
            if value["outcome"] == "potential-concern":
                value["evidenceIds"] = [row["id"] for row in joined["evaluation"]["observations"]
                                        if row["tag"] == "ClResidual"]
            return value
    assessor = SelectedAssessor(outcome)
    workflow = MonitoringWorkflow(store, context, assessor, utility=UTILITY,
                                  configuration_version=3, recipient=APPROVED_RECIPIENT,
                                  clock=lambda: clock[0], scheduled=False)
    sends, polls, jobs = [], [], []
    def send(entry):
        sends.append(entry)
        return {"status": "submitted", "operationId": "11111111-2222-4333-8444-555555555555"}
    def poll(operation_id):
        polls.append(operation_id)
        return {"status": "submitted", "serviceStatus": "Succeeded", "operationId": operation_id}
    runtime = SimpleNamespace(utility=UTILITY, workflow=workflow, assessor=assessor,
                              configuration_version=3, stopping=threading.Event(),
                              sender=SimpleNamespace(send=send, status=poll),
                              enabled=True, scheduled_enabled=False, notifications_enabled=False)
    config = {"enabled": True, "utilityId": UTILITY, "configurationVersion": 3,
              "queueOnly": queue_only, "recipient": APPROVED_RECIPIENT,
              "followup": {"activatedAt": (NOW - timedelta(minutes=1)).isoformat(), "dailyLimit": 2,
                "maximumEmails": 2, "historicalAgentVersion": "1", "coachAgentVersion": "1",
                "coordinatorAgentVersion": "1", "exposureAgentVersion": "1"}}
    full_context, _, _, _, _ = sources(monitoring=True)
    full_context.clock = lambda: workflow.clock()
    template = full_context.read_followup_context(UTILITY, 1)
    def joined(utility, version):
        value = deepcopy(template)
        published = source.configurations.read_published(utility, version)
        value["configuration"] = published
        iq = value["utilityIQ"]
        iq["configurationVersion"] = version
        iq["configurationSha256"] = published["contentSha256"]
        iq["knowledgeStatus"] = "complete"
        iq["knowledge"] = [{"documentId": "failed-login-review", "version": "1.0.0", "status": "available",
            "document": {"utilityId": utility, "documentId": "failed-login-review", "version": "1.0.0",
                "approvalVerified": True, "content": "Fixture approved procedure; applicability requires assessment.",
                "contentSha256": "a" * 64}}]
        return value
    full_context.read_followup_context = full_context.read_signal_context = full_context.read_binding = joined
    iq = UnifiedIQReader(full_context, source.evidence, clock=lambda: workflow.clock())
    class FixtureTransport(FoundryAssessor):
        def _invoke(self, payload):
            return self._fixture_invoke(payload)
    models, calls = {}, []
    for key, cls in zip(STAGES, (PlantAssessmentAssessor, OperationalCoachAssessor,
                                FollowupCoordinatorAssessor, FollowupExposureAssessor)):
        adapter = type("FixtureAdapter", (cls, FixtureTransport), {})
        model = adapter("https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
            None, utility=UTILITY, workspace=full_context.workspace, agent_version="1",
            iq_reader=iq if key == "historical" else None)
        models[key] = model_transport(model, key, calls, {})
    pipeline = TargetedCaseFollowup(config["followup"], workflow, full_context, source.evidence, models,
        clock=lambda: workflow.clock(), ready=lambda: not runtime.stopping.is_set())
    def wait(seconds):
        clock[0] += timedelta(seconds=seconds)
    service = SyntheticExecution(config, source, runtime, pipeline=pipeline, wait=wait, launch=jobs.append)
    return service, store, uploads, assessor, sends, polls, jobs


def body(scenario="normal"):
    return {**request(scenario=scenario), "recipient": APPROVED_RECIPIENT}


def test_real_run_exact_task_case_and_scoped_notice_without_global_activation():
    service, store, uploads, assessor, sends, polls, jobs = setup()
    value = service.start(ACTOR, body("concern"))
    assert len(uploads) == len(jobs) == 1 and not assessor.calls and not sends
    task_id = value["execution"]["taskId"]
    # A normal worker cannot steal the reserved manual task.
    assert service.workflow.tick() == {"status": "idle", "taskId": None}
    scheduler_before = deepcopy(store.read_existing(UTILITY)["scheduler"])
    jobs[0]()
    receipt = service.read(value["run"]["runId"])
    task = receipt["execution"]
    assert task["status"] == "completed" and task["assessmentStatus"] == "potential-concern"
    assert len(task["eventIds"]) == 6 and len(task["cases"]) == 1 and len(task["notifications"]) == 2
    assert task["notifications"][0]["status"] == "submitted"
    assert len(sends) == len(polls) == 2
    assert task["terminal"] is True
    assert service.runtime.scheduled_enabled is False and service.runtime.notifications_enabled is False
    document = store.read_existing(UTILITY)
    assert document["lastEvaluation"] is None and document["scheduler"] == scheduler_before
    assert task["pipelineStage"] == "finished"
    follow = document["followUps"][next(iter(document["followUps"]))]
    assert follow["status"] == "awaiting-human-review"
    assert set(task["followup"]["stages"]) == {"historical", "operatorCoach", "responseCoordinator", "exposureAssessment"}
    assert all(row["status"] == "completed" for row in task["followup"]["stages"].values())
    assert task["followup"]["case"]["followUp"]["draft"] and task["humanReview"]["status"] == "pending"
    with pytest.raises(WorkflowConflict):
        service.workflow.execute_test(task_id)
    assert len(assessor.calls) == 1


@pytest.mark.parametrize("scenario,outcome", [("normal", "no-concern"), ("gap", "insufficient-evidence")])
def test_normal_and_gap_do_not_fabricate_cases_or_notices(scenario, outcome):
    service, _, uploads, assessor, sends, _, jobs = setup(outcome=outcome)
    value = service.start(ACTOR, body(scenario))
    jobs[0]()
    receipt = service.read(value["run"]["runId"])
    assert receipt["execution"]["assessmentStatus"] == outcome
    assert receipt["execution"]["cases"] == receipt["execution"]["notifications"] == []
    assert not sends and len(uploads[0]["records"]) == (3 if scenario == "gap" else 6)
    if scenario == "gap":
        assert not assessor.calls


def test_queue_only_notice_cannot_escape_generic_sender_or_poller():
    service, store, _, _, sends, _, jobs = setup(queue_only=True)
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    notice = service.read(value["run"]["runId"])["execution"]["notifications"][0]
    assert notice["status"] == "queued-held" and notice["attempts"] == 0
    # Even a later enabled generic sender cannot consume targeted notices.
    assert service.workflow.deliver(service.runtime.sender)["status"] == "idle"
    assert service.workflow.poll(service.runtime.sender)["status"] == "idle"
    assert not sends
    state = store.read_existing(UTILITY)
    state["notifications"][notice["messageId"]]["held"] = False
    assert not service.workflow.notification_allowed(state, state["notifications"][notice["messageId"]])


def test_preflight_recipient_context_and_active_run_fail_before_another_upload():
    service, _, uploads, _, _, _, _ = setup()
    with pytest.raises(ValueError, match="recipient"):
        service.start(ACTOR, {**body(), "recipient": "not-approved@example.test"})
    assert not uploads
    service.workflow.context_provider.damage = "unreviewed"
    with pytest.raises(WorkflowUnavailable, match="readiness"):
        service.start(ACTOR, body())
    assert not uploads
    service.workflow.context_provider.damage = None
    service.start(ACTOR, body())
    with pytest.raises(WorkflowConflict, match="active or held"):
        service.start(ACTOR, body())
    assert len(uploads) == 1


def test_missing_ingestion_and_assessor_failure_never_replay_or_send():
    service, _, uploads, assessor, sends, _, jobs = setup()
    value = service.start(ACTOR, body())
    service.source.evidence._query = lambda query: []
    jobs[0]()
    receipt = service.read(value["run"]["runId"])
    assert receipt["execution"]["status"] == "expired" and not assessor.calls and not sends
    assert len(uploads) == 1
    service, _, uploads, assessor, sends, _, jobs = setup()
    assessor.failure = True
    value = service.start(ACTOR, body())
    jobs[0]()
    assert service.read(value["run"]["runId"])["execution"]["status"] == "expired"
    assert len(assessor.calls) == len(uploads) == 1 and not sends


def test_duplicate_run_keeps_one_upload_and_one_task():
    service, store, uploads, _, _, _, _ = setup()
    payload = body()
    service.start(ACTOR, payload)
    with pytest.raises(WorkflowConflict):
        service.start(ACTOR, payload)
    assert len(uploads) == len(store.read_existing(UTILITY)["tasks"]) == 1


def test_unknown_send_is_never_replayed_and_unrelated_outbox_is_untouched():
    service, store, _, _, sends, _, jobs = setup()
    unrelated = {"messageId": "55555555-2222-4333-8444-555555555555", "concernId": "old-case",
                 "utilityId": UTILITY, "recipient": APPROVED_RECIPIENT, "kind": "potential-concern",
                 "severity": "low", "status": "pending", "attempts": 0, "lease": None}
    store.mutate(UTILITY, lambda state: state["notifications"].update({unrelated["messageId"]: unrelated}))
    def send(entry):
        sends.append(entry)
        raise RuntimeError("Timeout after possible service acceptance")
    service.runtime.sender.send = send
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    receipt = service.read(value["run"]["runId"])
    assert receipt["execution"]["notifications"][0]["status"] == "unknown"
    assert store.read_existing(UTILITY)["notifications"][unrelated["messageId"]] == unrelated
    with pytest.raises(WorkflowConflict):
        service._deliver(value["run"]["runId"], receipt["execution"]["taskId"],
                         [receipt["execution"]["notifications"][0]["messageId"]])
    assert len(sends) == 2 and len({entry["messageId"] for entry in sends}) == 2
    assert receipt["execution"]["pipelineStage"] == "finished"


def test_recipient_change_after_assessment_holds_before_send():
    service, _, _, _, sends, _, jobs = setup()
    execute = service.workflow.execute_test
    def changed(task_id):
        value = execute(task_id)
        service.workflow.context_provider.policy["notifications"]["recipients"] = ["changed@example.test"]
        return value
    service.workflow.execute_test = changed
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    receipt = service.read(value["run"]["runId"])
    assert not sends and receipt["execution"]["notifications"][0]["status"] == "queued-held"
    assert "changed before send" in receipt["execution"]["notificationError"]


def test_reused_case_does_not_force_a_second_notice_or_change_first_snapshot():
    from datetime import timedelta
    service, _, _, _, sends, _, jobs = setup()
    first = service.start(ACTOR, body("concern"))
    jobs.pop(0)()
    original = deepcopy(service.read(first["run"]["runId"])["execution"]["cases"])
    later = lambda: NOW + timedelta(seconds=61)
    service.source.clock = service.workflow.clock = service.workflow.context_provider.clock = later
    second = service.start(ACTOR, {**body("concern"), "previousRunId": first["run"]["runId"]})
    jobs.pop(0)()
    receipt = service.read(second["run"]["runId"])
    assert receipt["execution"]["cases"][0]["creation"] == "existing"
    assert not receipt["execution"]["notifications"] and len(sends) == 2
    assert service.read(first["run"]["runId"])["execution"]["cases"] == original


def test_execution_role_is_separate_from_ingestion_assignment_and_get_is_read_only():
    service, _, uploads, _, _, _, jobs = setup()
    class Reader:
        def identity(self, token, **kwargs):
            return ACTOR
        def claims(self, token, scope, role):
            if token != "administrator":
                raise jwt.InvalidTokenError("No execution role")
            return {}
    app = create_admin_app(settings(), SimpleNamespace(), {ACTOR: {UTILITY: ["view", "test-generate"]}},
                           reader=Reader())
    app.config["SYNTHETIC_EXECUTION"] = service
    client = app.test_client()
    path = f"/api/configuration/utilities/{UTILITY}/synthetic-workflow"
    def headers(token="administrator"):
        return {"Authorization": "Bearer " + token, "Origin": settings().origin}
    assert client.post(path, json=body(), base_url=settings().origin,
                       headers=headers("ingestion-only")).status_code == 403
    assert not uploads
    assert client.post(path, json=body(), base_url=settings().origin,
                       headers={"Authorization": "Bearer administrator"}).status_code == 403
    assert client.post(path.replace(UTILITY, "utility-sync"), json=body(), base_url=settings().origin,
                       headers=headers()).status_code == 403
    result = client.get(path, base_url=settings().origin, headers=headers("ingestion-only"))
    assert result.status_code == 200 and result.json["executionAuthority"] is False
    assert not uploads and not jobs


def test_exact_ingestion_is_required_and_expired_task_reads_never_resume_execution():
    from datetime import timedelta
    service, store, _, assessor, sends, _, jobs = setup()
    value = service.start(ACTOR, body())
    task_id = value["execution"]["taskId"]
    with pytest.raises(WorkflowConflict):
        service.workflow.execute_test(task_id)
    with pytest.raises(WorkflowConflict):
        service.workflow.confirm_test_ingestion(task_id, [])
    later = lambda: NOW + timedelta(seconds=1801)
    service.workflow.clock = service.source.clock = service.workflow.context_provider.clock = later
    before = deepcopy(store.read_existing(UTILITY))
    receipt = service.read(value["run"]["runId"])
    assert receipt["execution"]["interrupted"] and receipt["execution"]["terminal"]
    assert store.read_existing(UTILITY) == before and not assessor.calls and not sends
    assert len(jobs) == 1


def test_policy_change_between_outbox_claim_and_send_holds_without_service_submission():
    service, _, _, _, sends, _, jobs = setup()
    deliver = service.workflow.deliver
    def changed(*args, **kwargs):
        service.workflow.context_provider.policy["notifications"]["recipients"] = ["changed@example.test"]
        return deliver(*args, **kwargs)
    service.workflow.deliver = changed
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    task = service.read(value["run"]["runId"])["execution"]
    assert not sends and task["notifications"][0]["held"]
    assert "changed at send" in task["notifications"][0]["reason"]
    assert "send-time readiness" in task["notificationError"]


@pytest.mark.parametrize("missing", ["model", "history", "procedures", "budget", "future-activation"])
def test_full_prerequisite_failure_prevents_upload_and_model_calls(missing):
    service, store, uploads, assessor, sends, _, _ = setup()
    if missing == "model":
        service.pipeline.models["exposureAssessment"].utility = "utility-sync"
    elif missing == "history":
        query = service.source.evidence.historical_window
        service.source.evidence.historical_window = lambda *args: {**query(*args), "truncated": True}
    elif missing == "procedures":
        joined = service.pipeline.context.read_followup_context
        service.pipeline.context.read_followup_context = lambda *args: {
            **joined(*args), "utilityIQ": {**joined(*args)["utilityIQ"], "knowledgeStatus": "partial"}}
    elif missing == "budget":
        store.mutate(UTILITY, lambda state: state["assessmentDays"].update({NOW.date().isoformat(): 128}))
    else:
        from datetime import timedelta
        service.pipeline.configuration["activatedAt"] = (NOW + timedelta(minutes=1)).isoformat()
    with pytest.raises(WorkflowUnavailable):
        service.start(ACTOR, body("concern"))
    assert not uploads and not assessor.calls and not sends and not store.read_existing(UTILITY)["tasks"]


def test_full_budget_is_reserved_before_upload_and_not_consumed_twice():
    service, store, uploads, _, _, _, jobs = setup()
    upload = service.source.uploader.upload
    def checked(plan):
        state = store.read_existing(UTILITY)
        assert state["assessmentDays"][NOW.date().isoformat()] == service.pipeline.model_budget
        assert next(iter(state["tasks"].values()))["modelBudget"]["remaining"] == service.pipeline.model_budget
        upload(plan)
    service.source.uploader.upload = checked
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    state = store.read_existing(UTILITY)
    assert state["assessmentDays"][NOW.date().isoformat()] == service.pipeline.model_budget
    assert state["tasks"][value["execution"]["taskId"]]["modelBudget"]["remaining"] == 0
    assert len(uploads) == 1


def test_final_unknown_does_not_resend_or_hide_actual_full_findings():
    service, _, _, _, sends, _, jobs = setup()
    send = service.runtime.sender.send
    def uncertain(entry):
        if entry["kind"] == service.pipeline.notice_kind:
            sends.append(entry)
            raise RuntimeError("Final service acceptance unknown")
        return send(entry)
    service.runtime.sender.send = uncertain
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    task = service.read(value["run"]["runId"])["execution"]
    assert [row["status"] for row in task["notifications"]] == ["submitted", "unknown"]
    assert task["pipelineStage"] == "finished" and task["humanReview"]["status"] == "pending"
    with pytest.raises(WorkflowConflict):
        service._deliver(value["run"]["runId"], task["taskId"], [task["notifications"][1]["messageId"]])
    assert len(sends) == 2


def test_actual_manual_review_is_exact_case_bound_observable_and_cannot_replay():
    service, _, _, _, _, _, jobs = setup()
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    case_id = service.read(value["run"]["runId"])["execution"]["cases"][0]["id"]
    full = service.pipeline.snapshot(case_id)
    assert full["capabilities"]["canReview"]
    reviewed = service.pipeline.review(ACTOR, case_id, full["workflowRevision"], full["sourceSha256"],
        full["followUp"]["findingsSha256"], "approve", True, "Fixture human reviewed the exact advisory draft")
    assert reviewed["followUp"]["review"]["adoption"] == "not-executed"
    task = service.read(value["run"]["runId"])["execution"]
    assert task["humanReview"]["status"] == "recorded" and task["humanReview"]["review"]["actorId"] == ACTOR
    with pytest.raises(FollowupConflict):
        service.pipeline.review(ACTOR, case_id, full["workflowRevision"], full["sourceSha256"],
            full["followUp"]["findingsSha256"], "approve", True, "No duplicate approval")


def test_review_route_requires_independent_grant_csrf_and_exact_saved_findings():
    service, _, _, _, _, _, jobs = setup()
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    case_id = service.read(value["run"]["runId"])["execution"]["cases"][0]["id"]
    class Reader:
        def identity(self, token, **kwargs):
            return ACTOR
    app = create_admin_app(settings(), SimpleNamespace(), {ACTOR: {UTILITY: ["view", "test-generate"]}},
                           reader=Reader())
    app.config["SYNTHETIC_EXECUTION"] = service
    client = app.test_client()
    path = f"/api/configuration/utilities/{UTILITY}/monitoring-case-workflow/{case_id}"
    headers = {"Authorization": "Bearer fixture", "Origin": settings().origin}
    full = client.get(path, base_url=settings().origin, headers=headers)
    assert full.status_code == 200
    review = {"expectedRevision": full.json["workflowRevision"], "sourceSha256": full.json["sourceSha256"],
        "findingsSha256": full.json["followUp"]["findingsSha256"], "decision": "approve",
        "contentReviewed": True, "note": "Fixture human review"}
    assert client.post(path + "/review", json=review, base_url=settings().origin, headers=headers).status_code == 403
    app = create_admin_app(settings(), SimpleNamespace(), {ACTOR: {UTILITY: ["view", "approve"]}}, reader=Reader())
    app.config["SYNTHETIC_EXECUTION"] = service
    client = app.test_client()
    assert client.post(path + "/review", json=review, base_url=settings().origin,
                       headers={"Authorization": "Bearer fixture"}).status_code == 403
    result = client.post(path + "/review", json=review, base_url=settings().origin, headers=headers)
    assert result.status_code == 200


def test_duplicate_worker_cannot_reassess_send_or_damage_completed_receipts():
    service, _, uploads, assessor, sends, _, jobs = setup()
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    before = service.read(value["run"]["runId"])["execution"]
    jobs[0]()
    after = service.read(value["run"]["runId"])["execution"]
    assert after == before and len(uploads) == len(assessor.calls) == 1 and len(sends) == 2


def test_model_binding_change_blocks_review_without_discarding_saved_findings():
    service, _, _, _, _, _, jobs = setup()
    value = service.start(ACTOR, body("concern"))
    jobs[0]()
    task = service.read(value["run"]["runId"])["execution"]
    case_id = task["cases"][0]["id"]
    full = service.pipeline.snapshot(case_id)
    service.pipeline.models["exposureAssessment"].agent_version = "2"
    blocked = service.read(value["run"]["runId"])["execution"]
    assert blocked["humanReview"]["status"] == "blocked" and blocked["followup"]["stages"] == task["followup"]["stages"]
    with pytest.raises(FollowupUnavailable):
        service.pipeline.review(ACTOR, case_id, full["workflowRevision"], full["sourceSha256"],
            full["followUp"]["findingsSha256"], "approve", True, "Changed model binding is not approved")


def test_shutdown_during_after_window_does_not_invoke_or_fake_full_stages():
    service, _, _, _, sends, _, jobs = setup()
    value = service.start(ACTOR, body("concern"))
    service.wait = lambda seconds: service.runtime.stopping.set()
    jobs[0]()
    task = service.read(value["run"]["runId"])["execution"]
    assert task["pipelineStage"] == "held" and not task["followup"]["stages"]
    assert task["humanReview"]["status"] == "not-recorded" and len(sends) == 1


def test_concurrent_workers_share_one_durable_claim_and_one_notice_per_kind():
    from concurrent.futures import ThreadPoolExecutor
    service, _, uploads, assessor, sends, _, jobs = setup()
    value = service.start(ACTOR, body("concern"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: jobs[0](), range(2)))
    task = service.read(value["run"]["runId"])["execution"]
    assert task["pipelineStage"] == "finished" and not task["error"]
    assert len(uploads) == len(assessor.calls) == 1 and len(sends) == 2
    assert all(row["attempts"] == 1 for row in task["notifications"])


def test_policy_disabled_after_upload_does_not_mutate_global_monitoring_visibility():
    service, store, _, assessor, sends, _, jobs = setup()
    value = service.start(ACTOR, body("concern"))
    before = deepcopy(store.read_existing(UTILITY)["visibility"])
    service.workflow.context_provider.policy["monitoring"]["enabled"] = False
    jobs[0]()
    assert store.read_existing(UTILITY)["visibility"] == before
    assert not assessor.calls and not sends
    assert service.read(value["run"]["runId"])["execution"]["status"] == "expired"
