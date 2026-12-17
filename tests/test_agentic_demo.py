"""Part 1 unit integration: simulated transports, never live model or inbox proof."""
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path

import pytest

from target.case_advisory_agents import CaseAdvisoryAgents
from target.cyber_impact_runtime import CyberImpactRuntime
from target.evidence import UTILITY, normalize, utc
from target.exposure_assessor import ExposureAssessor
from target.monitoring_foundry import AssessmentUnavailable
from target.monitoring_state import WorkflowCapacity
from target.operator_coach import OperatorCoach, OperatorCoachAssessor
from target.response_coordinator_foundry import ResponseCoordinatorAssessor
from test_exposure_assessor import candidate as exposure_candidate
from test_failed_signins import followup_agent, published_followup_procedure, sender, setup
from test_monitoring_context import NOW, WORKSPACE

ENDPOINT = "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring"


def configuration():
    return {
        "enabled": True, "notificationsEnabled": True, "agentEndpoint": ENDPOINT, "agentVersion": "4",
        "emailEndpoint": "fixture", "senderAddress": "fixture", "recipient": "srvenkat@microsoft.com",
        "failedSignInConfigurationVersion": 3, "failedSignInAssessmentMode": "pinned-foundry-agent",
        "operatorCoachEnabled": True, "operatorCoachAgentVersion": "2",
        "agenticFollowup": {"enabled": True, "coordinatorAgentVersion": "1", "exposureAgentVersion": "2",
                           "dailyLimit": 4, "activationWindow": {
                               "start": (NOW - timedelta(minutes=10)).isoformat(),
                               "end": (NOW + timedelta(minutes=30)).isoformat()}},
    }


def runtime(monkeypatch, *, missing=False, limit=4, failure=None, during=None, review_incomplete=False):
    from target import cyber_impact_runtime as module
    impact, evidence, review, native = setup(missing_process=missing)
    procedure = published_followup_procedure(impact)
    impact_model, impact_calls, monitoring_calls = followup_agent(
        impact, outcome="insufficient-evidence" if review_incomplete else
        "no-impact-observed-in-available-evidence")
    calls, sent = [], []
    coach = OperatorCoachAssessor(ENDPOINT, None, agent_version="2", workspace=WORKSPACE)
    coordinator = ResponseCoordinatorAssessor(ENDPOINT, None, agent_version="1", workspace=WORKSPACE)
    exposure = ExposureAssessor(ENDPOINT, None, agent_version="2", workspace=WORKSPACE)
    def invoke(body):
        request = json.loads(body)
        name = request["agent_reference"]["name"]
        packet = json.loads(request["input"][0]["content"])
        calls.append(name)
        if failure == name:
            raise AssessmentUnavailable("Fixture unknown inference outcome")
        if name == "target-operator-coach":
            doc = packet["utilityIQ"]["knowledge"][0]["document"]
            result = {"outcome": "guidance", "references": [{
                "documentId": doc["documentId"], "version": doc["version"],
                "contentSha256": doc["contentSha256"],
                "evidenceIds": packet["assessment"]["evidenceIds"][:1]}]}
        elif name == "target-response-coordinator":
            assert packet["admission"] == "automatic-triage"
            assert packet["coordination"]["owner"] is None and packet["coordination"]["acknowledged"] is False
            result = {"outcome": "coordination-brief",
                      "summary": "Fixture advisory brief; human ownership and response approval still required.",
                      "evidenceIds": packet["source"]["evidenceIds"][:1], "followUpMinutes": 15}
        else:
            result = exposure_candidate(packet)
        if during and name == "target-response-coordinator":
            during(impact)
        return {"status": "completed", "output": [{"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": json.dumps(result)}]}]}
    for model in (coach, coordinator, exposure):
        model._invoke = invoke
    container = impact.store.container
    container.document_id = "cyber-impact"
    monkeypatch.setattr(module, "PrivateWorkflowContainer", lambda *args, **kwargs: container)
    def historical_model(*args, **kwargs):
        impact_model.incomplete_history_agent_version = kwargs["incomplete_history_agent_version"]
        return impact_model
    monkeypatch.setattr(module, "CyberImpactAssessor", historical_model)
    monkeypatch.setattr(module, "OperatorCoachAssessor", lambda *args, **kwargs: coach)
    monkeypatch.setattr("target.response_coordinator_foundry.ResponseCoordinatorAssessor",
                        lambda *args, **kwargs: coordinator)
    monkeypatch.setattr("target.exposure_assessor.ExposureAssessor", lambda *args, **kwargs: exposure)
    monkeypatch.setattr(module, "AcsEmailSender", lambda *args, **kwargs: sender(sent))
    settings = configuration()
    settings["agenticFollowup"]["dailyLimit"] = limit
    settings["reviewIncompleteHistory"] = review_incomplete
    if review_incomplete:
        settings["incompleteHistoryAgentVersion"] = "2"
    result = CyberImpactRuntime(settings, "fixture", None, review, evidence,
                               monitoring_assessor=impact.monitoring_assessor, clock=lambda: NOW)
    return result, calls, impact_calls, monitoring_calls, sent, native, procedure


def test_complete_agentic_pipeline_uses_real_classes_and_no_human_attestation(monkeypatch):
    rt, calls, impact_calls, monitoring_calls, sent, native, procedure = runtime(monkeypatch)
    rt.workflow.assessor.incomplete_history_agent_version = "2"
    assert rt.thread is None
    rt.workflow.store.container.conflicts = 1
    result = rt.tick_once()
    assert result["status"] == result["operatorCoach"]["status"] == "completed"
    assert all(item["status"] == "completed" for item in result["agenticFollowup"].values())
    assert calls == ["target-operator-coach", "target-response-coordinator", "target-exposure-assessor"]
    assert len(impact_calls) == len(monitoring_calls) == 1
    assert "text" not in impact_calls[0]
    assert impact_calls[0]["agent_reference"]["version"] == "4"
    assert [item["kind"] for item in sent] == ["cybersecurity-initial", "utility-impact-final"]
    case = rt.workflow.failed_signins.status()["cases"][0]
    assert case["responseCoordination"]["result"]["followUpMinutes"] == 15
    assert case["exposureAssessment"]["result"]["outcome"] == "reviewed-gaps"
    assert case["operatorCoaching"]["result"]["checklist"][0]["document"] == procedure
    assert case["operatorCoaching"]["progress"]["acknowledgement"] is None
    assert "responseCoordination" not in case["assessment"]
    assert "reservation" not in case["responseCoordination"]
    assert rt.workflow.review.read(native["id"]) == native
    assert rt.tick_once()["status"] == "idle"
    assert len(sent) == 2 and len(calls) == 3


@pytest.mark.parametrize("family", ["firewall", "vpn"])
def test_automatic_advice_preserves_owned_security_hash_citations(monkeypatch, family):
    rt, calls, impact_calls, monitoring_calls, sent, native, _ = runtime(
        monkeypatch, missing=True, review_incomplete=True)
    record = rt.workflow.evidence.add_security(family)
    result = rt.tick_once()
    assert result["status"] == "completed"
    assert all(item["status"] == "completed" for item in result["agenticFollowup"].values())
    case = rt.workflow.failed_signins.status()["cases"][0]
    source = rt.workflow.agentic_agents.sources.read(case["id"])
    assert record["eventId"] in source["evidenceIds"]
    assert case["assessment"]["result"]["outcome"] == "insufficient-evidence"
    assert calls == ["target-operator-coach", "target-response-coordinator", "target-exposure-assessor"]
    assert len(impact_calls) == len(monitoring_calls) == 1
    assert [item["kind"] for item in sent] == ["cybersecurity-initial", "utility-impact-final"]
    assert rt.workflow.review.read(native["id"]) == native


@pytest.mark.parametrize("name", ["target-response-coordinator", "target-exposure-assessor"])
def test_unknown_automatic_inference_is_reserved_once_and_does_not_starve_other_agent(monkeypatch, name):
    rt, calls, *_ = runtime(monkeypatch, failure=name)
    result = rt.tick_once()["agenticFollowup"]
    key = "responseCoordination" if name.endswith("coordinator") else "exposureAssessment"
    assert result[key]["status"] == "unknown"
    assert rt.tick_once()["agenticFollowup"][key]["status"] == "idle"
    assert calls.count(name) == 1
    assert rt.workflow.failed_signins.status()["cases"][0][key]["result"] is None


def test_explicit_daily_budget_holds_second_agent_without_an_inference(monkeypatch):
    rt, calls, *_ = runtime(monkeypatch, limit=1)
    result = rt.tick_once()["agenticFollowup"]
    assert result["responseCoordination"]["status"] == "completed"
    assert result["exposureAssessment"]["status"] == "budget-held"
    assert "target-exposure-assessor" not in calls
    state = rt.workflow.store.read(UTILITY)
    assert state["scheduler"]["agenticFollowupDays"] == {NOW.date().isoformat(): 1}
    assert state["assessmentDays"][NOW.date().isoformat()] == 4


def test_changed_case_during_inference_suppresses_advice_without_retry(monkeypatch):
    def mutate(impact):
        impact.store = rt.workflow.store
        impact.store.mutate(UTILITY, lambda document: next(iter(document["cases"].values()))[
            "sourceFinding"]["records"][0]["payload"].update(source="changed-fixture-peer"))
    rt, calls, *_ = runtime(monkeypatch, during=mutate)
    assert rt.tick_once()["agenticFollowup"]["responseCoordination"]["status"] == "stale"
    assert calls.count("target-response-coordinator") == 1


def test_missing_historical_process_is_not_replaced_by_coach_or_safety_claim(monkeypatch):
    rt, calls, impact_calls, _, sent, *_ = runtime(monkeypatch, missing=True)
    result = rt.tick_once()
    assert result["operatorCoach"]["status"] == "completed"
    assert "target-operator-coach" in calls and not impact_calls
    case = rt.workflow.failed_signins.status()["cases"][0]
    assert case["assessment"]["result"]["outcome"] == "insufficient-evidence"
    assert case["operatorCoaching"]["result"]["guidanceScope"] == "local-failed-login-review-only"
    assert case["responseCoordination"]["status"] == "completed"
    assert len(sent) == 2


def test_activation_window_does_not_replay_original_cases_outboxes_or_tasks(monkeypatch):
    rt, calls, impact_calls, monitoring_calls, sent, *_ = runtime(monkeypatch)
    rt.workflow.activation_window["start"] = (NOW - timedelta(minutes=1)).isoformat()
    before = rt.workflow.store.read(UTILITY)
    assert rt.tick_once()["status"] == "idle"
    assert not calls and not impact_calls and not monitoring_calls and not sent
    after = rt.workflow.store.read(UTILITY)
    assert after["cases"] == before["cases"] and after["tasks"] == before["tasks"]
    assert after["notifications"] == before["notifications"]


def test_expired_activation_does_not_read_or_mutate_workflow(monkeypatch):
    rt, calls, *_ = runtime(monkeypatch)
    rt.clock = lambda: NOW + timedelta(hours=1)
    before = deepcopy(rt.workflow.store.container.operations)
    assert rt.tick_once()["status"] == "outside-activation-window"
    assert rt.workflow.store.container.operations == before and not calls


def test_fresh_failure_burst_gets_coach_before_historical_window_is_available(monkeypatch):
    rt, calls, impact_calls, monitoring_calls, sent, *_ = runtime(monkeypatch)
    evidence = rt.workflow.evidence
    later = NOW + timedelta(minutes=6)
    for family in ("audit", "process", "health"):
        for record in evidence.records[family]:
            record["observedAt"] = (utc(record["observedAt"]) + timedelta(minutes=6)).isoformat()
            if family != "audit":
                record["ingestedAt"] = later.isoformat()
    original_query = evidence.historical_window
    def query(utility, family, start, end, retrieved_at):
        body = original_query(utility, family, start, end, retrieved_at)
        if family == "audit":
            body["records"] = [normalize([
                record["eventId"], record["observedAt"], record["ingestedAt"], "hmi", "hmi-audit",
                json.dumps(record["payload"]), ""], WORKSPACE, utc(retrieved_at)) for record in body["records"]]
        return body
    evidence.historical_window = query
    first = rt.tick_once()
    assert first["status"] == "idle" and first["operatorCoach"]["status"] == "completed"
    assert calls == ["target-operator-coach"] and len(monitoring_calls) == 1 and not impact_calls
    assert [item["kind"] for item in sent] == ["cybersecurity-initial"]
    case = rt.workflow.failed_signins.status()["cases"][0]
    assert case["assessment"]["status"] == "pending"
    assert case["operatorCoaching"]["result"]["guidanceScope"] == "local-failed-login-review-only"
    rt.clock = rt.workflow.clock = lambda: later
    assert rt.tick_once()["status"] == "completed"
    assert calls == ["target-operator-coach", "target-response-coordinator", "target-exposure-assessor"]
    assert len(impact_calls) == 1 and len(sent) == 2
    assert "visibility" not in rt.workflow.failed_signins.status()["cases"][0]["operatorCoaching"]


def test_new_activation_leaves_preexisting_case_work_and_emails_untouched(monkeypatch):
    rt, calls, impact_calls, monitoring_calls, sent, *_ = runtime(monkeypatch)
    rt.tick_once()
    def reset_fixture(document):
        for task in document["tasks"].values():
            task.update(status="pending", result=None)
        for entry in document["notifications"].values():
            entry.update(status="pending", attempts=0, lease=None)
    rt.workflow.store.mutate(UTILITY, reset_fixture)
    rt.workflow.activation_window["start"] = (NOW - timedelta(minutes=1)).isoformat()
    before = rt.workflow.store.read(UTILITY)
    counts = len(calls), len(impact_calls), len(monitoring_calls), len(sent)
    assert rt.tick_once()["status"] == "idle"
    after = rt.workflow.store.read(UTILITY)
    assert (len(calls), len(impact_calls), len(monitoring_calls), len(sent)) == counts
    assert all(after[key] == before[key] for key in ("cases", "tasks", "notifications"))


def test_concurrent_workers_reserve_each_automatic_agent_only_once(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    rt, calls, *_ = runtime(monkeypatch)
    agents = rt.workflow.agentic_agents
    rt.workflow.agentic_agents = None
    rt.tick_once()
    rt.workflow.agentic_agents = agents
    entered, release = Event(), Event()
    coordinator = agents.models["responseCoordination"]
    invoke = coordinator._invoke
    def blocked(body):
        entered.set()
        assert release.wait(10)
        return invoke(body)
    coordinator._invoke = blocked
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(agents.tick)
        assert entered.wait(10)
        second = pool.submit(agents.tick)
        assert second.result(timeout=10)["exposureAssessment"]["status"] == "completed"
        release.set()
        assert first.result(timeout=10)["responseCoordination"]["status"] == "completed"
    assert calls.count("target-response-coordinator") == calls.count("target-exposure-assessor") == 1
    assert rt.workflow.store.read(UTILITY)["scheduler"]["agenticFollowupDays"][
        NOW.date().isoformat()] == 2


def test_changed_agent_pin_hides_completed_automatic_advice(monkeypatch):
    rt, *_ = runtime(monkeypatch)
    rt.tick_once()
    rt.workflow.agentic_agents.models["responseCoordination"].agent_version = "99"
    result = rt.workflow.failed_signins.status()["cases"][0]["responseCoordination"]
    assert result["result"] is None and result["visibility"] == "stale-agent-result-suppressed"


def test_window_end_during_monitoring_prevents_later_inference_and_sends(monkeypatch):
    rt, calls, impact_calls, monitoring_calls, sent, *_ = runtime(monkeypatch)
    model = rt.workflow.monitoring_assessor
    invoke = model._invoke
    def expire(body):
        result = invoke(body)
        rt.clock = rt.workflow.clock = lambda: NOW + timedelta(hours=1)
        return result
    model._invoke = expire
    result = rt.tick_once()
    assert result["status"] == result["operatorCoach"]["status"] == "outside-activation-window"
    assert not calls and not impact_calls and len(monitoring_calls) == 1
    assert not sent


@pytest.mark.parametrize("damage", [
    "disabled", "deterministic", "coach", "version", "window", "fixed-window",
    "unbounded-incomplete-review", "invalid-readback", "missing-gap-version", "invalid-gap-version",
    "same-gap-version",
])
def test_automatic_runtime_rejects_incomplete_configuration_before_any_cloud_call(monkeypatch, damage):
    value = configuration()
    if damage == "disabled":
        value["enabled"] = False
        value["notificationsEnabled"] = False
    elif damage == "deterministic":
        value["failedSignInAssessmentMode"] = "deterministic-configured-limits"
    elif damage == "coach":
        value["operatorCoachEnabled"] = False
    elif damage == "version":
        value["agenticFollowup"]["exposureAgentVersion"] = "latest"
    elif damage == "window":
        value["agenticFollowup"]["activationWindow"]["end"] = (NOW + timedelta(hours=3)).isoformat()
    elif damage == "unbounded-incomplete-review":
        value.pop("agenticFollowup")
        value["reviewIncompleteHistory"] = True
    elif damage == "invalid-readback":
        value["savedResultsReadback"] = "true"
    elif damage in ("missing-gap-version", "invalid-gap-version", "same-gap-version"):
        value["reviewIncompleteHistory"] = True
        if damage == "invalid-gap-version":
            value["incompleteHistoryAgentVersion"] = "latest"
        elif damage == "same-gap-version":
            value["incompleteHistoryAgentVersion"] = value["agentVersion"]
    else:
        value["failedSignInWindow"] = {
            "start": (NOW - timedelta(minutes=10)).isoformat(), "end": NOW.isoformat()}
    impact, source, review, _ = setup()
    with pytest.raises(ValueError):
        CyberImpactRuntime(value, "fixture", None, review, source,
                           monitoring_assessor=object(), clock=lambda: NOW)
    assert not source.calls


def test_disabled_example_constructs_no_automatic_agents_or_thread(monkeypatch):
    from target import cyber_impact_runtime as module
    value = json.loads((Path(__file__).resolve().parents[1] /
                        "config" / "agentic-demo-runtime.example.json").read_text())
    impact, source, review, _ = setup()
    impact.store.container.document_id = "cyber-impact"
    monkeypatch.setattr(module, "PrivateWorkflowContainer", lambda *args, **kwargs: impact.store.container)
    rt = CyberImpactRuntime(value, "fixture", None, review, source, clock=lambda: NOW)
    assert rt.workflow.agentic_agents is None
    rt.start()
    assert rt.thread is None and rt.tick_once() == {"status": "disabled"}


def test_explicit_incomplete_review_calls_every_agent_but_preserves_missing_history(monkeypatch):
    rt, calls, impact_calls, monitoring_calls, sent, *_ = runtime(
        monkeypatch, missing=True, review_incomplete=True)
    result = rt.tick_once()
    case = rt.workflow.failed_signins.status()["cases"][0]
    historical = case["assessment"]["result"]
    assert result["status"] == "completed" and len(impact_calls) == len(monitoring_calls) == 1
    assert calls == ["target-operator-coach", "target-response-coordinator", "target-exposure-assessor"]
    assert historical["outcome"] == "insufficient-evidence"
    assert historical["assessmentMethod"] == "pinned-foundry-agent-incomplete-history-review"
    assert historical["agentVersion"] == "2"
    assert "process-during-no-actual-observation" in historical["gaps"]
    assert json.loads(impact_calls[0]["input"][0]["content"])["gaps"] == historical["gaps"]
    assert impact_calls[0]["agent_reference"] == {
        "type": "agent_reference", "name": "target-cyber-impact", "version": "2"}
    assert "text" not in impact_calls[0]
    assert [entry["kind"] for entry in sent] == ["cybersecurity-initial", "utility-impact-final"]
    rt.tick_once()
    assert len(impact_calls) == 1 and len(calls) == 3 and len(sent) == 2


def test_missing_gap_only_pin_fails_before_the_paid_historical_request(monkeypatch):
    rt, _, impact_calls, *_ = runtime(monkeypatch, missing=True, review_incomplete=True)
    rt.workflow.assessor.incomplete_history_agent_version = ""
    assert rt.tick_once()["status"] == "unknown"
    assert not impact_calls


def test_changed_gap_only_pin_cannot_execute_an_already_admitted_task(monkeypatch):
    rt, _, impact_calls, *_ = runtime(monkeypatch, missing=True, review_incomplete=True)
    flow = rt.workflow.failed_signins
    flow.admit((NOW - timedelta(minutes=10)).isoformat(), NOW.isoformat())
    flow.monitor()
    flow.enqueue_assessments()
    task, = rt.workflow.store.read(UTILITY)["tasks"].values()
    assert task["incompleteHistoryAgentVersion"] == "2"
    rt.workflow.assessor.incomplete_history_agent_version = "3"
    assert rt.workflow.tick()["status"] != "completed"
    assert not impact_calls


@pytest.mark.parametrize("outcome", [
    "no-impact-observed-in-available-evidence", "observed-operational-anomaly",
])
def test_incomplete_review_rejects_a_model_impact_claim_and_holds_final_notice(monkeypatch, caplog, outcome):
    rt, _, impact_calls, _, sent, *_ = runtime(monkeypatch, missing=True, review_incomplete=True)
    model = rt.workflow.assessor
    invoke = model._invoke
    def false_success(payload):
        response = invoke(payload)
        candidate = json.loads(response["output"][0]["content"][0]["text"])
        candidate["outcome"] = outcome
        response["output"][0]["content"][0]["text"] = json.dumps(candidate)
        return response
    model._invoke = false_success
    assert rt.tick_once()["status"] == "unknown"
    assert len(impact_calls) == 1
    assert [entry["kind"] for entry in sent] == ["cybersecurity-initial"]
    assert rt.workflow.failed_signins.status()["cases"][0]["assessment"]["result"] is None
    assert "Incomplete history cannot support an impact/no-impact assessment" in caplog.text
    assert "responseSha256=" in caplog.text
    rt.tick_once()
    assert len(impact_calls) == 1 and len(sent) == 1


def test_incomplete_review_keeps_over_budget_evidence_unavailable_and_cites_only_real_trigger(monkeypatch):
    rt, _, impact_calls, *_ = runtime(monkeypatch, review_incomplete=True)
    for _ in range(50):
        rt.workflow.evidence.add_security("linux")["payload"]["message"] = "x" * 4000
    assert rt.tick_once()["status"] == "completed"
    case = rt.workflow.failed_signins.status()["cases"][0]
    result = case["assessment"]["result"]
    packet = json.loads(impact_calls[0]["input"][0]["content"])
    assert "historical-input-budget-exceeded-no-truncation-fallback" in result["gaps"]
    assert result["outcome"] == "insufficient-evidence"
    assert all(not packet[key] for key in ("observations", "audit", "health", "security"))
    assert result["evidenceIds"] == [case["sourceFinding"]["records"][0]["eventId"]]
    assert all(item["recordsRetained"] is False for item in result["coverage"])


def test_paused_explicit_readback_keeps_saved_results_without_inference_or_sends(monkeypatch):
    rt, calls, impact_calls, monitoring_calls, sent, *_ = runtime(monkeypatch)
    rt.tick_once()
    before = rt.workflow.failed_signins.status()["cases"]
    counts = len(calls), len(impact_calls), len(monitoring_calls), len(sent)
    settings = {**configuration(), "enabled": False, "notificationsEnabled": False,
                "savedResultsReadback": True}
    paused = CyberImpactRuntime(settings, "fixture", None, rt.workflow.review, rt.workflow.evidence,
                                clock=lambda: NOW + timedelta(hours=2),
                                monitoring_assessor=rt.workflow.monitoring_assessor)
    paused.start()
    assert paused.thread is None and paused.sender is None
    assert paused.tick_once() == paused.workflow.agentic_agents.tick() == {"status": "disabled"}
    assert paused.workflow.operator_coach.tick() == {"status": "disabled"}
    assert paused.workflow.failed_signins.status()["cases"] == before
    assert (len(calls), len(impact_calls), len(monitoring_calls), len(sent)) == counts


def test_execution_revoked_during_coordinator_suppresses_result_and_never_calls_exposure(monkeypatch):
    rt, calls, *_ = runtime(monkeypatch)
    model = rt.workflow.agentic_agents.models["responseCoordination"]
    invoke = model._invoke
    def revoke(payload):
        response = invoke(payload)
        rt.workflow.enabled = False
        return response
    model._invoke = revoke
    result = rt.tick_once()["agenticFollowup"]
    assert result["responseCoordination"]["status"] == "stale"
    assert result["exposureAssessment"]["status"] == "disabled"
    assert calls == ["target-operator-coach", "target-response-coordinator"]


def test_notification_submission_observes_saved_stage_prerequisites(monkeypatch):
    rt, *_, sent, native, procedure = runtime(monkeypatch)
    send = rt.sender.send_cyber
    def checked(entry):
        document = rt.workflow.store.read(UTILITY)
        case = document["cases"][entry["caseId"]]
        assert case["monitoringAssessment"]["status"] == "completed"
        if entry["kind"] == "utility-impact-final":
            task = document["tasks"][entry["taskId"]]
            assert task["status"] == "completed"
            assert all(task[key]["status"] == "completed" for key in (
                "operatorCoaching", "responseCoordination", "exposureAssessment"))
        return send(entry)
    rt.sender.send_cyber = checked
    rt.tick_once()
    assert len(sent) == 2
