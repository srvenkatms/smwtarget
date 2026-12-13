"""Offline Coach fixtures, not approved procedures or live operator acceptance."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import timedelta
import json

import pytest

from target.cyber_impact_runtime import CyberImpactRuntime
from target.evidence import UTILITY
from target.monitoring_email import RECIPIENT
from target.monitoring_foundry import AssessmentUnavailable
from target.operator_coach import OperatorCoach, OperatorCoachAssessor
from test_failed_signins import (
    followup_agent, published_followup_procedure, queue_followup, setup,
)
from test_monitoring_context import NOW, WORKSPACE
from test_monitoring_workflow import MemoryContainer


def ready(*, procedures=True, missing_process=False, change=None, fail=False):
    impact, source, review, native = setup(missing_process=missing_process, notifications=False)
    document = published_followup_procedure(impact) if procedures else None
    followup_agent(impact)
    task = queue_followup(impact)
    assert impact.tick()["status"] == "completed"
    model = OperatorCoachAssessor(
        "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        None, agent_version="2", workspace=WORKSPACE)
    calls = []
    def invoke(payload):
        body = json.loads(payload)
        calls.append(body)
        packet = json.loads(body["input"][0]["content"])
        doc = packet["utilityIQ"]["knowledge"][0]["document"]
        result = {"outcome": "guidance", "references": [{
            "documentId": doc["documentId"], "version": doc["version"], "contentSha256": doc["contentSha256"],
            "evidenceIds": packet["assessment"]["evidenceIds"][:1]}]}
        if change:
            change(result)
        if fail:
            raise AssessmentUnavailable("Fixture unknown Coach response")
        return {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(result)}]}]}
    model._invoke = invoke
    coach = OperatorCoach(impact, model, enabled=True)
    impact.operator_coach = coach
    return impact, coach, model, calls, document, task, review, native


def test_coach_prioritizes_bound_references_and_retains_complete_approved_text_without_generated_commands():
    impact, coach, _, calls, document, task, review, native = ready()
    before = impact.store.read(UTILITY)
    impact.store.container.conflicts = 1
    assert coach.tick()["status"] == "completed"
    assert coach.tick()["status"] == "idle" and len(calls) == 1
    body = calls[0]
    assert body["agent_reference"] == {"type": "agent_reference", "name": "target-operator-coach", "version": "2"}
    assert body["store"] is False and "tools" not in body
    packet = json.loads(body["input"][0]["content"])
    assert packet["assessmentTaskId"] == task["id"] and packet["caseId"] == task["caseId"]
    assert packet["assetIds"] and packet["utilityIQ"]["context"]["relationships"]
    case = impact.failed_signins.status()["cases"][0]
    status = case["operatorCoaching"]
    step = status["result"]["checklist"][0]
    assert status["status"] == "completed" and status["agentVersion"] == "2"
    assert step["document"] == document
    assert step["instruction"] == "Review this complete approved procedure with an authorized operator."
    assert step["evidenceIds"] == packet["assessment"]["evidenceIds"][:1]
    assert "reservation" not in status and "lease" not in status
    assert "operatorCoaching" not in case["assessment"]
    after = impact.store.read(UTILITY)
    assert after["tasks"][task["id"]]["result"] == before["tasks"][task["id"]]["result"]
    assert after["notifications"] == before["notifications"]
    assert sum(after["assessmentDays"].values()) == sum(before["assessmentDays"].values()) + 1
    assert review.read(native["id"]) == native


@pytest.mark.parametrize("missing", ["procedures", "process"])
def test_missing_procedures_or_impact_evidence_discloses_gaps_without_a_coach_call(missing):
    impact, coach, _, calls, _, _, _, _ = ready(
        procedures=missing != "procedures", missing_process=missing == "process")
    count = sum(impact.store.read(UTILITY)["assessmentDays"].values())
    assert coach.tick()["status"] == "guidance-unavailable"
    state = impact.failed_signins.status()["cases"][0]["operatorCoaching"]
    assert state["result"]["checklist"] == []
    assert ("approved-procedures-unavailable" if missing == "procedures" else
            "insufficient-assessment-evidence") in state["result"]["gaps"]
    assert not calls and sum(impact.store.read(UTILITY)["assessmentDays"].values()) == count
    assert coach.tick()["status"] == "idle"


@pytest.mark.parametrize("damage", ["instruction", "foreign-document", "version", "hash", "citation",
                                   "duplicate", "empty-evidence", "extra-output", "unknown"])
def test_model_cannot_invent_actions_or_unbound_references_and_unknown_calls_never_retry(damage):
    def change(result):
        entry = result["references"][0]
        if damage == "instruction":
            entry["instruction"] = "Unapproved fixture instruction."
        elif damage == "foreign-document":
            entry["documentId"] = "foreign-document"
        elif damage == "version":
            entry["version"] = "99.0.0"
        elif damage == "hash":
            entry["contentSha256"] = "b" * 64
        elif damage == "citation":
            entry["evidenceIds"] = ["foreign-event"]
        elif damage == "duplicate":
            result["references"].append(deepcopy(entry))
        elif damage == "empty-evidence":
            entry["evidenceIds"] = []
        elif damage == "extra-output":
            result["summary"] = "Unbound fixture claims."
    impact, coach, _, calls, _, task, _, _ = ready(change=change, fail=damage == "unknown")
    count = sum(impact.store.read(UTILITY)["assessmentDays"].values())
    assert coach.tick()["status"] == "unknown"
    assert coach.tick()["status"] == "idle" and len(calls) == 1
    state = impact.store.read(UTILITY)["tasks"][task["id"]]["operatorCoaching"]
    assert state["result"] is None and state["reservation"]
    assert sum(impact.store.read(UTILITY)["assessmentDays"].values()) == count + 1


def test_agent_can_decline_applicability_without_claiming_safety():
    def change(result):
        result.update(outcome="not-applicable", references=[])
    impact, coach, _, calls, _, _, _, _ = ready(change=change)
    assert coach.tick()["status"] == "completed" and len(calls) == 1
    result = impact.failed_signins.status()["cases"][0]["operatorCoaching"]["result"]
    assert result["outcome"] == "not-applicable" and not result["checklist"]
    assert any("safety" in item for item in result["limitations"])


@pytest.mark.parametrize("when", ["before-call", "during-call", "after-call"])
def test_changed_procedure_binding_suppresses_stale_coaching(when):
    impact, coach, model, calls, document, _, _, _ = ready()
    def change():
        document["content"] += " Fixture changed approval-bound text."
    invoke = model._invoke
    if when == "before-call":
        change()
    elif when == "during-call":
        def mutate(payload):
            result = invoke(payload)
            change()
            return result
        model._invoke = mutate
    assert coach.tick()["status"] == {
        "before-call": "unavailable", "during-call": "stale", "after-call": "completed"}[when]
    if when == "after-call":
        change()
    status = impact.failed_signins.status()["cases"][0]["operatorCoaching"]
    assert status["result"] is None
    if when != "before-call":
        assert status["visibility"] == "stale-coaching-result-suppressed"
    assert len(calls) == (0 if when == "before-call" else 1)


@pytest.mark.parametrize("damage", ["agent-pin", "assessment", "disabled"])
def test_completed_coaching_is_hidden_when_its_agent_evidence_or_gate_changes(damage):
    impact, coach, model, _, _, task, _, _ = ready()
    assert coach.tick()["status"] == "completed"
    if damage == "agent-pin":
        model.agent_version = "3"
    elif damage == "assessment":
        impact.store.mutate(UTILITY, lambda body: body["tasks"][task["id"]]["result"].update(
            summary="Fixture changed historical assessment."))
    else:
        impact.operator_coach = None
    assert impact.failed_signins.status()["cases"][0]["operatorCoaching"]["result"] is None


def test_shared_daily_limit_does_not_make_or_reserve_an_extra_call():
    impact, coach, _, calls, _, task, _, _ = ready()
    impact.store.mutate(UTILITY, lambda body: body["assessmentDays"].update({NOW.date().isoformat(): 128}))
    assert coach.tick()["status"] == "held" and not calls
    state = impact.store.read(UTILITY)["tasks"][task["id"]]["operatorCoaching"]
    assert state["error"] == "daily-assessment-cap-reached" and state["reservation"] is None


def test_coach_concurrent_work_cap_holds_the_thirty_third_call_without_reserving_budget():
    impact, coach, _, calls, _, task, _, _ = ready()
    before = impact.store.read(UTILITY)["assessmentDays"]
    def fill(body):
        for index in range(32):
            body["tasks"][f"fixture-running-coach-{index}"] = {
                "status": "completed", "operatorCoaching": {"status": "running", "reservation": f"fixture-{index}",
                    "lease": {"until": (NOW + timedelta(minutes=5)).isoformat()}}}
    impact.store.mutate(UTILITY, fill)
    assert coach.tick()["status"] == "held" and not calls
    saved = impact.store.read(UTILITY)
    assert saved["tasks"][task["id"]]["operatorCoaching"]["error"] == "coach-backlog-capacity-reached"
    assert saved["assessmentDays"] == before


def test_competing_coach_workers_reserve_only_one_model_call():
    impact, coach, _, calls, _, _, _, _ = ready()
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: coach.tick(), range(2)))
    assert len(calls) == 1
    assert impact.failed_signins.status()["cases"][0]["operatorCoaching"]["status"] == "completed"


def test_expired_running_coach_call_is_unknown_and_never_resubmitted():
    impact, coach, _, calls, _, task, _, _ = ready()
    record = {"status": "running", "agentVersion": "2", "result": None, "reservation": "old-worker",
              "lease": {"until": NOW.isoformat()}}
    impact.store.mutate(UTILITY, lambda body: body["tasks"][task["id"]].update(operatorCoaching=record))
    assert coach.tick()["status"] == "idle" and not calls
    assert impact.store.read(UTILITY)["tasks"][task["id"]]["operatorCoaching"]["status"] == "unknown"


def test_lease_expiring_during_model_response_is_held_without_publishing_a_checklist():
    impact, coach, model, calls, _, task, _, _ = ready()
    invoke = model._invoke
    def slow(payload):
        result = invoke(payload)
        impact.clock = lambda: NOW + timedelta(minutes=6)
        return result
    model._invoke = slow
    assert coach.tick()["status"] == "unknown" and len(calls) == 1
    assert impact.store.read(UTILITY)["tasks"][task["id"]]["operatorCoaching"]["result"] is None


def test_lease_expiring_while_revalidating_sources_cannot_submit_a_model_request(monkeypatch):
    impact, coach, _, calls, _, task, _, _ = ready()
    read, count = coach._packet, []
    def slow(task):
        packet = read(task)
        count.append(True)
        if len(count) == 2:
            impact.clock = lambda: NOW + timedelta(minutes=6)
        return packet
    monkeypatch.setattr(coach, "_packet", slow)
    assert coach.tick()["status"] == "unknown" and not calls
    assert impact.store.read(UTILITY)["tasks"][task["id"]]["operatorCoaching"]["result"] is None


@pytest.mark.parametrize("damage", ["foreign-utility", "unapproved", "budget", "tool"])
def test_coach_transport_rejects_bad_scope_unapproved_content_large_inputs_and_tools(damage):
    impact, coach, model, calls, _, task, _, _ = ready()
    packet = coach._packet(impact.store.read(UTILITY)["tasks"][task["id"]])
    if damage == "foreign-utility":
        packet["utilityIQ"]["utilityId"] = "foreign"
    elif damage == "unapproved":
        packet["utilityIQ"]["knowledge"][0]["document"]["approvalVerified"] = False
    elif damage == "budget":
        packet["assessment"]["summary"] = "x" * 64_000
    else:
        model._invoke = lambda raw: {"status": "completed", "output": [{"type": "function_call"}]}
    with pytest.raises((ValueError, AssessmentUnavailable)):
        model.evaluate(packet)
    assert not calls


def test_runtime_keeps_coach_opt_in_and_does_not_construct_it_when_paused(monkeypatch):
    from target import cyber_impact_runtime as module
    impact, source, review, _ = setup(notifications=False)
    followup_agent(impact)
    container = MemoryContainer()
    container.document_id = "cyber-impact"
    monkeypatch.setattr(module, "PrivateWorkflowContainer", lambda *args, **kwargs: container)
    configured = {"enabled": True, "notificationsEnabled": False,
        "agentEndpoint": "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        "agentVersion": "", "emailEndpoint": "", "senderAddress": "", "recipient": RECIPIENT,
        "failedSignInConfigurationVersion": 2, "operatorCoachEnabled": True, "operatorCoachAgentVersion": "2"}
    runtime = CyberImpactRuntime(configured, "fixture", None, review, source,
                                monitoring_assessor=impact.monitoring_assessor)
    assert runtime.thread is None and runtime.workflow.operator_coach.enabled
    for changed in ({**configured, "operatorCoachEnabled": "true"},
                    {**configured, "operatorCoachAgentVersion": ""},
                    {**configured, "operatorCoachAgentVersion": "latest"},
                    {**configured, "failedSignInConfigurationVersion": 0}):
        with pytest.raises(ValueError):
            CyberImpactRuntime(changed, "fixture", None, review, source,
                               monitoring_assessor=impact.monitoring_assessor)
    monkeypatch.setattr(module, "OperatorCoachAssessor", lambda *a, **k: pytest.fail("No disabled Coach"))
    assert CyberImpactRuntime({**configured, "enabled": False}, "fixture", None, review, source
                              ).workflow.operator_coach is None
    assert CyberImpactRuntime({**configured, "operatorCoachEnabled": False}, "fixture", None, review, source,
                              monitoring_assessor=impact.monitoring_assessor).workflow.operator_coach is None


def test_runtime_processes_coach_on_existing_completed_case_without_reassessing_or_notifying(monkeypatch):
    from target import cyber_impact_runtime as module
    impact, _, model, calls, _, _, review, native = ready()
    container = impact.store.container
    container.document_id = "cyber-impact"
    monkeypatch.setattr(module, "PrivateWorkflowContainer", lambda *a, **k: container)
    monkeypatch.setattr(module, "CyberImpactAssessor", lambda *a, **k: impact.assessor)
    monkeypatch.setattr(module, "OperatorCoachAssessor", lambda *a, **k: model)
    before = impact.store.read(UTILITY)
    configured = {"enabled": True, "notificationsEnabled": False,
        "agentEndpoint": "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        "agentVersion": "4", "emailEndpoint": "", "senderAddress": "", "recipient": RECIPIENT,
        "failedSignInConfigurationVersion": 3, "failedSignInAssessmentMode": "pinned-foundry-agent",
        "operatorCoachEnabled": True, "operatorCoachAgentVersion": "2"}
    runtime = CyberImpactRuntime(configured, "fixture", None, review, impact.evidence,
                                clock=lambda: NOW, monitoring_assessor=impact.monitoring_assessor)
    assert runtime.tick_once() == {"status": "idle", "operatorCoach": {"status": "completed"}}
    assert runtime.tick_once() == {"status": "idle", "operatorCoach": {"status": "idle"}}
    assert len(calls) == 1 and runtime.thread is None
    after = impact.store.read(UTILITY)
    assert after["notifications"] == before["notifications"]
    assert len(after["cases"]) == len(before["cases"]) and len(after["tasks"]) == len(before["tasks"])
    assert review.read(native["id"]) == native
