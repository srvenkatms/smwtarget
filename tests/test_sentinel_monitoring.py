import base64
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
from types import SimpleNamespace

import pytest

from target import sentinel_monitoring as s
from target.evidence import UTILITY
from target.monitoring_workflow import APPROVED_RECIPIENT, MonitoringWorkflow
from target.monitoring_state import CosmosWorkflowStore, WorkflowCapacity
from target.utility_config import configuration_digest, encoded
from test_monitoring_workflow import Context, Assessor, MemoryContainer, NOW, frozen_evidence

CASE = "2eb89109-2d72-4aeb-a751-7929fb245e7b"


def reference():
    return {
        "schemaVersion": "1", "utilityId": UTILITY,
        "incidentResourceId": s.SENTINEL_RESOURCE_ID + "/incidents/" + CASE,
        "packetBlob": f"sentinel-iq/packets/{CASE}/{'a' * 64}.json",
        "packetSha256": "b" * 64, "configurationVersion": 1,
        "configurationSha256": "c" * 64, "createdAt": NOW.isoformat(),
    }


def fixture():
    time = [NOW]
    context = Context(lambda: time[0], UTILITY)
    ref = reference()
    ref["configurationSha256"] = configuration_digest(context.policy)
    state = {"next": {"MessageText": base64.b64encode(encoded(ref).encode()).decode()}, "acks": [], "loads": []}
    source = s.SentinelMonitoringSource("sttgtyrdoxikwabeak", None)
    source.receive = lambda: deepcopy(state["next"])
    def ack(message):
        state["acks"].append(message)
        state["next"] = None
    source.acknowledge = ack
    def load(reference, joined, workspace):
        state["loads"].append(deepcopy(reference))
        return {"reference": reference, "nativeFindings": {"incident": {"title": "Failed HMI logins"}}}
    source.load = load
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY])
    assessor = Assessor()
    workflow = MonitoringWorkflow(store, context, assessor, utility=UTILITY,
                                  configuration_version=1, recipient=APPROVED_RECIPIENT,
                                  clock=lambda: time[0], sentinel_source=source)
    return workflow, store, context, assessor, source, state, time, ref


def test_event_runs_inside_existing_cadence_even_when_process_evidence_is_unchanged():
    workflow, store, context, assessor, source, state, time, ref = fixture()
    frozen_evidence(context)
    incoming = state["next"]
    state["next"] = None
    scheduled = workflow.tick()
    assert len(assessor.calls) == 1
    progress = deepcopy(store.read(UTILITY)["scheduler"]["1"]["evidenceProgress"])
    state["next"] = incoming
    time[0] += timedelta(seconds=1)
    event = workflow.tick()
    task = store.read(UTILITY)["tasks"][event["taskId"]]
    assert event["taskId"] != scheduled["taskId"]
    assert len(assessor.calls) == 2 and len(state["acks"]) == 1
    assert task["sentinelTrigger"] == ref and task["assessment"]["outcome"] == "potential-concern"
    assert assessor.calls[-1]["sentinelEvidence"]["reference"] == ref
    assert store.read(UTILITY)["scheduler"]["1"]["evidenceProgress"] == progress
    state["next"] = incoming
    assert workflow.tick()["status"] == "idle"
    assert len(assessor.calls) == 2 and len(state["acks"]) == 2


def test_event_only_mode_admits_no_periodic_tasks_and_still_uses_normal_case_pipeline():
    workflow, store, _, assessor, _, state, _, _ = fixture()
    workflow.scheduled = False
    outcome = workflow.tick()
    document = store.read(UTILITY)
    assert len(document["tasks"]) == len(document["cases"]) == 1
    assert outcome["status"] == "potential-concern" and len(assessor.calls) == 1
    assert "lastSlot" not in document["scheduler"]["1"]
    assert workflow.tick()["status"] == "idle"
    assert len(state["loads"]) == 1


def test_disabled_published_monitoring_does_not_consume_or_call_model():
    workflow, _, context, assessor, source, _, _, _ = fixture()
    context.policy["monitoring"]["enabled"] = False
    source.receive = lambda: pytest.fail("A disabled policy must not receive work")
    assert workflow.tick()["status"] == "disabled"
    assert not assessor.calls


def test_queue_ack_failure_leaves_durable_task_and_redelivery_cannot_duplicate_assessment():
    workflow, store, _, assessor, source, state, _, _ = fixture()
    ack = source.acknowledge
    source.acknowledge = lambda _: (_ for _ in ()).throw(RuntimeError("ack uncertain"))
    with pytest.raises(RuntimeError, match="ack uncertain"):
        workflow.tick()
    assert len(store.read(UTILITY)["tasks"]) == 1 and not assessor.calls
    source.acknowledge = ack
    assert workflow.tick()["status"] == "potential-concern"
    assert len(assessor.calls) == 1 and len(state["acks"]) == 1


def test_daily_cap_and_lease_apply_to_events_without_requeueing_or_model_calls(monkeypatch):
    workflow, store, _, assessor, _, _, _, _ = fixture()
    monkeypatch.setattr("target.monitoring_workflow.DAILY_ASSESSMENT_LIMIT", 0)
    assert workflow.tick()["status"] == "daily-assessment-cap-reached"
    assert len(store.read(UTILITY)["tasks"]) == 1 and not assessor.calls
    assert workflow.signals(UTILITY, 15)["securityFindings"][0]["operational"] == "not-assessed"


def test_due_periodic_admission_cannot_starve_event_when_task_history_fills(monkeypatch):
    workflow, store, _, assessor, _, _, _, _ = fixture()
    monkeypatch.setattr("target.monitoring_workflow.MAX_TASKS", 1)
    assert workflow.tick()["status"] == "potential-concern"
    assert len(assessor.calls) == len(store.read(UTILITY)["tasks"]) == 1


def test_event_only_mode_holds_preexisting_periodic_backlog():
    workflow, store, _, assessor, _, state, time, _ = fixture()
    incoming = state["next"]
    state["next"] = None
    store.mutate(UTILITY, lambda doc: workflow._admit(doc, time[0], workflow.context_provider.policy))
    workflow.scheduled = False
    state["next"] = incoming
    assert workflow.tick()["status"] == "potential-concern"
    assert workflow.tick()["status"] == "idle"
    pending = [task for task in store.read(UTILITY)["tasks"].values() if task["status"] == "pending"]
    assert len(pending) == 1 and "sentinelTrigger" not in pending[0] and len(assessor.calls) == 1


def test_history_capacity_does_not_ack_event(monkeypatch):
    workflow, _, _, assessor, _, state, _, _ = fixture()
    monkeypatch.setattr("target.monitoring_workflow.MAX_TASKS", 0)
    with pytest.raises(WorkflowCapacity):
        workflow.tick()
    assert not state["acks"] and not assessor.calls


def test_bad_packet_is_never_replaced_by_ordinary_iq_assessment_and_retries_are_bounded():
    workflow, store, _, assessor, source, _, time, _ = fixture()
    workflow.scheduled = False
    source.load = lambda *_: (_ for _ in ()).throw(ValueError("hash differs"))
    for expected in ("retry-pending", "retry-pending", "failed"):
        assert workflow.tick()["status"] == expected
        time[0] += timedelta(seconds=1)
    assert not assessor.calls and len(store.read(UTILITY)["tasks"]) == 1
    assert all("decision" not in task for task in store.read(UTILITY)["tasks"].values())
    assert workflow.tick()["status"] == "idle"


def test_missing_current_process_evidence_is_not_a_healthy_security_verdict():
    workflow, store, context, assessor, _, _, _, ref = fixture()
    context.damage = "missing-reading"
    assessor.outcome = "insufficient-evidence"
    result = workflow.tick()
    assert result["status"] == "insufficient-evidence" and len(assessor.calls) == 1
    task = store.read(UTILITY)["tasks"][result["taskId"]]
    assert task["assessment"]["outcome"] == "insufficient-evidence"
    assert task["decision"]["outcome"] == "potential-concern"
    assert task["decision"]["operational"] == "insufficient-evidence"
    assert task["decision"]["securityFinding"] == ref
    assert workflow.signals(UTILITY, 15)["securityFindings"] == [task["decision"]]
    assert store.read(UTILITY)["notifications"] == {}


def test_normal_current_plant_does_not_dismiss_native_security_or_create_a_duplicate_case():
    workflow, store, _, assessor, _, _, _, ref = fixture()
    assessor.outcome = "no-concern"
    result = workflow.tick()
    document = store.read(UTILITY)
    decision = document["tasks"][result["taskId"]]["decision"]
    assert result["status"] == decision["operational"] == "no-concern"
    assert decision["security"] == "reported-concern" and decision["outcome"] == "potential-concern"
    assert decision["securityFinding"] == ref and decision["cyberCausation"] == "not-established"
    assert decision["assessmentSummary"] == document["tasks"][result["taskId"]]["assessment"]["summary"]
    assert document["lastEvaluation"]["decision"] == decision
    assert not document["cases"] and not document["notifications"]
    assert "1 reported Sentinel" in workflow.signals(UTILITY, 15)["summary"]


def test_verified_native_concern_is_preserved_when_plant_model_fails():
    workflow, store, _, assessor, _, _, _, ref = fixture()
    assessor.failure = True
    result = workflow.tick()
    assert result["status"] == "retry-pending"
    decision = store.read(UTILITY)["tasks"][result["taskId"]]["decision"]
    assert decision["securityFinding"] == ref and decision["operational"] == "not-assessed"
    assert workflow.signals(UTILITY, 15)["securityFindings"] == [decision]
    assert store.read(UTILITY)["notifications"] == {}


def test_a_loaded_native_reference_cannot_silently_replace_the_admitted_incident():
    workflow, store, _, assessor, source, _, _, _ = fixture()
    load = source.load
    def swapped(*args):
        packet = load(*args)
        packet["reference"] = {**packet["reference"], "packetSha256": "f" * 64}
        return packet
    source.load = swapped
    assert workflow.tick()["status"] == "retry-pending"
    assert not assessor.calls
    assert all("decision" not in task for task in store.read(UTILITY)["tasks"].values())


@pytest.mark.parametrize("changes", [
    {"utilityId": "foreign"}, {"configurationVersion": True},
    {"packetBlob": "sentinel-iq/packets/other/" + "a" * 64 + ".json"},
    {"incidentResourceId": "https://foreign.example/incidents/" + CASE},
    {"packetSha256": "latest"}, {"createdAt": "not-utc"}, {"execute": True},
])
def test_handoff_has_no_arbitrary_scope_or_execution_authority(changes):
    with pytest.raises(ValueError):
        s.checked_reference({**reference(), **changes})


def saved_source():
    context = Context(lambda: NOW, UTILITY)
    joined = context.read(UTILITY, 1)
    joined["context"]["reference"] = joined["evaluation"]["context"]
    ref = reference()
    ref["configurationSha256"] = configuration_digest(context.policy)
    iq = {
        "utilityId": UTILITY, "workspaceId": context.workspace,
        "configuration": {"version": 1, "contentSha256": ref["configurationSha256"]},
        "context": {**joined["context"]["reference"], "approvalVerified": True},
        "request": {"windowStart": (NOW - timedelta(minutes=20)).isoformat(), "windowEnd": NOW.isoformat()},
        "coverage": [], "gaps": [], "association": {"cyberCausation": "not-established"}, "sourceErrors": [],
    }
    iq["contentSha256"] = configuration_digest(iq)
    packet = {
        "schemaVersion": "1", "utilityId": UTILITY, "caseId": CASE, "source": "sentinel-automation",
        "dispatch": {"incidentResourceId": ref["incidentResourceId"]}, "retrievedAt": ref["createdAt"],
        "nativeFindings": {"incident": {"resourceId": ref["incidentResourceId"], "sourceVersion": '"v1"'}},
        "utilityIQ": iq,
    }
    ref["packetSha256"] = hashlib.sha256(encoded(packet).encode()).hexdigest()
    receipt = {"packetBlob": ref["packetBlob"], "packetSha256": ref["packetSha256"],
               "utilityId": UTILITY, "caseId": CASE, "status": "iq-evidence-saved"}
    source = s.SentinelMonitoringSource("sttgtyrdoxikwabeak", None)
    blobs = {ref["packetBlob"]: packet, ref["packetBlob"].replace("/packets/", "/receipts/"): receipt}
    source.storage.request = lambda _service, _method, path: (200, encoded(blobs[path[1:]]).encode())
    return source, blobs, ref, joined, context.workspace


def test_consumer_reloads_exact_immutable_packet_and_receipt_not_latest_or_current_incident():
    source, _, ref, joined, workspace = saved_source()
    actual = source.load(ref, joined, workspace)
    assert actual["reference"] == ref
    assert actual["nativeFindings"]["incident"]["sourceVersion"] == '"v1"'
    assert "Raw incident-window" in " ".join(actual["limitations"])


def test_complete_queue_to_real_assessor_pipeline_retains_native_context_and_deduplicates():
    from target.monitoring_foundry import FoundryAssessor

    source, _, ref, joined, workspace = saved_source()
    joined["context"]["relationships"] = []
    joined["knowledge"] = []
    joined["utilityId"] = UTILITY
    message = {"MessageText": base64.b64encode(encoded(ref).encode()).decode()}
    acknowledgements, calls = [], []
    source.receive = lambda: message
    source.acknowledge = lambda msg: acknowledgements.append(msg)
    model = FoundryAssessor(
        "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        None, agent_version="4", workspace=workspace)
    def invoke(raw):
        body = json.loads(raw)
        admitted = json.loads(body["input"][0]["content"])
        calls.append(admitted)
        assert admitted["sentinelEvidence"]["reference"] == ref
        assert admitted["sentinelEvidence"]["nativeFindings"]["incident"]["resourceId"] == ref["incidentResourceId"]
        candidate = {"outcome": "potential-concern", "severity": "medium",
                     "summary": "Current simulated measurements need review; native cause is unconfirmed.",
                     "evidenceIds": [admitted["evaluation"]["observations"][0]["id"]]}
        return {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(candidate)}]}]}
    model._invoke = invoke
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY])
    workflow = MonitoringWorkflow(
        store, SimpleNamespace(workspace=workspace, read=lambda *_: deepcopy(joined)), model,
        utility=UTILITY, configuration_version=1, recipient=APPROVED_RECIPIENT,
        clock=lambda: NOW, sentinel_source=source, scheduled=False)
    actual = workflow.tick()
    assert actual["status"] == "potential-concern" and len(calls) == 1
    task = store.read(UTILITY)["tasks"][actual["taskId"]]
    assert task["assessment"]["outcome"] == "potential-concern"
    assert len(store.read(UTILITY)["cases"]) == 1
    assert workflow.tick()["status"] == "idle"
    assert len(calls) == 1 and len(acknowledgements) == 2


def test_real_private_sender_encodes_reference_only_and_checks_native_queue_acceptance():
    from target.sentinel_worker import PrivateStorage

    storage = PrivateStorage("sttgtyrdoxikwabeak", None)
    calls = []
    message_id = "918e5809-0c6a-4dfb-9801-1b3d4558abb4"
    def request(service, method, path, **kwargs):
        calls.append((service, method, path))
        raw = kwargs["value"].split(b"<MessageText>")[1].split(b"</MessageText>")[0]
        assert json.loads(base64.b64decode(raw)) == reference()
        return 201, (f"<QueueMessagesList><QueueMessage><MessageId>{message_id}</MessageId>"
                     "</QueueMessage></QueueMessagesList>").encode()
    storage.request = request
    assert storage.send_monitoring(reference()) == message_id
    assert calls == [("queue", "POST", "/sentinel-monitoring/messages?messagettl=-1")]


@pytest.mark.parametrize("changes", [{"configurationVersion": 2}, {"configurationSha256": "0" * 64},
                                    {"createdAt": (NOW + timedelta(minutes=5)).isoformat()}])
def test_wrong_policy_or_future_event_is_not_acknowledged_or_assessed(changes):
    workflow, store, _, assessor, _, state, _, ref = fixture()
    state["next"]["MessageText"] = base64.b64encode(encoded({**ref, **changes}).encode()).decode()
    with pytest.raises(ValueError):
        workflow.tick()
    assert not state["acks"] and not assessor.calls and not store.read(UTILITY)["tasks"]


@pytest.mark.parametrize("damage", ["packet", "receipt", "workspace", "policy", "context", "iq-hash"])
def test_mismatched_packet_receipt_or_reviewed_binding_cannot_reach_assessment(damage):
    source, blobs, ref, joined, workspace = saved_source()
    if damage == "packet":
        blobs[ref["packetBlob"]]["nativeFindings"]["incident"]["sourceVersion"] = '"changed"'
    elif damage == "receipt":
        blobs[ref["packetBlob"].replace("/packets/", "/receipts/")]["packetSha256"] = "0" * 64
    elif damage == "workspace":
        workspace = "00000000-0000-4000-8000-000000000001"
    elif damage == "policy":
        joined["configuration"]["contentSha256"] = "0" * 64
    elif damage == "context":
        joined["context"]["reference"]["contentSha256"] = "0" * 64
    else:
        blobs[ref["packetBlob"]]["utilityIQ"]["contentSha256"] = "0" * 64
        ref["packetSha256"] = hashlib.sha256(encoded(blobs[ref["packetBlob"]]).encode()).hexdigest()
    with pytest.raises(ValueError):
        source.load(ref, joined, workspace)
