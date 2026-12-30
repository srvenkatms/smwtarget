"""Offline one-case recovery fixtures; never Azure/model/notification traffic."""
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
from types import SimpleNamespace

import pytest

from target import sync_recovery
from target.monitoring_followup import FollowupConflict, FollowupUnavailable
from target.monitoring_foundry import FoundryAssessor
from target.monitoring_workflow import _identity
from target.synthetic_data import SyntheticData
from target.utility_config import configuration_digest, encoded
from target.utility_scope import UTILITY_SYNC
from test_sync_followup import setup_sync, ready
from test_utility_sync import rows


def held(monkeypatch):
    s = setup_sync(monkeypatch)
    ready(s)
    s.controls["failure"] = "historical"
    with pytest.raises(FollowupUnavailable):
        s.engine.tick()
    s.controls.clear()
    s.calls.clear()
    document = s.store.read_existing(UTILITY_SYNC)
    case = next(iter(document["cases"].values()))
    original_id = _identity("monitoring-follow-up", case["id"])
    original = document["followUps"][original_id]
    source = s.engine._source(case["id"])
    run_id = s.plan["runId"]
    monkeypatch.setattr(sync_recovery, "CASE_ID", case["id"])
    monkeypatch.setattr(sync_recovery, "RUN_ID", run_id)
    monkeypatch.setattr(sync_recovery, "ORIGINAL_SHA256", configuration_digest(original))
    monkeypatch.setattr(sync_recovery, "CONFIGURATION_SHA256", source[3]["configurationSha256"])
    monkeypatch.setattr(sync_recovery, "CONTEXT_SHA256", source[3]["contextSha256"])
    journal = {"id": "synthetic-tests", "schemaVersion": "1", "utilityId": UTILITY_SYNC,
               "runs": [{"runId": run_id, "scenario": "concern", "configurationVersion": 1,
                         "configurationSha256": source[3]["configurationSha256"], "plan": s.plan}]}
    def read_journal(method, utility):
        assert method == "GET" and utility == UTILITY_SYNC
        return deepcopy(journal)
    original_query = s.evidence._query
    def query(statement, **kwargs):
        if "| where EventId in (" in statement:
            assert all(row["EventId"] in statement for row in s.plan["records"])
            return rows(s.plan)
        return original_query(statement, **kwargs)
    s.evidence._query = query
    synthetic = SyntheticData(SimpleNamespace(operation=read_journal), s.configurations, None, s.evidence,
                              1, utility=UTILITY_SYNC, clock=lambda: s.clock["now"])
    pins = {"sourceCommit": "a" * 40,
            "image": "acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:" + "b" * 64,
            "revision": "ca-swutgt-evidence--0000071"}
    # The fixture initially marks submission without calling an email transport.
    s.store.mutate(UTILITY_SYNC, lambda current: current["notifications"][case["notificationId"]].update(attempts=1))
    monkeypatch.setattr(sync_recovery, "INITIAL_NOTICE_SHA256", configuration_digest(
        s.store.read_existing(UTILITY_SYNC)["notifications"][case["notificationId"]]))
    s.recovery = sync_recovery.SyncRecovery(s.engine, pins, synthetic.read)
    s.before = s.store.read_existing(UTILITY_SYNC)
    s.case_id, s.original_id = case["id"], original_id
    return s


@pytest.mark.parametrize("provenance", [False, True])
def test_recovery_is_append_only_hash_bound_and_preserves_every_old_charge_notice_and_human_gate(monkeypatch, provenance):
    s = held(monkeypatch)
    manifest = s.recovery.prepare()
    before = s.store.read_existing(UTILITY_SYNC)
    assert before == s.before and not s.calls
    wires = []
    def invoke(model, payload):
        saved = s.store.read_existing(UTILITY_SYNC)
        recovery = saved["followUps"][manifest["recoveryId"]]
        marked = next(stage["requestAudit"][-1] for stage in recovery["stages"].values()
                      if stage.get("requestAudit") and stage["requestAudit"][-1]["receipt"]["status"] == "reserved")
        assert marked["wireJson"] == payload.decode()
        assert marked["wireSha256"] == hashlib.sha256(payload).hexdigest()
        assert marked["preparationSha256"] == configuration_digest(manifest)
        assert saved["followUps"][s.original_id] == before["followUps"][s.original_id]
        wires.append(json.loads(payload))
        response = model._fixture_invoke(payload)
        if provenance and response["output"][0]["type"] == "function_call":
            response["output"][0].update(agent_reference=deepcopy(wires[-1]["agent_reference"]),
                                         response_id=response["id"])
        return response
    monkeypatch.setattr(FoundryAssessor, "_invoke", invoke)
    result = s.recovery.execute(manifest)
    saved = s.store.read_existing(UTILITY_SYNC)
    recovered = s.engine.snapshot(s.case_id)["followup"]
    assert result["status"] == "awaiting-human-review" and len(wires) == 4
    assert recovered["id"] == manifest["recoveryId"] and recovered["review"] is None
    assert saved["followUps"][s.original_id] == before["followUps"][s.original_id]
    assert saved["notifications"][before["cases"][s.case_id]["notificationId"]] == next(iter(before["notifications"].values()))
    assert saved["cases"] == before["cases"]
    assert sum(saved["assessmentDays"].values()) == sum(before["assessmentDays"].values()) + 5
    assert recovered["stages"]["operatorCoach"]["status"] == "not-eligible"
    assert s.workflow.notification_allowed(saved, recovered["notification"])
    for key in sync_recovery.LIMITS:
        audit = recovered["stages"][key]["requestAudit"]
        assert len(audit) <= sync_recovery.LIMITS[key]
        assert all(row["receipt"]["responseId"] and row["receipt"]["responseSha256"] for row in audit)
    assert wires[0] == json.loads(manifest["initialRequestJson"])
    historical = recovered["stages"]["historical"]["requestAudit"]
    first = historical[0]["receipt"]
    projected = wires[1]["input"][1:-1]
    assert first["continuationInputSha256"] == configuration_digest(projected)
    assert historical[1]["receipt"]["inputSha256"] == configuration_digest(wires[1])
    assert not {"agent_reference", "response_id"}.intersection(projected[-1])
    if provenance:
        assert first["continuationItems"][-1]["agent_reference"] == wires[0]["agent_reference"]
        assert first["continuationItems"][-1]["response_id"] == first["responseId"]
        assert first["continuationOutputSha256"] == configuration_digest(first["continuationItems"])
    assert s.engine.tick()["status"] == "idle-or-waiting-eligibility"
    with pytest.raises(FollowupConflict):
        s.recovery.execute(manifest)
    fresh = sync_recovery.SyncRecovery(s.engine, s.recovery.pins, s.recovery.read_run)
    with pytest.raises(FollowupConflict):
        fresh.execute(manifest)
    assert len(wires) == 4 and len(saved["notifications"]) == 2
    assert s.store.read_existing("utility-demo-001") == s.demo_state


@pytest.mark.parametrize("change", ["packet", "wire", "source", "approval", "expiry", "original", "run", "budget"])
def test_changed_preparation_or_source_cannot_start_any_external_request(monkeypatch, change):
    s = held(monkeypatch)
    manifest = s.recovery.prepare()
    if change == "packet":
        packet = json.loads(manifest["packetJson"])
        packet["observations"] = []
        manifest["packetJson"] = encoded(packet)
        manifest["packetSha256"] = configuration_digest(packet)
    elif change == "wire":
        manifest["initialRequestJson"] = "{}"
    elif change == "source":
        manifest["deployment"]["sourceCommit"] = "c" * 40
    elif change == "approval":
        manifest["approval"]["maximumModelRequests"] = 6
    elif change == "expiry":
        s.clock["now"] += timedelta(minutes=6)
    elif change == "original":
        s.store.mutate(UTILITY_SYNC, lambda document: document["followUps"][s.original_id].update(error="changed"))
    elif change == "run":
        original = s.recovery.read_run
        def partial(identifier):
            value = original(identifier)
            value["ingestion"]["complete"] = False
            return value
        s.recovery.read_run = partial
    else:
        s.store.mutate(UTILITY_SYNC, lambda document: document["assessmentDays"].update(
            {s.clock["now"].date().isoformat(): 128}))
    before = s.store.read_existing(UTILITY_SYNC)
    with pytest.raises((FollowupConflict, FollowupUnavailable)):
        s.recovery.execute(manifest)
    assert not s.calls
    saved = s.store.read_existing(UTILITY_SYNC)
    assert saved["followUps"][s.original_id] == before["followUps"][s.original_id]
    assert saved["notifications"] == before["notifications"]


@pytest.mark.parametrize("failure,expected", [("failure", "held-unknown"), ("invalid", "rejected")])
def test_recovery_failure_is_terminal_with_no_downstream_notice_or_replay(monkeypatch, failure, expected):
    s = held(monkeypatch)
    manifest = s.recovery.prepare()
    s.controls[failure] = "historical"
    with pytest.raises(FollowupUnavailable):
        s.recovery.execute(manifest)
    saved = s.store.read_existing(UTILITY_SYNC)
    recovered = s.engine.snapshot(s.case_id)["followup"]
    assert recovered["status"] == expected
    assert set(recovered["stages"]) == {"historical"}
    assert saved["notifications"] == s.before["notifications"]
    assert saved["followUps"][s.original_id] == s.before["followUps"][s.original_id]
    assert sum(saved["assessmentDays"].values()) == sum(s.before["assessmentDays"].values()) + 3
    calls = len(s.calls)
    with pytest.raises(FollowupConflict):
        sync_recovery.SyncRecovery(s.engine, s.recovery.pins, s.recovery.read_run).execute(manifest)
    assert len(s.calls) == calls


@pytest.mark.parametrize("stage", ["responseCoordinator", "exposureAssessment"])
def test_downstream_failure_cannot_create_notice_or_invoke_later_stages(monkeypatch, stage):
    s = held(monkeypatch)
    manifest = s.recovery.prepare()
    s.controls["failure"] = stage
    with pytest.raises(FollowupUnavailable):
        s.recovery.execute(manifest)
    saved = s.store.read_existing(UTILITY_SYNC)
    follow = s.engine.snapshot(s.case_id)["followup"]
    assert follow["status"] == "held-unknown"
    assert saved["notifications"] == s.before["notifications"]
    assert len(s.calls) <= 5 and not any(kind == "operatorCoach" for kind, _ in s.calls)
    if stage == "responseCoordinator":
        assert "exposureAssessment" not in follow["stages"]


def test_interrupted_marked_request_expires_to_unknown_and_is_never_replayed(monkeypatch):
    s = held(monkeypatch)
    manifest = s.recovery.prepare()
    def interrupted(model, payload):
        saved = s.store.read_existing(UTILITY_SYNC)["followUps"][manifest["recoveryId"]]
        assert saved["stages"]["historical"]["requestAudit"][0]["receipt"]["status"] == "reserved"
        raise KeyboardInterrupt("fixture worker interruption after durable marker")
    monkeypatch.setattr(FoundryAssessor, "_invoke", interrupted)
    with pytest.raises(KeyboardInterrupt):
        s.recovery.execute(manifest)
    s.clock["now"] += timedelta(minutes=16)
    assert s.engine.tick()["status"] == "idle-or-waiting-eligibility"
    saved = s.store.read_existing(UTILITY_SYNC)
    assert saved["followUps"][manifest["recoveryId"]]["status"] == "held-unknown"
    assert saved["followUps"][s.original_id] == s.before["followUps"][s.original_id]
    with pytest.raises(FollowupConflict):
        sync_recovery.SyncRecovery(s.engine, s.recovery.pins, s.recovery.read_run).execute(manifest)
    assert saved["notifications"] == s.before["notifications"]
