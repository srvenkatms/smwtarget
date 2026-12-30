"""Entirely offline approval/state/HTTP fixtures; never a live recovery authorization."""
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
from types import SimpleNamespace

import pytest

from target import sync_recovery
from target.monitoring_followup import FollowupConflict, FollowupUnavailable
from target.monitoring_foundry import FoundryAssessor
from target.monitoring_state import WorkflowConflict
from target.monitoring_workflow import _identity
from target.sync_followup import KIND, SUCCESSOR_ENGINE
from target.utility_config import configuration_digest, encoded
from target.utility_scope import UTILITY_SYNC
from test_monitoring_followup import FOUNDRY_HTTP_INVOKE
from test_sync_recovery import held
from test_utility_configuration import APPROVER


def second_attempt(monkeypatch):
    s = held(monkeypatch)
    first = s.recovery.prepare()
    s.controls["invalid"] = "historical"
    with pytest.raises(FollowupUnavailable):
        s.recovery.execute(first)
    s.controls.clear()
    s.calls.clear()
    s.clock["now"] += timedelta(seconds=1)
    s.before_second = s.store.read_existing(UTILITY_SYNC)
    predecessor = s.before_second["followUps"][first["recoveryId"]]
    assert predecessor["status"] == "rejected"
    monkeypatch.setattr(sync_recovery, "PREDECESSOR_ID", predecessor["id"])
    s.pins = {"sourceCommit": "c" * 40,
              "image": "acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:" + "d" * 64,
              "revision": "ca-swutgt-evidence--0000074"}
    # This fictional grant exists only inside offline fixtures, never production configuration.
    s.authorization = {**sync_recovery.APPROVAL, "authorizationId": "offline-only-successor-approval",
        "receivedAt": s.clock["now"].isoformat(), "scope": sync_recovery.SUCCESSOR_SCOPE,
        "attempt": 2, "caseId": s.case_id, "runId": s.plan["runId"],
        "predecessorRecoveryId": predecessor["id"], "predecessorSha256": configuration_digest(predecessor),
        "deploymentSha256": configuration_digest(s.pins), "maximumNotificationSubmissions": 1,
        "outputTokenLimit": 8192, "transcriptByteLimit": 128000, "automaticRetries": 0}
    s.successor = sync_recovery.SyncRecoverySuccessor(
        s.engine, s.pins, s.recovery.read_run, authorization=s.authorization)
    return s


@pytest.fixture
def successor(monkeypatch):
    return second_attempt(monkeypatch)


def assert_old_state(s):
    saved = s.store.read_existing(UTILITY_SYNC)
    for key, value in s.before_second["followUps"].items():
        assert saved["followUps"][key] == value
    for key, value in s.before_second["notifications"].items():
        assert saved["notifications"][key] == value
    for key in ("cases", "tasks", "scheduler"):
        assert saved[key] == s.before_second[key]
    assert s.store.read_existing("utility-demo-001") == s.demo_state
    return saved


@pytest.mark.parametrize("rounds", [1, 2])
def test_second_attempt_real_http_stateless_iq_exact_wires_history_and_genuine_review(successor, monkeypatch, rounds):
    s, sent, replies = successor, [], []
    manifest = s.successor.prepare()
    assert s.store.read_existing(UTILITY_SYNC) == s.before_second and not s.calls
    agents = {"target-plant-assessment": s.engine.models["historical"],
              "target-response-coordinator": s.engine.models["responseCoordinator"],
              "target-exposure-assessor": s.engine.models["exposureAssessment"]}
    class Connection:
        def __init__(self, *args, **kwargs):
            pass
        def connect(self):
            pass
        def request(self, method, path, *, body, headers):
            assert method == "POST" and path.endswith("/openai/v1/responses")
            request = json.loads(body)
            assert request["store"] is False and "reasoning" not in request
            current = assert_old_state(s)
            stage = next(stage for stage in current["followUps"][manifest["recoveryId"]]["stages"].values()
                         if stage.get("requestAudit") and stage["requestAudit"][-1]["receipt"]["status"] == "reserved")
            audit = stage["requestAudit"][-1]
            assert audit["wireJson"] == body.decode() and audit["wireSha256"] == hashlib.sha256(body).hexdigest()
            assert audit["preparationSha256"] == configuration_digest(manifest)
            result = agents[request["agent_reference"]["name"]]._fixture_invoke(body)
            if (rounds == 2 and request["agent_reference"]["name"] == "target-plant-assessment"
                    and len([item for item in request["input"] if item.get("type") == "function_call_output"]) == 1):
                result = {"id": "resp_fixture_second_tool", "status": "completed",
                          "output": [{**deepcopy(replies[0]["output"][0]), "call_id": "call_fixture_second_tool"}]}
            if result["output"][0]["type"] == "function_call":
                result["output"][0].update(agent_reference=deepcopy(request["agent_reference"]),
                                           response_id=result["id"])
            sent.append(request)
            replies.append(deepcopy(result))
            self.raw = encoded(result).encode()
        def getresponse(self):
            return SimpleNamespace(status=200, read=lambda bound: self.raw[:bound])
        def close(self):
            pass
    monkeypatch.setattr(FoundryAssessor, "_invoke", FOUNDRY_HTTP_INVOKE)
    monkeypatch.setattr("target.monitoring_foundry.http.client.HTTPSConnection", Connection)
    for model in s.engine.models.values():
        model.credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="offline"))
    assert s.successor.execute(manifest)["status"] == "awaiting-human-review"
    saved = assert_old_state(s)
    snapshot = s.engine.snapshot(s.case_id)
    follow = snapshot["followup"]
    assert follow["engine"] == SUCCESSOR_ENGINE and follow["id"] == manifest["recoveryId"]
    assert follow["review"] is None and follow["stages"]["operatorCoach"]["status"] == "not-eligible"
    assert len(sent) == rounds + 3 and sent[0] == json.loads(manifest["initialRequestJson"])
    historical = follow["stages"]["historical"]
    assert len(historical["toolTrace"]) == rounds
    for index in range(rounds):
        record = historical["requestAudit"][index]["receipt"]
        assert record["responseSha256"] == configuration_digest(replies[index])
        assert record["continuationItems"] == replies[index]["output"]
        projected = deepcopy(replies[index]["output"])
        for key in ("agent_reference", "response_id"):
            projected[0].pop(key)
        assert record["continuationInputSha256"] == configuration_digest(projected)
        assert projected[0] in sent[index + 1]["input"]
    assert [row["id"] for row in snapshot["attemptHistory"]] == [
        s.original_id, sync_recovery.PREDECESSOR_ID, follow["id"]]
    assert sum(saved["assessmentDays"].values()) == sum(s.before_second["assessmentDays"].values()) + 5
    assert follow["notification"]["maximumSendAttempts"] == 1
    assert follow["notification"]["recoveryId"] == follow["id"]
    with pytest.raises(FollowupConflict):
        s.engine.review(APPROVER, s.case_id, snapshot["revision"], "0" * 64)
    reviewed = s.engine.review(APPROVER, s.case_id, snapshot["revision"], follow["findingsSha256"])
    assert reviewed["followup"]["review"]["equipmentActionAuthorized"] is False
    with pytest.raises(FollowupConflict):
        s.engine.review(APPROVER, s.case_id, snapshot["revision"], follow["findingsSha256"])
    assert_old_state(s)


@pytest.mark.parametrize("damage", ["absent", "old-grant", "no-id", "future", "third", "case", "run",
                                  "predecessor", "deployment", "tokens", "bytes", "retry", "notice", "extra"])
def test_missing_wrong_or_fabricated_scope_cannot_prepare_or_reserve(successor, damage):
    s = successor
    grant = deepcopy(s.authorization)
    if damage == "absent":
        grant = None
    elif damage == "old-grant":
        grant = deepcopy(sync_recovery.APPROVAL)
    elif damage == "no-id":
        grant.pop("authorizationId")
    elif damage == "future":
        grant["receivedAt"] = (s.clock["now"] + timedelta(seconds=1)).isoformat()
    else:
        key, value = {"third": ("attempt", 3), "case": ("caseId", "other-case"),
                      "run": ("runId", "other-run"), "predecessor": ("predecessorRecoveryId", "other-attempt"),
                      "deployment": ("deploymentSha256", "0" * 64), "tokens": ("outputTokenLimit", 8193),
                      "bytes": ("transcriptByteLimit", 128001), "retry": ("automaticRetries", 1),
                      "notice": ("maximumNotificationSubmissions", 2), "extra": ("unapproved", True)}[damage]
        grant[key] = value
    with pytest.raises((FollowupConflict, ValueError)):
        executor = sync_recovery.SyncRecoverySuccessor(
            s.engine, s.pins, s.recovery.read_run, authorization=grant)
        executor.prepare()
    assert s.store.read_existing(UTILITY_SYNC) == s.before_second and not s.calls


@pytest.mark.parametrize("damage", ["changed-predecessor", "unknown-predecessor", "missing-response-id",
                                  "competing", "active", "unknown", "lease", "budget", "model",
                                  "diagnostic-grant", "ready-notice", "missing-six-ids"])
def test_changed_or_uncertain_authority_stops_before_new_reservation(successor, damage):
    s = successor
    def alter(document):
        pred = document["followUps"][sync_recovery.PREDECESSOR_ID]
        if damage == "changed-predecessor":
            pred["error"] = "changed"
        elif damage == "unknown-predecessor":
            pred["status"] = "held-unknown"
        elif damage == "missing-response-id":
            pred["stages"]["historical"]["requestAudit"][-1]["receipt"]["responseId"] = None
        elif damage == "competing":
            document["followUps"]["other"] = {**deepcopy(pred), "id": "other", "engine": "utility-sync-recovery-v3"}
        elif damage in ("active", "unknown"):
            next(iter(document["tasks"].values()))["status"] = "running" if damage == "active" else "unknown"
        elif damage == "lease":
            document["lease"] = {"token": "occupied"}
        elif damage == "budget":
            document["assessmentDays"][s.clock["now"].date().isoformat()] = 124
        elif damage == "diagnostic-grant":
            document["scheduler"]["standaloneProtocolDiagnostics"] = {
                "consumed": {"approval": {"receivedAt": s.authorization["receivedAt"]}}}
        elif damage == "ready-notice":
            key = _identity(KIND, UTILITY_SYNC, s.case_id)
            document["notifications"][key] = {
                **deepcopy(next(iter(document["notifications"].values()))), "messageId": key}
    if damage == "model":
        s.engine.models["historical"].agent_version = "999"
    elif damage == "missing-six-ids":
        original = s.successor.read_run
        def missing(identifier):
            value = original(identifier)
            value["eventIds"] = value["eventIds"][:-1]
            return value
        s.successor.read_run = missing
    else:
        s.store.mutate(UTILITY_SYNC, alter)
    before = s.store.read_existing(UTILITY_SYNC)
    with pytest.raises((FollowupConflict, FollowupUnavailable)):
        s.successor.prepare()
    assert s.store.read_existing(UTILITY_SYNC) == before and not s.calls


@pytest.mark.parametrize("failure,expected", [("failure", "held-unknown"), ("invalid", "rejected")])
@pytest.mark.parametrize("stage", ["historical", "responseCoordinator", "exposureAssessment"])
def test_new_attempt_failure_stops_downstream_and_never_reuses_approval(successor, failure, expected, stage):
    s = successor
    manifest = s.successor.prepare()
    s.controls[failure] = stage
    with pytest.raises(FollowupUnavailable):
        s.successor.execute(manifest)
    saved = assert_old_state(s)
    follow = s.engine.snapshot(s.case_id)["followup"]
    assert follow["status"] == expected and saved["notifications"] == s.before_second["notifications"]
    calls = len(s.calls)
    assert calls <= 5 and not any(kind == "operatorCoach" for kind, _ in s.calls)
    if stage == "historical":
        assert set(follow["stages"]) == {"historical"}
        assert "toolTrace" in follow["stages"]["historical"]
    elif stage == "responseCoordinator":
        assert "exposureAssessment" not in follow["stages"]
    fresh = sync_recovery.SyncRecoverySuccessor(
        s.engine, s.pins, s.recovery.read_run, authorization=s.authorization)
    with pytest.raises(FollowupConflict):
        fresh.execute(manifest)
    assert len(s.calls) == calls


@pytest.mark.parametrize("outcome", ["submitted", "failed", "unknown", "crash"])
def test_exact_notice_one_submission_even_failed_unknown_or_interrupted(successor, outcome):
    s = successor
    s.successor.execute(s.successor.prepare())
    follow = s.engine.snapshot(s.case_id)["followup"]
    identifier = follow["notificationId"]
    calls = []
    class Sender:
        def send(self, entry):
            assert entry["messageId"] == identifier and entry["attempts"] == 1
            calls.append(deepcopy(entry))
            assert s.workflow.deliver(self, message_id=identifier)["status"] == "idle"
            if outcome == "crash":
                raise KeyboardInterrupt("offline interruption after durable one-send marker")
            return {"status": outcome}
    with pytest.raises(WorkflowConflict):
        s.workflow.deliver(Sender(), message_id=next(iter(s.before_second["notifications"])))
    assert not calls
    if outcome == "crash":
        with pytest.raises(KeyboardInterrupt):
            s.workflow.deliver(Sender(), message_id=identifier)
        s.clock["now"] += timedelta(minutes=3)
    else:
        s.workflow.deliver(Sender(), message_id=identifier)
    s.workflow.deliver(Sender(), message_id=identifier)
    s.workflow.deliver(Sender())
    assert len(calls) == 1
    notice = s.engine.snapshot(s.case_id)["followup"]["notification"]
    assert notice["attempts"] == 1 and notice["status"] == ("unknown" if outcome == "crash" else outcome)
    assert_old_state(s)


@pytest.mark.parametrize("changed_predecessor", [False, True])
def test_expiry_validates_chain_before_holding_only_second_attempt(successor, monkeypatch, changed_predecessor):
    s = successor
    manifest = s.successor.prepare()
    def interrupted(model, payload):
        raise KeyboardInterrupt("offline worker interruption before a response")
    monkeypatch.setattr(FoundryAssessor, "_invoke", interrupted)
    with pytest.raises(KeyboardInterrupt):
        s.successor.execute(manifest)
    s.clock["now"] += timedelta(minutes=16)
    if changed_predecessor:
        def alter(document):
            document["followUps"][sync_recovery.PREDECESSOR_ID]["error"] = "changed-before-expiry"
        s.store.mutate(UTILITY_SYNC, alter)
        before = s.store.read_existing(UTILITY_SYNC)
        with pytest.raises(FollowupConflict):
            s.engine.tick()
        assert s.store.read_existing(UTILITY_SYNC) == before
        return
    assert s.engine.tick()["status"] == "idle-or-waiting-eligibility"
    assert s.engine.snapshot(s.case_id)["followup"]["status"] == "held-unknown"
    assert_old_state(s)
    with pytest.raises(FollowupConflict):
        sync_recovery.SyncRecoverySuccessor(
            s.engine, s.pins, s.recovery.read_run, authorization=s.authorization).execute(manifest)


@pytest.mark.parametrize("race", ["predecessor", "budget", "third-attempt"])
def test_atomic_admission_rechecks_changed_chain_and_budget(successor, monkeypatch, race):
    s = successor
    manifest = s.successor.prepare()
    mutate = s.store.mutate
    raced = False
    def competing(document):
        if race == "predecessor":
            document["followUps"][sync_recovery.PREDECESSOR_ID]["error"] = "changed-before-CAS"
        elif race == "budget":
            document["assessmentDays"][s.clock["now"].date().isoformat()] = 124
        else:
            row = deepcopy(document["followUps"][sync_recovery.PREDECESSOR_ID])
            row.update(id="competing", engine="utility-sync-recovery-v3")
            document["followUps"]["competing"] = row
    def intercept(utility, function):
        nonlocal raced
        if function.__name__ == "reserve" and not raced:
            raced = True
            mutate(utility, competing)
        return mutate(utility, function)
    monkeypatch.setattr(s.store, "mutate", intercept)
    with pytest.raises(FollowupConflict):
        s.successor.execute(manifest)
    assert raced and not s.calls
    saved = s.store.read_existing(UTILITY_SYNC)
    assert manifest["recoveryId"] not in saved["followUps"]
    assert saved["notifications"] == s.before_second["notifications"]


@pytest.mark.parametrize("damage", ["predecessor", "original", "deployment", "third", "alias", "marker"])
def test_corrupt_chain_blocks_portal_review_and_notice_without_selecting_latest(successor, damage):
    s = successor
    manifest = s.successor.prepare()
    s.successor.execute(manifest)
    snapshot = s.engine.snapshot(s.case_id)
    def corrupt(document):
        follow = document["followUps"][manifest["recoveryId"]]
        if damage == "predecessor":
            document["followUps"][sync_recovery.PREDECESSOR_ID]["error"] = "modified"
        elif damage == "original":
            document["followUps"][s.original_id]["status"] = "rejected"
        elif damage == "deployment":
            follow["preparation"]["deployment"]["revision"] = "ca-swutgt-evidence--9999999"
            follow["preparationSha256"] = configuration_digest(follow["preparation"])
        elif damage == "third":
            document["followUps"]["third"] = {**deepcopy(follow), "id": "third"}
        elif damage == "alias":
            document["followUps"]["miskeyed"] = document["followUps"].pop(follow["id"])
        else:
            document["notifications"][follow["notificationId"]].pop("maximumSendAttempts")
    s.store.mutate(UTILITY_SYNC, corrupt)
    before = s.store.read_existing(UTILITY_SYNC)
    sender = SimpleNamespace(send=lambda entry: pytest.fail("A changed chain/notice cannot submit"))
    if damage != "marker":
        with pytest.raises(FollowupConflict):
            s.engine.snapshot(s.case_id)
        with pytest.raises(FollowupConflict):
            s.engine.review(APPROVER, s.case_id, before["revision"], snapshot["followup"]["findingsSha256"])
        with pytest.raises(FollowupConflict):
            s.workflow.deliver(sender)
    else:
        assert s.workflow.deliver(sender)["status"] == "idle"
    assert s.store.read_existing(UTILITY_SYNC)["notifications"] == before["notifications"]


@pytest.mark.parametrize("status,damage,expected", [(202, None, "submitted"), (400, None, "failed"),
                                                  (202, "timeout", "unknown")])
def test_real_acs_adapter_one_post_only_and_sender_rejects_unclaimed_attempt(successor, monkeypatch,
                                                                         status, damage, expected):
    from target.monitoring_email import AcsEmailSender, RECIPIENT
    from test_monitoring_email import sender, ENDPOINT, SENDER
    s = successor
    s.successor.execute(s.successor.prepare())
    follow = s.engine.snapshot(s.case_id)["followup"]
    base, calls = sender(monkeypatch, status=status, damage=damage)
    transport = AcsEmailSender(ENDPOINT, base.credential, sender_address=SENDER,
                              recipient=RECIPIENT, utility=UTILITY_SYNC)
    entry = {**follow["notification"], "status": "sending", "attempts": 1,
             "lease": {"token": "00000000-0000-4000-8000-000000000001"}}
    for changes in ({"attempts": 0}, {"attempts": 2}, {"attempts": True}, {"maximumSendAttempts": 2},
                    {"lease": None}, {"recoveryId": "foreign"}):
        with pytest.raises(ValueError):
            transport.send({**entry, **changes})
    assert not calls
    assert s.workflow.deliver(transport, message_id=follow["notificationId"])["status"] == expected
    s.workflow.deliver(transport, message_id=follow["notificationId"])
    s.workflow.deliver(transport)
    posts = [call for call in calls if isinstance(call, tuple) and call[0] == "POST"]
    assert len(posts) == 1
    assert posts[0][2]["recipients"] == {"to": [{"address": RECIPIENT}]}
    assert_old_state(s)
