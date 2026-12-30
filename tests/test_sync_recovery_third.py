"""Offline third-grant fixtures, never live authorization, inference or notice submission."""
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
from types import SimpleNamespace

import pytest

from target import sync_recovery
from target.monitoring_followup import FollowupConflict, FollowupUnavailable
from target.monitoring_foundry import FoundryAssessor
from target.reasoning_responses import continuation_items
from target.sync_followup import THIRD_ENGINE
from target.utility_config import configuration_digest, encoded
from target.utility_scope import UTILITY_SYNC
import test_sync_recovery_successor as prior
from test_monitoring_followup import FOUNDRY_HTTP_INVOKE
from test_reasoning_responses import reasoning
from test_utility_configuration import APPROVER


@pytest.fixture
def third(monkeypatch):
    s = prior.second_attempt(monkeypatch)
    manifest = s.successor.prepare()
    s.controls["invalid"] = "historical"
    with pytest.raises(FollowupUnavailable):
        s.successor.execute(manifest)
    s.controls.clear()
    s.calls.clear()
    s.clock["now"] += timedelta(seconds=1)
    s.before_second = s.store.read_existing(UTILITY_SYNC)
    first = s.before_second["followUps"][sync_recovery.PREDECESSOR_ID]
    second = s.before_second["followUps"][manifest["recoveryId"]]
    monkeypatch.setattr(sync_recovery, "THIRD_PREDECESSOR_ID", second["id"])
    monkeypatch.setattr(sync_recovery, "FIRST_PREDECESSOR_SHA256", configuration_digest(first))
    monkeypatch.setattr(sync_recovery, "THIRD_PREDECESSOR_SHA256", configuration_digest(second))
    monkeypatch.setattr(sync_recovery, "THIRD_APPROVAL_AT", s.clock["now"].isoformat())
    monkeypatch.setattr(sync_recovery, "THIRD_AUTHORIZATION_ID", "offline-only-third-grant")
    s.pins = {"sourceCommit": "e" * 40,
              "image": "acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:" + "f" * 64,
              "revision": "ca-swutgt-evidence--0000076"}
    s.authorization = {
        **s.authorization, "userResponse": "authorized", "scope": sync_recovery.THIRD_SCOPE, "attempt": 3,
        "authorizationId": sync_recovery.THIRD_AUTHORIZATION_ID, "receivedAt": sync_recovery.THIRD_APPROVAL_AT,
        "firstRecoveryId": first["id"], "firstRecoverySha256": configuration_digest(first),
        "predecessorRecoveryId": second["id"], "predecessorSha256": configuration_digest(second),
        "deploymentSha256": configuration_digest(s.pins)}
    s.successor = sync_recovery.SyncRecoveryThird(
        s.engine, s.pins, s.recovery.read_run, authorization=s.authorization)
    return s


def test_exact_third_chain_real_http_two_iq_mixed_items_wire_hash_and_genuine_review(third, monkeypatch):
    s, sent, replies = third, [], []
    manifest = s.successor.prepare()
    assert s.store.read_existing(UTILITY_SYNC) == s.before_second
    agents = {sync_recovery.AGENTS[key]: model for key, model in s.engine.models.items()}

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, method, path, *, body, headers):
            assert method == "POST" and path.endswith("/openai/v1/responses")
            request = json.loads(body)
            assert request["store"] is False and "reasoning" not in request
            current = prior.assert_old_state(s)
            follow = current["followUps"][manifest["recoveryId"]]
            audit = next(stage["requestAudit"][-1] for stage in follow["stages"].values()
                         if stage.get("requestAudit") and stage["requestAudit"][-1]["receipt"]["status"] == "reserved")
            assert audit["wireJson"] == body.decode()
            assert audit["wireSha256"] == hashlib.sha256(body).hexdigest()
            assert audit["preparationSha256"] == configuration_digest(manifest)
            result = agents[request["agent_reference"]["name"]]._fixture_invoke(body)
            if len(sent) == 1:
                result = {"id": "resp_second_iq", "status": "completed", "output": [
                    {**deepcopy(replies[0]["output"][-1]), "call_id": "call_second_iq"}]}
            result["output"].insert(0, reasoning(id="rs_" + result["id"]))
            for item in result["output"]:
                item.update(agent_reference=deepcopy(request["agent_reference"]), response_id=result["id"])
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
    saved = prior.assert_old_state(s)
    snapshot = s.engine.snapshot(s.case_id)
    follow = snapshot["followup"]
    assert follow["engine"] == THIRD_ENGINE and follow["id"] == manifest["recoveryId"]
    assert [row["id"] for row in snapshot["attemptHistory"]] == [
        s.original_id, sync_recovery.PREDECESSOR_ID, sync_recovery.THIRD_PREDECESSOR_ID, follow["id"]]
    assert len(sent) == 5
    historical = follow["stages"]["historical"]
    assert len(historical["toolTrace"]) == 2
    for index in range(2):
        record = historical["requestAudit"][index]["receipt"]
        projected = continuation_items(replies[index], expected_agent=sent[index]["agent_reference"])
        assert record["responseSha256"] == configuration_digest(replies[index])
        assert record["continuationItems"] == replies[index]["output"]
        assert record["continuationOutputSha256"] == configuration_digest(replies[index]["output"])
        assert record["continuationInputSha256"] == configuration_digest(projected)
        assert historical["requestAudit"][index + 1]["receipt"]["inputSha256"] == configuration_digest(sent[index + 1])
        assert projected[0]["encrypted_content"] == replies[index]["output"][0]["encrypted_content"]
        assert sent[index + 1]["input"] == [*sent[index]["input"], *projected, {
            "type": "function_call_output", "call_id": replies[index]["output"][-1]["call_id"],
            "output": historical["toolTrace"][index]["resultJson"]}]
    assert sum(saved["assessmentDays"].values()) == sum(s.before_second["assessmentDays"].values()) + 5
    assert follow["review"] is None and follow["stages"]["operatorCoach"]["status"] == "not-eligible"
    assert follow["notification"]["maximumSendAttempts"] == 1
    with pytest.raises(FollowupConflict):
        s.engine.review(APPROVER, s.case_id, snapshot["revision"], "0" * 64)
    reviewed = s.engine.review(APPROVER, s.case_id, snapshot["revision"], follow["findingsSha256"])
    assert reviewed["followup"]["review"]["equipmentActionAuthorized"] is False
    prior.assert_old_state(s)
    with pytest.raises(FollowupConflict):
        sync_recovery.SyncRecoveryThird(
            s.engine, s.pins, s.recovery.read_run, authorization=s.authorization).execute(manifest)
    assert len(sent) == 5


@pytest.mark.parametrize("damage", ["absent", "fourth", "new-time", "new-id", "old-grant", "first-id",
                                  "first-hash", "second-id", "second-hash", "deployment", "tokens", "extra"])
def test_no_other_grant_scope_or_fourth_attempt(third, damage):
    s = third
    approval = deepcopy(s.authorization)
    if damage == "absent":
        approval = None
    elif damage == "old-grant":
        approval = deepcopy(sync_recovery.APPROVAL)
    else:
        key, value = {
            "fourth": ("attempt", 4), "new-time": ("receivedAt", (s.clock["now"] + timedelta(seconds=1)).isoformat()),
            "new-id": ("authorizationId", "not-the-approved-grant"), "first-id": ("firstRecoveryId", "other"),
            "first-hash": ("firstRecoverySha256", "0" * 64), "second-id": ("predecessorRecoveryId", "other"),
            "second-hash": ("predecessorSha256", "0" * 64), "deployment": ("deploymentSha256", "0" * 64),
            "tokens": ("outputTokenLimit", 8193), "extra": ("unapproved", True)}[damage]
        approval[key] = value
    with pytest.raises((FollowupConflict, ValueError)):
        sync_recovery.SyncRecoveryThird(
            s.engine, s.pins, s.recovery.read_run, authorization=approval).prepare()
    assert s.store.read_existing(UTILITY_SYNC) == s.before_second and not s.calls


@pytest.mark.parametrize("damage", ["changed-predecessor", "unknown-predecessor", "missing-response-id",
                                  "competing", "active", "unknown", "lease", "budget", "model",
                                  "diagnostic-grant", "ready-notice", "missing-six-ids"])
def test_changed_authority_and_unknown_work_fail_closed(third, damage):
    prior.test_changed_or_uncertain_authority_stops_before_new_reservation(third, damage)


@pytest.mark.parametrize("damage", ["changed", "unknown", "response-identity", "removed", "miskeyed"])
def test_second_predecessor_cannot_be_changed_or_hidden(third, damage):
    s = third
    s.successor.execute(s.successor.prepare())
    calls = len(s.calls)
    def alter(document):
        identifier = sync_recovery.THIRD_PREDECESSOR_ID
        previous = document["followUps"][identifier]
        if damage == "changed":
            previous["error"] = "changed"
        elif damage == "unknown":
            previous["status"] = "held-unknown"
        elif damage == "response-identity":
            previous["stages"]["historical"]["requestAudit"][-1]["receipt"]["responseId"] = None
        elif damage == "removed":
            document["followUps"].pop(identifier)
        else:
            document["followUps"]["hidden"] = document["followUps"].pop(identifier)
    s.store.mutate(UTILITY_SYNC, alter)
    before = s.store.read_existing(UTILITY_SYNC)
    with pytest.raises(FollowupConflict):
        s.successor.prepare()
    with pytest.raises(FollowupConflict):
        s.engine.snapshot(s.case_id)
    assert s.store.read_existing(UTILITY_SYNC) == before and len(s.calls) == calls


@pytest.mark.parametrize("failure,expected", [("failure", "held-unknown"), ("invalid", "rejected")])
@pytest.mark.parametrize("stage", ["historical", "responseCoordinator", "exposureAssessment"])
def test_terminal_failure_no_downstream_or_grant_reuse(third, failure, expected, stage):
    prior.test_new_attempt_failure_stops_downstream_and_never_reuses_approval(third, failure, expected, stage)


@pytest.mark.parametrize("outcome", ["submitted", "failed", "unknown", "crash"])
def test_exact_third_notice_cap1_cas_and_ordinary_consumer_never_resend(third, outcome):
    prior.test_exact_notice_one_submission_even_failed_unknown_or_interrupted(third, outcome)


@pytest.mark.parametrize("changed", [False, True])
def test_expiry_preserves_both_predecessors_and_validates_chain(third, monkeypatch, changed):
    prior.test_expiry_validates_chain_before_holding_only_second_attempt(third, monkeypatch, changed)


@pytest.mark.parametrize("race", ["predecessor", "budget", "third-attempt"])
def test_atomic_admission_rechecks_chain_and_budget(third, monkeypatch, race):
    prior.test_atomic_admission_rechecks_changed_chain_and_budget(third, monkeypatch, race)


@pytest.mark.parametrize("damage", ["predecessor", "original", "deployment", "third", "alias", "marker"])
def test_corrupt_chain_blocks_portal_review_and_notice(third, damage):
    prior.test_corrupt_chain_blocks_portal_review_and_notice_without_selecting_latest(third, damage)


@pytest.mark.parametrize("status,damage,expected", [(202, None, "submitted"), (400, None, "failed"),
                                                  (202, "timeout", "unknown")])
def test_real_acs_exact_one_submission_only(third, monkeypatch, status, damage, expected):
    prior.test_real_acs_adapter_one_post_only_and_sender_rejects_unclaimed_attempt(
        third, monkeypatch, status, damage, expected)
