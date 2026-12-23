from copy import deepcopy
from datetime import datetime, timedelta, timezone
import uuid

import pytest

from target.monitoring_contract import (
    assessment_permitted, configuration_digest, evidence_gaps, validate_input, validate_result,
)
from test_utility_configuration import configuration


WORKSPACE = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
NOW = datetime(2026, 12, 8, 18, 0, tzinfo=timezone.utc)


def packet(policy):
    return {
        "schemaVersion": "1", "utilityId": policy["utilityId"],
        "evaluationId": "11111111-2222-4333-8444-555555555555",
        "configurationVersion": 1, "configurationSha256": configuration_digest(policy),
        "evaluatedAt": NOW.isoformat(),
        "windowStart": (NOW - timedelta(minutes=policy["monitoring"]["trendMinutes"])).isoformat(),
        "windowEnd": NOW.isoformat(),
        "context": {"version": policy["contextVersion"], "status": "reviewed", "contentSha256": "a" * 64},
        "evidenceStatus": "complete", "allowedTools": ["utility-iq.read-context"],
        "observations": [{
            "id": "reading-01", "assetId": "tank-01", "tag": "TankLevelPct",
            "unit": "percent", "value": 50, "quality": "good",
            "observedAt": (NOW - timedelta(seconds=30)).isoformat(), "ingestedAt": NOW.isoformat(),
            "provenance": {"workspaceId": WORKSPACE, "table": "TargetEvidence_CL",
                           "recordId": "22222222-2222-4222-8222-222222222222"},
        }],
    }


def check(request, policy):
    return validate_input(request, policy["utilityId"], configuration=policy,
                          configuration_version=1, workspace=WORKSPACE)


def result(request, policy, outcome="no-concern"):
    return {**{key: request[key] for key in ("schemaVersion", "utilityId", "evaluationId",
                                           "configurationVersion", "configurationSha256")},
            "outcome": outcome, "severity": "medium" if outcome == "potential-concern" else "none",
            "summary": "Candidate monitoring assessment; not an equipment instruction.",
            "evidenceIds": [item["id"] for item in request["observations"]],
            "gaps": evidence_gaps(request, policy)}


def check_result(value, request, policy):
    return validate_result(value, request, policy["utilityId"], configuration=policy,
                           configuration_version=1, workspace=WORKSPACE)


def test_published_policy_binding_and_two_utility_isolation():
    one, two = configuration(), configuration("utility-02")
    two["assets"][0]["limits"][0]["minimum"] = 20
    for policy in (one, two):
        request = packet(policy)
        checked = check(request, policy)
        assert check_result(result(checked, policy), checked, policy)["outcome"] == "no-concern"
        checked["observations"][0]["value"] = 80
        assert request["observations"][0]["value"] == 50
    with pytest.raises(ValueError, match="utility"):
        check(packet(one), two)
    with pytest.raises(ValueError, match="published"):
        altered = packet(two)
        altered["utilityId"] = one["utilityId"]
        check(altered, one)
    with pytest.raises(ValueError, match="published"):
        altered = packet(one)
        altered["configurationVersion"] = 2
        check(altered, one)


@pytest.mark.parametrize("change", [
    lambda r: r["observations"][0].update(assetId="foreign-tank"),
    lambda r: r["observations"][0].update(tag="UnknownTag"),
    lambda r: r["observations"][0].update(unit="mg/L"),
    lambda r: r["observations"][0].update(value=float("nan")),
    lambda r: r["observations"][0].update(value=True),
    lambda r: r["observations"][0].update(value=101),
    lambda r: r["observations"][0].update(quality="healthy"),
    lambda r: r["observations"][0]["provenance"].update(workspaceId=str(uuid.uuid4())),
    lambda r: r["observations"][0]["provenance"].update(table="Heartbeat"),
    lambda r: r["observations"][0].update(observedAt=(NOW + timedelta(seconds=1)).isoformat()),
    lambda r: r["observations"][0].update(ingestedAt=(NOW - timedelta(minutes=1)).isoformat()),
    lambda r: r["observations"][0].update(observedAt="2026-12-08T17:59:30"),
    lambda r: r.update(windowStart=(NOW - timedelta(hours=1)).isoformat()),
    lambda r: r["context"].update(version="2.0.0"),
    lambda r: r["context"].update(contentSha256="not-a-hash"),
    lambda r: r.update(allowedTools=["utility-iq.read-context", "plc.write"]),
    lambda r: r.update(notify=True),
    lambda r: r.update(configurationVersion=True),
    lambda r: r["observations"].append(deepcopy(r["observations"][0])),
], ids=["foreign-asset", "unknown-tag", "wrong-unit", "nan", "boolean-value", "physical-range",
        "quality", "foreign-workspace", "wrong-table", "future-reading", "time-order", "naive-time",
        "window", "context-version", "context-hash", "tool-escalation", "extra-action",
        "boolean-version", "duplicate-observation"])
def test_invalid_scope_units_times_and_authority_are_rejected(change):
    policy = configuration()
    request = packet(policy)
    change(request)
    with pytest.raises(ValueError):
        check(request, policy)


@pytest.mark.parametrize("status", ["missing", "stale", "unreviewed"])
def test_unavailable_or_unreviewed_context_cannot_be_healthy(status):
    policy = configuration()
    request = packet(policy)
    request["context"]["status"] = status
    if status == "missing":
        request["context"]["contentSha256"] = None
    check(request, policy)
    candidate = result(request, policy, "insufficient-evidence")
    assert candidate["gaps"] == [{"code": "context-" + status, "assetId": None, "tag": None}]
    assert check_result(candidate, request, policy)["outcome"] == "insufficient-evidence"
    candidate["outcome"] = "no-concern"
    with pytest.raises(ValueError, match="cannot imply"):
        check_result(candidate, request, policy)


def test_stale_missing_uncertain_and_partial_readings_preserve_gaps():
    policy = configuration()
    policy["assets"][0]["limits"].append(
        {"tag": "ClResidual", "unit": "mg/L", "minimum": 0.2, "maximum": 2})
    request = packet(policy)
    request["observations"][0].update(
        observedAt=(NOW - timedelta(seconds=301)).isoformat(), quality="uncertain")
    request["evidenceStatus"] = "partial"
    check(request, policy)
    gaps = evidence_gaps(request, policy)
    assert {item["code"] for item in gaps} == {
        "evidence-partial", "reading-uncertain", "reading-stale", "reading-missing"}
    candidate = result(request, policy, "potential-concern")
    with pytest.raises(ValueError, match="fresh unambiguous"):
        check_result(candidate, request, policy)
    candidate.update(outcome="insufficient-evidence", severity="none")
    assert check_result(candidate, request, policy)["gaps"] == gaps
    candidate["gaps"] = []
    with pytest.raises(ValueError, match="preserve"):
        check_result(candidate, request, policy)


def test_absent_evidence_and_no_measurements_are_not_a_success_default():
    policy = configuration()
    request = packet(policy)
    request.update(evidenceStatus="unavailable", observations=[])
    check(request, policy)
    candidate = result(request, policy, "insufficient-evidence")
    assert check_result(candidate, request, policy)["evidenceIds"] == []
    candidate.update(outcome="potential-concern", severity="low")
    with pytest.raises(ValueError, match="cited evidence"):
        check_result(candidate, request, policy)
    empty = configuration()
    empty["assets"] = []
    request = packet(empty)
    request["observations"] = []
    check(request, empty)
    assert evidence_gaps(request, empty) == [
        {"code": "no-monitored-measurements", "assetId": None, "tag": None}]


def test_freshness_boundary_and_equal_time_conflicts_are_explicit():
    policy = configuration()
    request = packet(policy)
    request["observations"][0]["observedAt"] = (NOW - timedelta(seconds=300)).isoformat()
    check(request, policy)
    assert evidence_gaps(request, policy) == []
    conflicting = deepcopy(request["observations"][0])
    conflicting.update(id="reading-02", value=70)
    conflicting["provenance"]["recordId"] = str(uuid.uuid4())
    request["observations"].append(conflicting)
    check(request, policy)
    first = evidence_gaps(request, policy)
    request["observations"].reverse()
    assert evidence_gaps(request, policy) == first == [
        {"code": "reading-uncertain", "assetId": "tank-01", "tag": "TankLevelPct"}]


def test_fresh_limit_breach_survives_unrelated_missing_coverage_but_requires_its_own_citation():
    policy = configuration()
    policy["assets"][0]["limits"].append(
        {"tag": "ClResidual", "unit": "mg/L", "minimum": 0.2, "maximum": 2})
    request = packet(policy)
    request["evidenceStatus"] = "partial"
    request["observations"][0]["value"] = 5
    check(request, policy)
    assert assessment_permitted(request, policy)
    candidate = result(request, policy, "potential-concern")
    assert check_result(candidate, request, policy)["gaps"] == evidence_gaps(request, policy)
    candidate["evidenceIds"] = []
    with pytest.raises(ValueError, match="cited evidence"):
        check_result(candidate, request, policy)
    candidate = result(request, policy)
    with pytest.raises(ValueError, match="cannot imply"):
        check_result(candidate, request, policy)
    normal = deepcopy(request["observations"][0])
    normal.update(id="reading-normal", value=50, observedAt=(NOW - timedelta(seconds=40)).isoformat())
    normal["provenance"]["recordId"] = str(uuid.uuid4())
    request["observations"].append(normal)
    candidate = result(request, policy, "potential-concern")
    candidate["evidenceIds"] = [normal["id"]]
    with pytest.raises(ValueError, match="fresh unambiguous"):
        check_result(candidate, request, policy)
    normal["observedAt"] = (NOW - timedelta(seconds=301)).isoformat()
    candidate["evidenceIds"] = [item["id"] for item in request["observations"]]
    with pytest.raises(ValueError, match="fresh unambiguous"):
        check_result(candidate, request, policy)


@pytest.mark.parametrize("damage", ["uncertain", "stale", "conflict", "unreviewed"])
def test_incomplete_coverage_cannot_admit_an_untrustworthy_limit_breach(damage):
    policy = configuration()
    request = packet(policy)
    request["evidenceStatus"] = "partial"
    reading = request["observations"][0]
    reading["value"] = 5
    if damage == "uncertain":
        reading["quality"] = "uncertain"
    elif damage == "stale":
        reading["observedAt"] = (NOW - timedelta(seconds=301)).isoformat()
    elif damage == "unreviewed":
        request["context"]["status"] = "unreviewed"
    else:
        conflicting = deepcopy(reading)
        conflicting.update(id="reading-conflicting", value=50)
        conflicting["provenance"]["recordId"] = str(uuid.uuid4())
        request["observations"].append(conflicting)
    check(request, policy)
    assert not assessment_permitted(request, policy)
    with pytest.raises(ValueError, match="fresh unambiguous"):
        check_result(result(request, policy, "potential-concern"), request, policy)


def test_complete_fresh_limit_breach_cannot_be_a_no_concern_result():
    policy = configuration()
    request = packet(policy)
    request["observations"][0]["value"] = 5
    with pytest.raises(ValueError, match="out-of-limit"):
        check_result(result(request, policy), request, policy)


@pytest.mark.parametrize("change", [
    lambda r: r.update(utilityId="utility-02"),
    lambda r: r.update(configurationVersion=2),
    lambda r: r.update(evaluationId=str(uuid.uuid4())),
    lambda r: r.update(configurationSha256="f" * 64),
    lambda r: r.update(evidenceIds=["invented-reading"]),
    lambda r: r.update(evidenceIds=["reading-01", "reading-01"]),
    lambda r: r.update(outcome="confirmed-attack"),
    lambda r: r.update(severity="critical"),
    lambda r: r.update(evidenceIds=[]),
    lambda r: r.update(equipmentAction="stop-pump"),
], ids=["foreign-utility", "version", "evaluation", "hash", "invented-citation",
        "duplicate-citation", "unsupported-outcome", "healthy-severity", "uncited-healthy", "equipment-action"])
def test_results_cannot_change_identity_invent_citations_or_gain_authority(change):
    policy = configuration()
    request = packet(policy)
    candidate = result(request, policy)
    change(candidate)
    with pytest.raises(ValueError):
        check_result(candidate, request, policy)


def test_evaluator_can_decline_without_fabricating_a_concern_or_gap():
    policy = configuration()
    request = packet(policy)
    candidate = result(request, policy, "insufficient-evidence")
    candidate["summary"] = "Evaluation unavailable; no operational conclusion."
    assert check_result(candidate, request, policy)["outcome"] == "insufficient-evidence"
    assert request["observations"][0]["value"] == 50


def test_newer_bad_reading_cannot_be_hidden_by_an_older_good_sample_or_maintenance_note():
    policy = configuration()
    policy["monitoring"]["maintenanceNote"] = "Inspection planned; this is not alarm suppression."
    request = packet(policy)
    newer = deepcopy(request["observations"][0])
    newer.update(id="reading-02", observedAt=NOW.isoformat(), quality="bad", value=-1)
    newer["provenance"]["recordId"] = str(uuid.uuid4())
    request["observations"].append(newer)
    check(request, policy)
    assert evidence_gaps(request, policy) == [
        {"code": "reading-bad", "assetId": "tank-01", "tag": "TankLevelPct"}]
    with pytest.raises(ValueError, match="cannot imply"):
        check_result(result(request, policy), request, policy)


def test_process_states_cannot_be_fractional_and_source_samples_cannot_be_duplicated():
    policy = configuration()
    policy["assets"][0]["limits"] = [
        {"tag": "PumpState", "unit": "boolean", "minimum": 0, "maximum": 1}]
    request = packet(policy)
    request["observations"][0].update(tag="PumpState", unit="boolean", value=0.5)
    with pytest.raises(ValueError, match="physical"):
        check(request, policy)
    request["observations"][0]["value"] = 1
    check(request, policy)
    duplicate = deepcopy(request["observations"][0])
    duplicate["id"] = "reading-02"
    request["observations"].append(duplicate)
    with pytest.raises(ValueError, match="Duplicate source"):
        check(request, policy)


def test_observation_batch_is_bounded_and_unavailable_query_cannot_claim_samples():
    policy = configuration()
    request = packet(policy)
    request["observations"] *= 513
    with pytest.raises(ValueError, match="bound"):
        check(request, policy)
    request = packet(policy)
    request["evidenceStatus"] = "unavailable"
    with pytest.raises(ValueError, match="cannot contain"):
        check(request, policy)


def test_assigned_procedures_require_explicit_retrieval_coverage():
    policy = configuration()
    policy["playbooks"] = [{"documentId": "tank-procedure", "version": "1.0.0"}]
    request = packet(policy)
    with pytest.raises(ValueError, match="knowledge coverage"):
        check(request, policy)
    request["knowledgeStatus"] = "unavailable"
    check(request, policy)
    assert evidence_gaps(request, policy) == [
        {"code": "knowledge-unavailable", "assetId": None, "tag": None}]
    with pytest.raises(ValueError, match="cannot imply"):
        check_result(result(request, policy), request, policy)
    request["knowledgeStatus"] = "complete"
    assert check_result(result(request, policy), request, policy)["outcome"] == "no-concern"
