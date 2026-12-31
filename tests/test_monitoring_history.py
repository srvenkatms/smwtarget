from copy import deepcopy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import uuid

import pytest

from target.evidence import UTILITY
from target.monitoring_history import snapshot
from target.monitoring_runtime import MonitoringRuntime
from target.monitoring_state import CosmosWorkflowStore, _initial
from target.monitoring_workflow import _identity
from target.utility_scope import UTILITY_SYNC
from test_evidence import ACTOR, settings
from test_evidence_api import get, portal
from test_monitoring_workflow import MemoryContainer
from test_sync_recovery_third import third

NOW = datetime(2026, 12, 30, 23, tzinfo=timezone.utc)


def history_document(utility=UTILITY):
    value = _initial(utility)
    for index, (tag, condition, days, status) in enumerate([
        ("ClResidual", "below-minimum", 2, "awaiting-human-review"),
        ("TankLevelPct", "above-maximum", 1, "pending-mon07"),
        ("ClResidual", "below-minimum", 3, "human-reviewed-accept"),
    ]):
        key = str(uuid.UUID(int=index + 1))
        value["cases"][key] = {
            "id": key, "utilityId": utility, "kind": "potential-concern", "incidentStatus": "not-confirmed",
            "severity": "medium", "tag": tag, "condition": condition,
            "firstObservedAt": (NOW - timedelta(days=days, minutes=5)).isoformat(),
            "lastObservedAt": (NOW - timedelta(days=days)).isoformat(), "operatorResolution": "not-recorded",
        }
        value["followUps"][_identity("monitoring-follow-up", key)] = {
            "id": _identity("monitoring-follow-up", key), "utilityId": utility, "concernId": key,
            "status": status, "review": {"decision": "accept"} if index == 2 else None,
        }
    return value


def test_retained_history_uses_event_times_not_recent_window_and_never_treats_review_as_resolution():
    document = history_document()
    document["cases"][str(uuid.UUID(int=2))]["notes"] = "PRIVATE-NOTES-FIXTURE"
    document["followUps"][_identity("monitoring-follow-up", str(uuid.UUID(int=2)))]["draft"] = {
        "text": "PRIVATE-DRAFT-FIXTURE", "recipient": "PRIVATE-RECIPIENT-FIXTURE"}
    before = deepcopy(document)
    body = snapshot(document, UTILITY, NOW)
    assert body["caseCount"] == 3 and body["latestCase"]["id"] == str(uuid.UUID(int=2))
    assert body["pending"] == {"investigation": 1, "humanReview": 1}
    assert body["resolutionUnknownCount"] == 3
    assert body["issueTypes"] == [
        {"label": "ClResidual / below-minimum", "count": 2},
        {"label": "TankLevelPct / above-maximum", "count": 1},
    ]
    assert body["coverage"]["status"] == "partial" and body["coverage"]["truncated"] is False
    assert body["latestCase"]["incidentResolution"] == "not-established"
    assert "PRIVATE-" not in str(body)
    assert document == before


def test_history_does_not_double_count_or_hide_the_three_recovery_attempts_as_cases(third):
    s = third
    s.successor.execute(s.successor.prepare())
    before = s.store.read_existing(UTILITY_SYNC)
    body = snapshot(before, UTILITY_SYNC, s.clock["now"])
    assert body["caseCount"] == 1 and body["pending"]["humanReview"] == 1
    assert body["latestCase"]["followupStatus"] == "awaiting-human-review"
    assert len(before["followUps"]) == 4 and len(body["issueTypes"]) == 1
    assert s.store.read_existing(UTILITY_SYNC) == before


def test_history_empty_uncategorized_invalid_and_overflow_states_are_not_silently_truncated():
    empty = snapshot(_initial(UTILITY), UTILITY, NOW)
    assert empty["caseCount"] == 0 and empty["latestCase"] is None and empty["issueTypes"] == []
    assert empty["coverage"]["firstObservedAt"] is None
    document = history_document()
    for case in document["cases"].values():
        case.pop("tag"); case.pop("condition")
    assert snapshot(document, UTILITY, NOW)["issueTypes"] == [{"label": "Uncategorized", "count": 3}]
    for mutate in [
        lambda value: value.update(utilityId=UTILITY_SYNC),
        lambda value: value["cases"][str(uuid.UUID(int=1))].update(utilityId=UTILITY_SYNC),
        lambda value: value["cases"][str(uuid.UUID(int=1))].update(lastObservedAt="bad-time"),
        lambda value: value["cases"].update({str(uuid.UUID(int=i)): {} for i in range(129)}),
    ]:
        broken = deepcopy(document); mutate(broken)
        with pytest.raises((ValueError, KeyError)):
            snapshot(broken, UTILITY, NOW)


def test_runtime_history_uses_only_existing_point_read_with_no_worker_or_initializing_write():
    calls = []
    container = MemoryContainer()
    operation = container.operation
    container.operation = lambda *args: calls.append(args[:2]) or operation(*args)
    instance = MonitoringRuntime.__new__(MonitoringRuntime)
    instance.utility, instance.clock = UTILITY, lambda: NOW
    instance.store = CosmosWorkflowStore(container, [UTILITY])
    assert instance.history(UTILITY)["caseCount"] == 0
    assert calls == [("GET", UTILITY)]
    with pytest.raises(ValueError):
        instance.history(UTILITY_SYNC)
    assert calls == [("GET", UTILITY)]

def test_case_inventory_is_opt_in_minimized_bounded_and_preserves_original_identities(portal):
    client, token, _ = portal
    document = history_document()
    document["cases"][str(uuid.UUID(int=1))]["private"] = "PRIVATE-NOTES"
    before = deepcopy(document)
    calls = []
    def history(utility, *, include_cases=False):
        calls.append((utility, include_cases))
        return snapshot(document, utility, NOW, include_cases=include_cases)
    client.application.config["MONITORING_RUNTIME"] = SimpleNamespace(history=history)
    path = f"/api/utilities/{UTILITY}/monitoring-cases"
    result = get(client, token(), path)
    assert result.status_code == 200 and result.json["caseCount"] == 3
    assert {row["id"] for row in result.json["cases"]} == set(document["cases"])
    assert "PRIVATE-" not in result.text
    assert "cases" not in snapshot(document, UTILITY, NOW)
    assert document == before and calls == [(UTILITY, True)]
    assert get(client, token({"roles": []}), path).status_code == 401
    assert get(client, token(), path.replace(UTILITY, UTILITY_SYNC)).status_code == 403
    assert get(client, token(), path + "?caseId=" + str(uuid.UUID(int=1))).status_code == 400
    assert client.post(path, base_url=settings().origin).status_code == 405
    assert calls == [(UTILITY, True)]


def test_history_endpoint_retains_reader_role_utility_and_read_only_boundaries(portal):
    client, token, _ = portal
    calls = []
    client.application.config["MONITORING_RUNTIME"] = SimpleNamespace(history=lambda utility:
        calls.append(utility) or snapshot(history_document(), utility, NOW))
    path = f"/api/utilities/{UTILITY}/monitoring-history"
    response = get(client, token(), path)
    assert response.status_code == 200 and response.json["caseCount"] == 3
    assert response.headers["Cache-Control"] == "no-store"
    assert get(client, token({"roles": []}), path).status_code == 401
    assert get(client, token({"scp": "Configuration.Manage"}), path).status_code == 401
    assert get(client, token(), path.replace(UTILITY, UTILITY_SYNC)).status_code == 403
    assert get(client, token(), path + "?windowMinutes=15").status_code == 400
    assert get(client, token(), path + "?runId=old-run").status_code == 400
    assert client.post(path, base_url=settings().origin).status_code == 405
    assert calls == [UTILITY]
    client.application.config["MONITORING_RUNTIME"] = SimpleNamespace(history=lambda utility:
        snapshot(history_document(UTILITY_SYNC), UTILITY_SYNC, NOW))
    foreign = get(client, token(), path)
    assert foreign.status_code == 503 and "caseCount" not in foreign.json


@pytest.mark.parametrize("portal", [{ACTOR: [UTILITY, UTILITY_SYNC]}], indirect=True)
def test_history_routes_each_granted_utility_to_only_its_source_and_fails_without_fallback(portal):
    client, token, _ = portal
    calls = []
    client.application.config["MONITORING_RUNTIME"] = SimpleNamespace(history=lambda utility:
        calls.append(utility) or snapshot(history_document(), utility, NOW))
    client.application.config["UTILITY_SYNC_SERVICES"] = {"monitoring": SimpleNamespace(history=lambda utility:
        calls.append(utility) or snapshot(_initial(utility), utility, NOW))}
    path = f"/api/utilities/{UTILITY_SYNC}/monitoring-history"
    result = get(client, token(), path)
    assert result.status_code == 200 and result.json["caseCount"] == 0 and calls == [UTILITY_SYNC]
    client.application.config["UTILITY_SYNC_SERVICES"] = None
    assert get(client, token(), path).status_code == 503
    client.application.config["UTILITY_SYNC_SERVICES"] = {"monitoring": SimpleNamespace(history=lambda utility:
        (_ for _ in ()).throw(RuntimeError("Fixture storage unavailable")))}
    failed = get(client, token(), path)
    assert failed.status_code == 503 and "caseCount" not in failed.json and calls == [UTILITY_SYNC]
