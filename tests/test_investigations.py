"""Investigation projections never run agents, mutate cases or resolve incidents."""
from copy import deepcopy
import pytest

from target.cyber_review_api import create_cyber_review_app
from target.evidence import UTILITY
from target.investigations import _summary, snapshot
from target.monitoring_state import WorkflowUnavailable
from test_agentic_demo import runtime
from test_cyber_review import INCIDENT, api_fixture
from test_evidence import settings
from test_failed_signins import admit, setup


def test_empty_history_is_a_true_point_read_without_initializing_workflow():
    client, workflow, _, _ = api_fixture()
    before = deepcopy(workflow.store.container.documents)
    headers = {"Authorization": "Bearer fixture-token"}
    response = client.get(f"/api/utilities/{UTILITY}/investigations", base_url=settings().origin, headers=headers)
    assert response.status_code == 200 and response.json["cases"] == []
    assert response.json["runtime"] == {"enabled": False, "notificationsEnabled": False, "visibility": None}
    assert workflow.store.container.documents == before
    assert response.headers["Cache-Control"] == "no-store"
    assert all(operation[0] == "GET" for operation in workflow.store.container.operations)


def test_both_sources_are_minimized_and_timelines_do_not_claim_native_detection():
    impact, _, review, native = setup()
    admit(impact)
    before = deepcopy(impact.store.container.documents)
    result = snapshot(review, impact)
    assert len(result["cases"]) == 2
    audit = next(case for case in result["cases"] if case["sourceKind"] == "hmi-failed-signins")
    imported = next(case for case in result["cases"] if case["sourceKind"] == "native-report")
    assert audit["active"] is True and imported["state"] == "awaiting-human"
    assert imported["id"] == INCIDENT and imported["reportVersion"] == 1
    assert imported["waitingOn"] == ["Authorized report review"]
    assert len(audit["stages"]) == 5 and audit["assetIds"] == ["hmi-01"]
    assert audit["incidentResolution"] == imported["incidentResolution"] == "not-established"
    assert impact.store.container.documents == before
    assert "reportMarkdown" not in repr(result) and "recipient" not in repr(result["cases"])
    assert "sourceFinding" not in repr(result) and "reservation" not in repr(result)
    assert "reportMarkdown" in native["versions"][0]["packet"]
    dates = [entry["at"] for entry in audit["timeline"] if entry["at"]]
    assert dates == sorted(dates)


def test_completed_models_remain_active_until_operator_review_and_never_resolve_source(monkeypatch):
    rt, calls, impact_calls, monitoring_calls, sent, *_ = runtime(monkeypatch)
    rt.tick_once()
    before = deepcopy(rt.workflow.store.container.documents)
    counts = [len(calls), len(impact_calls), len(monitoring_calls), len(sent)]
    result = snapshot(rt.workflow.review, rt.workflow)
    audit = next(case for case in result["cases"] if case["sourceKind"] == "hmi-failed-signins")
    assert all(stage["status"] == "completed" for stage in audit["stages"])
    assert audit["state"] == "awaiting-human" and audit["active"] is True
    assert len(audit["waitingOn"]) == 2
    assert any(event["label"] == "Operator Coach: completed" and
               "Validated outcome: guidance" in event["detail"] for event in audit["timeline"])
    assert audit["incidentResolution"] == "not-established"
    assert rt.workflow.store.container.documents == before
    assert counts == [len(calls), len(impact_calls), len(monitoring_calls), len(sent)]
    case = rt.workflow.failed_signins.status()["cases"][0]
    coaching = case["operatorCoaching"]
    from test_utility_configuration import APPROVER
    coach = rt.workflow.operator_coach
    coach.record_action(case["id"], APPROVER, 0, coaching["coachingSha256"])
    coach.record_action(case["id"], APPROVER, 1, coaching["coachingSha256"], step=1, reviewed=True)
    rt.workflow.poll(rt.sender)
    audit = next(case for case in snapshot(rt.workflow.review, rt.workflow)["cases"]
                 if case["sourceKind"] == "hmi-failed-signins")
    assert audit["waitingOn"] == [] and audit["state"] == "analysis-completed"
    assert audit["active"] is False and audit["incidentResolution"] == "not-established"
    assert any(event["label"] == "Guidance acknowledged" for event in audit["timeline"])


def test_stale_and_unknown_advice_are_attention_not_completed_history(monkeypatch):
    rt, *_ = runtime(monkeypatch, failure="target-exposure-assessor")
    rt.tick_once()
    result = snapshot(rt.workflow.review, rt.workflow)
    audit = next(case for case in result["cases"] if case["sourceKind"] == "hmi-failed-signins")
    assert audit["state"] == "needs-attention" and audit["active"]
    assert next(stage for stage in audit["stages"] if stage["key"] == "exposure")["summary"] == ""
    rt.workflow.store.mutate(UTILITY, lambda state: next(iter(state["cases"].values()))[
        "sourceFinding"]["records"][0]["payload"].update(source="changed-fixture"))
    audit = next(case for case in snapshot(rt.workflow.review, rt.workflow)["cases"]
                 if case["sourceKind"] == "hmi-failed-signins")
    assert audit["state"] == "needs-attention"
    assert all(not stage["summary"] for stage in audit["stages"])


def test_investigation_route_reuses_authentication_scope_origin_and_get_only_boundary():
    client, workflow, packet, actor = api_fixture()
    workflow.submit(actor["id"], 0, packet)
    path, origin = f"/api/utilities/{UTILITY}/investigations", settings().origin
    headers = {"Authorization": "Bearer fixture-token"}
    assert client.get(path, base_url=origin).status_code == 401
    assert client.get(path.replace(UTILITY, "other-utility"), base_url=origin, headers=headers).status_code == 403
    assert client.get(path + "?utility=other", base_url=origin, headers=headers).status_code == 400
    assert client.get(path, base_url=origin, headers={**headers, "Origin": "https://foreign.invalid"}).status_code == 403
    assert client.post(path, base_url=origin, headers={**headers, "Origin": origin}, json={}).status_code == 405
    response = client.get(path, base_url=origin, headers=headers)
    assert response.status_code == 200 and response.json["cases"][0]["id"] == INCIDENT


def test_history_outage_is_explicit_and_never_returned_as_an_empty_success(monkeypatch):
    client, workflow, _, _ = api_fixture()
    def unavailable(*_):
        raise WorkflowUnavailable("Fixture history unavailable")
    monkeypatch.setattr(workflow.store, "read_existing", unavailable)
    response = client.get(f"/api/utilities/{UTILITY}/investigations", base_url=settings().origin,
                          headers={"Authorization": "Bearer fixture-token"})
    assert response.status_code == 503 and "cases" not in response.json


def test_missing_impact_history_does_not_create_it_when_reading_native_case_status():
    impact, _, review, _ = setup()
    assert impact.store.container.documents == {}
    value = snapshot(review, impact)
    assert len(value["cases"]) == 1 and value["cases"][0]["state"] == "awaiting-human"
    assert impact.store.container.documents == {}


@pytest.mark.parametrize("status", ["budget-held", "unavailable"])
def test_held_or_unavailable_processing_cannot_look_completed(status):
    impact, _, _, _ = setup()
    admit(impact)
    case = impact.failed_signins.status()["cases"][0]
    case["responseCoordination"] = {"status": status}
    value = _summary(case)
    assert value["state"] == "needs-attention" and value["active"]


def test_native_assessment_selection_is_exact_and_dispatch_time_is_recorded():
    _, _, _, case = setup()
    task = {"status": "completed", "dispatchedAt": case["versions"][0]["submittedAt"],
            "completedAt": case["versions"][0]["submittedAt"]}
    value = _summary(case, native=True, tasks=[task])
    assert value["stages"][0]["dispatchedAt"] == task["dispatchedAt"]
    assert value["stages"][0]["startedAt"] is None
    assert any(event["label"] == "Historical plant assessment queued" for event in value["timeline"])
    with pytest.raises(ValueError, match="Multiple assessments"):
        _summary(case, native=True, tasks=[task, task])
