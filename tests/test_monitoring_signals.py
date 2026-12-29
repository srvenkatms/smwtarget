from types import SimpleNamespace

import pytest

from target.evidence import UTILITY
from target.evidence_api import create_app
from test_evidence import settings
from test_evidence_api import get, portal


def test_signals_reuses_authenticated_utility_boundary_and_is_read_only(portal):
    client, token, _ = portal
    calls = []
    client.application.config["MONITORING_RUNTIME"] = SimpleNamespace(signals=lambda utility, minutes:
        calls.append((utility, minutes)) or {"utilityId": utility, "windowMinutes": minutes})
    path = f"/api/utilities/{UTILITY}/signals?windowMinutes=30"
    response = get(client, token(), path)
    assert response.status_code == 200 and calls == [(UTILITY, 30)]
    assert response.headers["Cache-Control"] == "no-store"
    assert get(client, token({"roles": []}), path).status_code == 401
    assert get(client, token(), path.replace(UTILITY, "utility-02")).status_code == 403
    assert client.post(path, base_url=settings().origin, headers={"Authorization": "Bearer " + token()}).status_code == 405
    assert len(calls) == 1


@pytest.mark.parametrize("query", ["windowMinutes=1", "windowMinutes=15&windowMinutes=30",
                                  "windowMinutes=60&utilityId=utility-02"])
def test_unbounded_or_ambiguous_signals_selection_is_denied(portal, query):
    client, token, _ = portal
    assert get(client, token(), f"/api/utilities/{UTILITY}/signals?{query}").status_code == 400


def test_unconfigured_failed_or_foreign_signals_do_not_become_a_healthy_empty_list(portal):
    client, token, _ = portal
    path = f"/api/utilities/{UTILITY}/signals"
    assert get(client, token(), path).status_code == 503
    def fail(*args):
        raise RuntimeError("Fixture private state outage")
    for method in (fail, lambda *args: {"utilityId": "utility-02", "windowMinutes": 15}):
        client.application.config["MONITORING_RUNTIME"] = SimpleNamespace(signals=method)
        result = get(client, token(), path)
        assert result.status_code == 503 and "signals" not in result.json


def test_synthetic_run_signals_require_exact_persisted_evidence_workspace_and_table(portal):
    from copy import deepcopy
    from test_evidence import WORKSPACE
    client, token, provider = portal
    run = "11111111-2222-4333-8444-555555555555"
    event = "22222222-2222-4333-8444-555555555555"
    provider.synthetic_snapshot = lambda selected, minutes: {
        "utilityId": UTILITY, "syntheticRunId": selected, "synthetic": True,
        "records": [{"utilityId": UTILITY, "eventId": event, "kind": "process"}], "sourceErrors": []}
    reference = {"provenance": {"workspaceId": WORKSPACE, "table": "TargetEvidence_CL", "recordId": event}}
    concerns = [{"id": "actual-persisted-concern", "evidence": [reference]}]
    for field, foreign in (("workspaceId", run), ("table", "Event"), ("recordId", run)):
        altered = deepcopy(reference)
        altered["provenance"][field] = foreign
        concerns.append({"id": "foreign-" + field, "evidence": [altered]})
    client.application.config["MONITORING_RUNTIME"] = SimpleNamespace(signals=lambda utility, minutes: {
        "utilityId": utility, "windowMinutes": minutes, "concerns": deepcopy(concerns),
        "securityFindings": [{"unrelated": "not a run-specific finding"}]})
    response = get(client, token(), f"/api/utilities/{UTILITY}/signals?runId={run}")
    assert response.status_code == 200 and response.json["syntheticRunId"] == run
    assert [concern["id"] for concern in response.json["concerns"]] == ["actual-persisted-concern"]
    assert response.json["securityFindings"] == []
    assert response.json["runAssessment"]["status"] == "persisted-concern"
