"""Fictional native alert fixtures; no cloud queries or mutations."""
from copy import deepcopy
from datetime import timedelta
from types import SimpleNamespace

import pytest

from target.cyber_review_api import create_cyber_review_app
from target.evidence import UTILITY
from target.evidence_query import MonitorEvidence, SourceUnavailable
from target.security_alerts import ALERT_COLUMNS, SecurityAlerts
from test_evidence import settings
from test_native_security_iq import INCIDENT, NOW, RULE, sources
from test_utility_configuration import ACTOR


def reader():
    native, _, defender = sources()
    rows = [["native-fixture", "Azure Security Center", "Microsoft", "Azure Security Center",
             defender["properties"]["timeGeneratedUtc"], INCIDENT, [RULE]]]
    calls = []
    def query(statement, **options):
        calls.append((statement, options))
        return deepcopy(rows)
    evidence = SimpleNamespace(utility=UTILITY, workspace=native.workspace, _query=query)
    native._page = lambda *args: ([deepcopy(defender)], False)
    return SecurityAlerts(native, evidence, clock=lambda: NOW), rows, defender, calls


def test_populated_distinct_alerts_have_native_provenance_and_do_not_double_count_incidents_or_revisions():
    source, rows, defender, calls = reader()
    rows.append(deepcopy(rows[0]))
    body = source.read(UTILITY, 24)
    assert body["status"] == "queried" and body["total"] == body["observedTotal"] == 1
    assert body["crossSourceDuplicatesRemoved"] == 1
    sentinel, cloud = body["sources"]
    assert sentinel["count"] == cloud["count"] == 1
    assert sentinel["duplicatesRemoved"] == 1
    assert sentinel["provenance"]["collection"] == "SecurityAlert joined to SecurityIncident"
    assert cloud["provenance"]["scope"] == source.native.site
    query, options = calls[0]
    assert "join kind=inner admitted on SystemAlertId" in query
    assert "summarize arg_max(TimeGenerated, *) by SystemAlertId" in query
    assert "set_difference(Rules," in query and RULE in query
    assert source.native.sentinel.casefold() in query
    assert options == {"timespan": "P30D", "columns": ALERT_COLUMNS, "max_rows": 251}
    defender["etag"] = '"new-revision"'
    source.native._page = lambda *args: ([defender, deepcopy(defender)], False)
    assert source.read(UTILITY, 24)["total"] == 1


@pytest.mark.parametrize("hours", [24, 168, 720])
def test_exact_window_is_sent_to_each_scoped_source_and_out_of_window_cloud_alerts_are_excluded(hours):
    source, rows, defender, calls = reader()
    boundary = (NOW - timedelta(hours=hours)).isoformat()
    rows[0][4] = boundary
    defender["properties"]["timeGeneratedUtc"] = (NOW - timedelta(hours=hours, seconds=1)).isoformat()
    native_calls = []
    source.native._page = lambda *args: (native_calls.append(args) or [defender], False)
    body = source.read(UTILITY, hours)
    assert body["windowStart"] == boundary and body["windowEnd"] == NOW.isoformat()
    assert boundary in calls[0][0] and NOW.isoformat() in calls[0][0]
    assert native_calls == [("defender", boundary, NOW.isoformat())]
    assert body["sources"][1]["excludedRecords"] == 1 and body["sources"][1]["count"] == 0
    assert body["total"] == 1


def test_queried_empty_missing_binding_and_source_denial_are_distinct_without_zero_fallback():
    source, rows, _, _ = reader()
    rows.clear()
    source.native._page = lambda *args: ([], False)
    body = source.read(UTILITY, 24)
    assert body["total"] == 0 and {item["status"] for item in body["sources"]} == {"no-alerts-in-query"}
    missing = SecurityAlerts(None, None, clock=lambda: NOW).read(UTILITY, 24)
    assert missing["total"] is None and {item["status"] for item in missing["sources"]} == {"not-configured"}
    def denied(*args):
        raise SourceUnavailable("Fictional native source denial", status_code=403)
    source.native._page = denied
    body = source.read(UTILITY, 24)
    assert body["total"] is None and body["sources"][0]["count"] == 0
    assert body["sources"][1]["status"] == "unauthorized" and body["sources"][1]["observedCount"] is None
    def unavailable(*args, **kwargs):
        raise SourceUnavailable("Fictional missing SecurityAlert table", status_code=400)
    source.evidence._query = unavailable
    body = source.read(UTILITY, 24)
    assert body["sources"][0]["status"] == "unavailable"


@pytest.mark.parametrize("damage", ["foreign-rule", "foreign-incident", "out-of-window", "projection", "duplicate-time"])
def test_sentinel_result_rechecks_admitted_rules_identity_window_and_projection(damage):
    source, rows, _, _ = reader()
    if damage == "foreign-rule":
        rows[0][6] = [INCIDENT]
    elif damage == "foreign-incident":
        rows[0][5] = "untrusted"
    elif damage == "out-of-window":
        rows[0][4] = (NOW - timedelta(hours=25)).isoformat()
    elif damage == "projection":
        rows[0].pop()
    else:
        rows.append(deepcopy(rows[0]))
        rows[-1][4] = (NOW - timedelta(minutes=2)).isoformat()
    body = source.read(UTILITY, 24)
    assert body["sources"][0]["status"] == "unavailable" and body["sources"][0]["count"] is None
    assert body["sources"][1]["count"] == 1 and body["total"] is None


def test_truncation_lower_bounds_and_foreign_defender_resources_cannot_be_exact_totals():
    source, rows, defender, _ = reader()
    rows[:] = [[f"alert-{index}", *rows[0][1:]] for index in range(251)]
    source.native._page = lambda *args: ([defender], True)
    body = source.read(UTILITY, 24)
    assert body["total"] is None and body["sources"][0]["observedCount"] == 250
    assert body["sources"][0]["count"] is None and body["sources"][1]["count"] is None
    rows.clear()
    defender["properties"]["resourceIdentifiers"][0]["azureResourceId"] += "-foreign"
    source.native._page = lambda *args: ([defender], False)
    body = source.read(UTILITY, 24)
    assert body["sources"][1]["excludedRecords"] == 1 and body["total"] == 0


def test_foreign_or_mismatched_readers_and_unsupported_windows_never_query():
    source, _, _, calls = reader()
    for utility, hours in [("utility-sync", 24), (UTILITY, 48), (UTILITY, True)]:
        with pytest.raises(ValueError):
            source.read(utility, hours)
    assert not calls
    source.evidence.workspace = INCIDENT
    with pytest.raises(ValueError):
        SecurityAlerts(source.native, source.evidence)


def test_read_route_keeps_separate_view_authority_strict_origin_methods_and_exact_query_shape():
    source, _, _, calls = reader()
    authority = {"permissions": ["view"]}
    def identity(token, **kwargs):
        if token != "fixture-security-reader":
            raise ValueError("Fictional denied identity")
        assert kwargs == {"scope": "Configuration.Manage", "role": "Configuration.Administrator"}
        return ACTOR
    app = create_cyber_review_app(settings(), None, {ACTOR: {UTILITY: authority["permissions"]}},
                                 reader=SimpleNamespace(identity=identity), alert_reader=source)
    client = app.test_client()
    path = f"/api/utilities/{UTILITY}/security-alerts"
    def get(query="?windowHours=24", **options):
        return client.get(path + query, base_url=settings().origin,
                          headers={"Authorization": "Bearer fixture-security-reader"}, **options)
    assert get().status_code == 200 and get().json["total"] == 1
    before = len(calls)
    for query in ["", "?windowHours=48", "?windowHours=24&windowHours=24", "?windowHours=24&utilityId=other"]:
        assert get(query).status_code == 400
    assert client.get(path + "?windowHours=24", base_url=settings().origin).status_code == 401
    assert client.get(path.replace(UTILITY, "utility-sync") + "?windowHours=24", base_url=settings().origin,
                      headers={"Authorization": "Bearer fixture-security-reader"}).status_code == 403
    assert client.get(path + "?windowHours=24", base_url="https://untrusted.example",
                      headers={"Authorization": "Bearer fixture-security-reader"}).status_code == 403
    assert client.post(path, base_url=settings().origin,
                       headers={"Authorization": "Bearer fixture-security-reader",
                                "Origin": settings().origin}).status_code == 405
    assert len(calls) == before
    denied = create_cyber_review_app(settings(), None, {ACTOR: {UTILITY: ["view"]}},
        reader=SimpleNamespace(identity=lambda *args, **kwargs: "77777777-7777-4777-8777-777777777777"),
        alert_reader=source)
    assert denied.test_client().get(path + "?windowHours=24", base_url=settings().origin,
                                   headers={"Authorization": "Bearer fixture-security-reader"}).status_code == 403


@pytest.mark.parametrize("damage", [None, "columns", "limit", "partial"])
def test_existing_private_query_transport_accepts_only_the_explicit_alert_projection(monkeypatch, damage):
    source, rows, _, _ = reader()
    body = {"tables": [{"name": "PrimaryResult", "columns": [{"name": name} for name in ALERT_COLUMNS],
                       "rows": rows}]}
    if damage == "columns":
        body["tables"][0]["columns"][0]["name"] = "IncidentCount"
    elif damage == "limit":
        body["tables"][0]["rows"] *= 252
    elif damage == "partial":
        body["error"] = {"code": "PartialError"}
    import json
    calls = []
    connection = SimpleNamespace(
        connect=lambda: calls.append("private-TLS"),
        request=lambda method, path, **options: calls.append((method, path, json.loads(options["body"]))),
        getresponse=lambda: SimpleNamespace(status=200, read=lambda limit: json.dumps(body).encode()),
        close=lambda: calls.append("closed"))
    monkeypatch.setattr("target.evidence_query.PrivateConnection", lambda *args, **kwargs: connection)
    credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="fictional-private-token"))
    provider = MonitorEvidence(source.native.workspace, credential)
    if damage:
        with pytest.raises(SourceUnavailable):
            provider._query("SecurityAlert", timespan="P30D", columns=ALERT_COLUMNS, max_rows=251)
    else:
        assert provider._query("SecurityAlert", timespan="P30D", columns=ALERT_COLUMNS, max_rows=251) == rows
        with pytest.raises(SourceUnavailable):
            provider._query("SecurityAlert")
    assert calls[0] == "private-TLS" and calls[-1] == "closed"
    assert calls[1][0:2] == ("POST", f"/v1/workspaces/{source.native.workspace}/query")
    assert calls[1][2] == {"query": "SecurityAlert", "timespan": "P30D"}
