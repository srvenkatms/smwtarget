from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

import pytest

from target.cyber_incident import (
    CyberIncidentRouter, MAX_BYTES, RULE_RESOURCE_ID, SENTINEL_RESOURCE_ID, TENANT, TITLE,
    SentinelIncidentNotFound, SentinelIncidentSource, SentinelIncidentUnavailable,
)
from target.evidence import UTILITY
from target.monitoring_email import RECIPIENT
from target.monitoring_state import CosmosWorkflowStore
from test_monitoring_workflow import MemoryContainer

NOW = datetime(2026, 12, 11, 22, 30, tzinfo=timezone.utc)
INCIDENT = "a0000000-0000-4000-8000-000000000001"
ACTOR = "b0000000-0000-4000-8000-000000000001"
RESOURCE = SENTINEL_RESOURCE_ID + "/incidents/" + INCIDENT


def native():
    return {
        "id": RESOURCE, "name": INCIDENT, "type": "Microsoft.SecurityInsights/incidents", "etag": '"version-1"',
        "properties": {
            "title": TITLE, "severity": "Medium", "status": "New", "incidentNumber": 17,
            "createdTimeUtc": (NOW - timedelta(minutes=10)).isoformat(),
            "lastModifiedTimeUtc": (NOW - timedelta(minutes=5)).isoformat(),
            "relatedAnalyticRuleIds": [RULE_RESOURCE_ID],
            "providerIncidentId": "native-provider-17", "providerName": "Microsoft Sentinel",
        },
    }


def source(monkeypatch, value=None, *, status=200, raw=None, damage=None):
    calls = []
    def request(method, path, headers):
        calls.append((method, path, headers))
        if damage:
            raise TimeoutError("secret token must not be logged")
    def read(bound):
        calls.append(("read", bound))
        return raw if raw is not None else json.dumps(native() if value is None else value).encode()
    transport = SimpleNamespace(connect=lambda: calls.append("TLS"), request=request,
        getresponse=lambda: SimpleNamespace(status=status, read=read), close=lambda: calls.append("close"))
    def connection(host, **kwargs):
        calls.append((host, kwargs["timeout"]))
        return transport
    def token(scope, **kwargs):
        calls.append((scope, kwargs))
        return SimpleNamespace(token="fixture-secret")
    monkeypatch.setattr("target.cyber_incident.http.client.HTTPSConnection", connection)
    return SentinelIncidentSource(SimpleNamespace(get_token=token), clock=lambda: NOW), calls


def store():
    container = MemoryContainer()
    return CosmosWorkflowStore(container, [UTILITY], document_id="cyber-impact"), container


def test_source_reads_only_exact_native_incident_with_fixed_authenticated_arm_scope(monkeypatch):
    reader, calls = source(monkeypatch)
    incident = reader.read(INCIDENT)
    assert calls[:3] == [("management.azure.com", 20), "TLS",
                        ("https://management.azure.com/.default", {"tenant_id": TENANT})]
    method, path, headers = calls[3]
    assert (method, path) == ("GET", RESOURCE + "?api-version=2024-03-01")
    assert headers == {"Authorization": "Bearer fixture-secret", "Accept": "application/json"}
    assert calls[4:] == [("read", MAX_BYTES + 1), "close"]
    assert incident["resourceId"] == RESOURCE and incident["ruleId"] == RULE_RESOURCE_ID
    assert incident["incidentId"] == INCIDENT and incident["severity"] == "medium"
    assert incident["providerIncidentId"] == "native-provider-17"
    assert incident["providerName"] == "Microsoft Sentinel" and incident["status"] == "New"
    assert incident["incidentNumber"] == 17 and incident["sourceVersion"] == '"version-1"'
    assert incident["createdAt"] == native()["properties"]["createdTimeUtc"]
    assert not any("defender" in key.lower() for key in incident)


@pytest.mark.parametrize("severity", ["Low", "Medium", "High"])
def test_source_normalizes_supported_native_severity(monkeypatch, severity):
    value = native()
    value["properties"]["severity"] = severity
    reader, _ = source(monkeypatch, value)
    assert reader.read(INCIDENT)["severity"] == severity.lower()


@pytest.mark.parametrize("changes", [
    {"id": RESOURCE + "/"}, {"id": RESOURCE.replace("rg-swutgt-u001-data", "foreign")},
    {"name": ACTOR}, {"type": "Microsoft.Compute/virtualMachines"},
    {"nextLink": "https://evil.example/next"}, {"value": []}, {"utilityId": "utility-02"},
])
def test_source_rejects_foreign_resources_paging_or_scope(monkeypatch, changes):
    reader, _ = source(monkeypatch, {**native(), **changes})
    with pytest.raises(SentinelIncidentUnavailable):
        reader.read(INCIDENT)


@pytest.mark.parametrize("identifier,kind", [
    (RESOURCE.replace("/incidents/", "/Incidents/"), "Microsoft.SecurityInsights/Incidents"),
    (RESOURCE.upper(), "MICROSOFT.SECURITYINSIGHTS/INCIDENTS"),
    (RESOURCE.lower(), "microsoft.securityinsights/incidents"),
])
def test_native_arm_casing_is_normalized_without_changing_incident_or_rule_scope(monkeypatch, identifier, kind):
    value = native()
    value.update(id=identifier, type=kind)
    value["properties"]["relatedAnalyticRuleIds"] = [RULE_RESOURCE_ID.upper()]
    reader, _ = source(monkeypatch, value)
    result = reader.read(INCIDENT)
    assert result["resourceId"] == RESOURCE and result["ruleId"] == RULE_RESOURCE_ID
    assert result["incidentId"] == INCIDENT


@pytest.mark.parametrize("changes", [
    {"relatedAnalyticRuleIds": []}, {"relatedAnalyticRuleIds": [RULE_RESOURCE_ID + "-foreign"]},
    {"relatedAnalyticRuleIds": [RULE_RESOURCE_ID, RULE_RESOURCE_ID + "-foreign"]},
    {"relatedAnalyticRuleIds": None}, {"title": TITLE + "\n"}, {"title": "different alert"},
    {"severity": "Informational"}, {"severity": "medium"}, {"severity": None},
    {"status": "not-native"}, {"utilityId": "utility-02"}, {"incidentNumber": True},
    {"createdTimeUtc": (NOW - timedelta(days=31)).isoformat()},
    {"lastModifiedTimeUtc": (NOW + timedelta(seconds=1)).isoformat()},
    {"createdTimeUtc": NOW.isoformat()}, {"lastModifiedTimeUtc": "2026-12-11T21:00:00"},
    {"providerIncidentId": "bad\r\nmetadata"}, {"providerName": {"endpoint": "https://evil"}},
])
def test_source_rejects_untrusted_native_fields(monkeypatch, changes):
    value = native()
    value["properties"].update(changes)
    reader, _ = source(monkeypatch, value)
    with pytest.raises(SentinelIncidentUnavailable):
        reader.read(INCIDENT)


def test_missing_rule_association_is_not_admitted(monkeypatch):
    value = native()
    del value["properties"]["relatedAnalyticRuleIds"]
    reader, _ = source(monkeypatch, value)
    with pytest.raises(SentinelIncidentUnavailable):
        reader.read(INCIDENT)


@pytest.mark.parametrize("status", [301, 302, 401, 403, 429, 500])
def test_http_errors_and_redirects_never_follow_or_succeed(monkeypatch, status):
    reader, calls = source(monkeypatch, status=status)
    with pytest.raises(SentinelIncidentUnavailable):
        reader.read(INCIDENT)
    assert len([item for item in calls if isinstance(item, tuple) and item[0] == "GET"]) == 1
    assert calls[-1] == "close"


def test_missing_exact_incident_is_explicit(monkeypatch):
    reader, _ = source(monkeypatch, status=404)
    with pytest.raises(SentinelIncidentNotFound):
        reader.read(INCIDENT)


@pytest.mark.parametrize("raw", [b"{", b'{"id":1,"id":2}', b'{"id":NaN}', b"[]", b"x" * (MAX_BYTES + 1)],
                         ids=["malformed", "duplicate-fields", "nonfinite", "array", "oversized"])
def test_malformed_duplicate_nonfinite_or_oversized_responses_are_rejected(monkeypatch, raw):
    reader, _ = source(monkeypatch, raw=raw)
    with pytest.raises(SentinelIncidentUnavailable):
        reader.read(INCIDENT)


@pytest.mark.parametrize("case_id", [INCIDENT.upper(), INCIDENT.replace("-", ""), "../incidents", None])
def test_invalid_case_ids_cannot_make_network_requests(monkeypatch, case_id):
    reader, calls = source(monkeypatch)
    with pytest.raises(ValueError):
        reader.read(case_id)
    assert calls == []


def test_admission_reads_real_source_before_store_and_creates_only_one_initial_outbox_entry(monkeypatch):
    reader, calls = source(monkeypatch)
    workflow_store, container = store()
    def read(case_id):
        assert not container.operations
        return reader.read(case_id)
    router = CyberIncidentRouter(workflow_store, SimpleNamespace(read=read), lambda: NOW)
    case = router.admit(INCIDENT, ACTOR)
    state = workflow_store.read(UTILITY)
    message_id = case["initialNotificationId"]
    assert case["securityIncident"]["incidentId"] == INCIDENT
    assert len(state["notifications"]) == 1 and not state["tasks"]
    entry = state["notifications"][message_id]
    assert entry == {
        "kind": "cybersecurity-initial", "messageId": message_id, "utilityId": UTILITY,
        "caseId": INCIDENT, "recipient": RECIPIENT, "status": "pending", "attempts": 0,
        "severity": "medium", "summary": entry["summary"], "lease": None,
        "createdAt": NOW.isoformat(), "admittedBy": ACTOR,
    }
    assert "suspicious-access" in entry["summary"] and "independent review" in entry["summary"]
    assert "pending" in entry["summary"] and "not established compromise" in entry["summary"]
    assert len(entry["summary"]) <= 2000
    assert all(item[0] != "POST" for item in calls if isinstance(item, tuple))


def test_duplicate_admission_refreshes_metadata_preserves_case_and_never_resets_email(monkeypatch):
    reader, _ = source(monkeypatch)
    workflow_store, container = store()
    router = CyberIncidentRouter(workflow_store, reader, lambda: NOW)
    first = router.admit(INCIDENT, ACTOR)
    message_id = first["initialNotificationId"]
    def update(state):
        state["cases"][INCIDENT].update(report={"hash": "keep"}, impact={"status": "complete"})
        state["notifications"][message_id].update(status="submitted", attempts=1, operationId=ACTOR)
    workflow_store.mutate(UTILITY, update)
    container.conflicts = 1
    changed = native()
    changed["etag"] = '"version-2"'
    changed["properties"]["status"] = "Active"
    changed_reader, calls = source(monkeypatch, changed)
    router.source = changed_reader
    saved = router.admit(INCIDENT, ACTOR)
    assert saved["report"] == {"hash": "keep"} and saved["impact"] == {"status": "complete"}
    assert saved["securityIncident"]["sourceVersion"] == '"version-2"'
    state = workflow_store.read(UTILITY)
    assert len(state["notifications"]) == 1
    assert state["notifications"][message_id]["status"] == "submitted"
    assert state["notifications"][message_id]["attempts"] == 1
    assert len([item for item in calls if isinstance(item, tuple) and item[0] == "GET"]) == 1
    workflow_store.mutate(UTILITY, lambda state: state["notifications"].clear())
    router.admit(INCIDENT, ACTOR)
    assert workflow_store.read(UTILITY)["notifications"] == {}


@pytest.mark.parametrize("damage", ["timeout", "association"])
def test_source_failure_or_missing_association_causes_no_store_initialization(monkeypatch, damage):
    value = native()
    if damage == "association":
        value["properties"]["relatedAnalyticRuleIds"] = []
    reader, _ = source(monkeypatch, value, damage="timeout" if damage == "timeout" else None)
    workflow_store, container = store()
    with pytest.raises(SentinelIncidentUnavailable):
        CyberIncidentRouter(workflow_store, reader, lambda: NOW).admit(INCIDENT, ACTOR)
    assert container.operations == []


@pytest.mark.parametrize("changes", [{"utilityId": "foreign"}, {"incidentId": ACTOR},
                                   {"resourceId": RESOURCE + "/foreign"}, {"ruleId": "foreign"}])
def test_router_revalidates_source_scope_before_cas(monkeypatch, changes):
    reader, _ = source(monkeypatch)
    incident = reader.read(INCIDENT)
    incident.update(changes)
    workflow_store, container = store()
    with pytest.raises(ValueError):
        CyberIncidentRouter(workflow_store, SimpleNamespace(read=lambda _: incident), lambda: NOW).admit(INCIDENT, ACTOR)
    assert container.operations == []


def test_router_cannot_use_other_document_or_recipient():
    workflow_store, _ = store()
    with pytest.raises(ValueError):
        CyberIncidentRouter(workflow_store, None, lambda: NOW, recipient="foreign@example.com")
    workflow_store.document_id = "workflow"
    with pytest.raises(ValueError):
        CyberIncidentRouter(workflow_store, None, lambda: NOW)


def test_initial_cas_retry_does_not_repeat_source_or_recreate_sent_email(monkeypatch):
    reader, calls = source(monkeypatch)
    workflow_store, container = store()
    workflow_store.read(UTILITY)
    container.conflicts = 1
    case = CyberIncidentRouter(workflow_store, reader, lambda: NOW).admit(INCIDENT, ACTOR)
    state = workflow_store.read(UTILITY)
    assert list(state["notifications"]) == [case["initialNotificationId"]]
    assert len([item for item in calls if isinstance(item, tuple) and item[0] == "GET"]) == 1


def test_router_stores_only_admitted_metadata_and_returns_a_private_copy(monkeypatch):
    reader, _ = source(monkeypatch)
    incident = reader.read(INCIDENT)
    incident["untrustedEndpoint"] = "https://foreign.example"
    workflow_store, _ = store()
    case = CyberIncidentRouter(
        workflow_store, SimpleNamespace(read=lambda _: incident), lambda: NOW).admit(INCIDENT, ACTOR)
    assert "untrustedEndpoint" not in case["securityIncident"]
    case["securityIncident"]["status"] = "tampered"
    assert workflow_store.read(UTILITY)["cases"][INCIDENT]["securityIncident"]["status"] == "New"


@pytest.mark.parametrize("case_id,actor", [(INCIDENT.upper(), ACTOR), (INCIDENT, ACTOR.upper())])
def test_invalid_admission_identifiers_make_no_source_or_store_calls(case_id, actor):
    workflow_store, container = store()
    calls = []
    router = CyberIncidentRouter(workflow_store, SimpleNamespace(read=lambda _: calls.append("source")), lambda: NOW)
    with pytest.raises(ValueError):
        router.admit(case_id, actor)
    assert calls == container.operations == []
