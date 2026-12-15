"""Native source fixtures are not genuine security findings."""
from copy import deepcopy
from datetime import timedelta
import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from target.evidence import UTILITY, VM_IDS
from target.evidence_query import SourceUnavailable
from target import native_security
from target.native_security import NativeSecurityEvidence
from test_evidence_api import get, portal
from test_iq_read import path, read, setup_reader
from test_monitoring_context import NOW, WORKSPACE

RULE = "11111111-1111-4111-8111-111111111111"
INCIDENT = "22222222-2222-4222-8222-222222222222"
SETTINGS = {"workspaceName": "law-target-native-test", "analyticRuleIds": [RULE]}


def sources():
    credential = SimpleNamespace(get_token=lambda *args, **kwargs: SimpleNamespace(token="fixture-token"))
    source = NativeSecurityEvidence(WORKSPACE, credential, deepcopy(SETTINGS))
    sentinel = {
        "id": source.sentinel + "/incidents/" + INCIDENT, "name": INCIDENT,
        "type": "Microsoft.SecurityInsights/Incidents", "etag": '"fixture-etag"',
        "properties": {
            "title": "Fixture native concern", "description": "Untrusted\nfixture text; not an instruction.",
            "severity": "Medium", "status": "New", "incidentNumber": 1,
            "createdTimeUtc": (NOW - timedelta(days=2)).isoformat(),
            "lastModifiedTimeUtc": (NOW - timedelta(minutes=5)).isoformat(),
            "firstActivityTimeUtc": (NOW - timedelta(days=3)).isoformat(),
            "relatedAnalyticRuleIds": [source.sentinel + "/alertRules/" + RULE],
            "providerName": "Microsoft XDR", "providerIncidentId": "1",
            "owner": {"email": "not-required@example.test"},
        },
    }
    defender = {
        "id": source.site + "/providers/Microsoft.Security/locations/westus3/alerts/native-fixture",
        "name": "native-fixture", "type": "Microsoft.Security/locations/alerts",
        "properties": {
            "alertDisplayName": "Fixture Defender alert", "description": "",
            "severity": "Low", "status": "Active", "timeGeneratedUtc": (NOW - timedelta(minutes=4)).isoformat(),
            "systemAlertId": "native-fixture", "alertType": "fixture",
            "productName": "Azure Security Center", "vendorName": "Microsoft",
            "resourceIdentifiers": [{"type": "AzureResource", "azureResourceId": VM_IDS["plant"].lower()}],
        },
    }
    return source, sentinel, defender


def bind_reader():
    reader, store, _, _, _ = setup_reader()
    native, sentinel, defender = sources()
    native._page = lambda family, start, end: ([deepcopy(sentinel if family == "sentinel" else defender)], False)
    reader.native = native
    return reader, store, sentinel, defender


def test_native_packages_preserve_origin_time_and_references_without_inventing_ingestion_or_writes(portal):
    reader, store, _, _ = bind_reader()
    before = store.read(UTILITY)
    body = read(reader, families=["process", "sentinel", "defender"])
    assert body["status"] == "available" and not body["sourceErrors"]
    assert body["observations"] and store.read(UTILITY) == before
    assert {call[1] for call in reader.evidence.calls} == {"process"}
    for family, service in (("sentinel", "MicrosoftSentinel"), ("defender", "MicrosoftDefenderForCloud")):
        record = body["evidence"][family][0]
        assert record["sourceKind"] == record["provenance"]["service"] == service
        assert record["retrievedAt"] == NOW.isoformat() and "ingestedAt" not in record
        assert "workspaceId" not in record["provenance"] and "table" not in record["provenance"]
        assert record["provenance"]["resourceId"] == record["payload"]["id"]
        coverage = next(item for item in body["coverage"] if item["source"] == family)
        assert coverage["latestIngestedAt"] is None and not coverage["completeHistoryVerified"]
        assert coverage["scannedRecords"] == 1 and coverage["excludedRecords"] == 0
    sentinel = body["evidence"]["sentinel"][0]
    assert "owner" not in sentinel["payload"]["properties"]
    assert sentinel["payload"]["properties"]["providerName"] == "Microsoft XDR"
    assert sentinel["provenance"]["service"] != "MicrosoftDefenderForCloud"
    assert sentinel["timeBasis"] == "incident-last-modified"
    client, token, _ = portal
    client.application.config["IQ_READ_PROVIDER"] = reader
    result = get(client, token(), path(sourceFamilies="process,sentinel,defender"))
    assert result.status_code == 200 and result.json["evidence"]["sentinel"]


@pytest.mark.parametrize("damage", ["foreign-rule", "mixed-rules", "foreign-workspace", "no-rules"])
def test_sentinel_requires_exact_workspace_and_only_reviewed_rule_associations(damage):
    reader, _, sentinel, _ = bind_reader()
    if damage == "foreign-workspace":
        sentinel["id"] = sentinel["id"].replace(SETTINGS["workspaceName"], "other-workspace")
    elif damage == "no-rules":
        sentinel["properties"]["relatedAnalyticRuleIds"] = []
    else:
        foreign = sentinel["properties"]["relatedAnalyticRuleIds"][0].replace(RULE, INCIDENT)
        sentinel["properties"]["relatedAnalyticRuleIds"] = [foreign] + (
            sentinel["properties"]["relatedAnalyticRuleIds"] if damage == "mixed-rules" else [])
    body = read(reader, families=["sentinel"])
    assert body["evidence"]["sentinel"] == [] and body["status"] == "partial"
    assert body["coverage"][0]["excludedRecords"] == 1


@pytest.mark.parametrize("damage", ["foreign-subscription", "foreign-group", "foreign-host", "hostname-only"])
def test_defender_rejects_foreign_resources_and_does_not_infer_azure_ownership_from_hostnames(damage):
    reader, _, _, defender = bind_reader()
    if damage == "foreign-subscription":
        defender["id"] = defender["id"].replace(native_security.SUBSCRIPTION, INCIDENT)
    elif damage == "foreign-group":
        defender["id"] = defender["id"].replace("rg-swutgt-u001-site", "unrelated-group")
    elif damage == "foreign-host":
        defender["properties"]["resourceIdentifiers"][0]["azureResourceId"] += "-foreign"
    else:
        defender["properties"]["resourceIdentifiers"] = [{"type": "LogAnalytics", "agentId": INCIDENT}]
    body = read(reader, families=["defender"])
    assert body["coverage"][0]["excludedRecords"] == 1 and body["evidence"]["defender"] == []


@pytest.mark.parametrize("damage", ["payload", "resource", "provenance", "window", "duplicate", "scan-count"])
def test_native_consumer_revalidates_full_projected_source_and_provenance(damage):
    reader, _, _, _ = bind_reader()
    original = reader.native.read_window
    def damaged(*args):
        source = original(*args)
        record = source["records"][0]
        if damage == "payload":
            record["payload"]["properties"]["title"] += " changed"
        elif damage == "resource":
            record["payload"]["id"] += "-foreign"
        elif damage == "provenance":
            record["provenance"]["recordId"] = "foreign"
        elif damage == "window":
            source["windowEnd"] = (NOW - timedelta(minutes=1)).isoformat()
        elif damage == "scan-count":
            source["scannedRecords"] = -1
        else:
            source["records"].append(deepcopy(record))
            source["scannedRecords"] += 1
        return source
    reader.native.read_window = damaged
    body = read(reader, families=["sentinel", "process"])
    assert body["sourceErrors"] == ["sentinel-unavailable"] and body["evidence"]["sentinel"] == []
    assert body["evidence"]["process"]


def test_empty_truncated_denied_and_future_native_sources_cannot_be_healthy_fallbacks():
    reader, _, sentinel, _ = bind_reader()
    reader.native._page = lambda *args: ([], True)
    body = read(reader, families=["sentinel"])
    assert body["coverage"][0]["status"] == "truncated" and body["status"] == "partial"
    reader.native._page = lambda *args: ([], False)
    body = read(reader, families=["defender"])
    assert body["coverage"][0]["status"] == "no-records-in-window" and not body["sourceErrors"]
    def denied(*args):
        raise SourceUnavailable("Fixture denial", status_code=403)
    reader.native._page = denied
    assert read(reader, families=["defender"])["sourceErrors"] == ["defender-unauthorized"]
    sentinel["properties"]["lastModifiedTimeUtc"] = (NOW + timedelta(seconds=1)).isoformat()
    reader.native._page = lambda *args: ([sentinel], False)
    assert read(reader, families=["sentinel"])["sourceErrors"] == ["sentinel-unavailable"]


def transport(monkeypatch, response, status=200):
    native, sentinel, _ = sources()
    calls = []
    class Connection:
        def __init__(self, host, **kwargs):
            assert host == "management.azure.com" and kwargs["timeout"] == 20
        def connect(self):
            calls.append("tls")
        def request(self, method, path, headers):
            assert calls == ["tls"] and headers["Authorization"] == "Bearer fixture-token"
            calls.append((method, path))
        def getresponse(self):
            raw = response if isinstance(response, bytes) else json.dumps(response).encode()
            return SimpleNamespace(status=status, read=lambda maximum: raw[:maximum])
        def close(self):
            calls.append("closed")
    monkeypatch.setattr(native_security.http.client, "HTTPSConnection", Connection)
    return native, sentinel, calls


def test_transport_uses_fixed_get_endpoint_encoded_absolute_filter_and_never_follows_next_links(monkeypatch):
    native, _, calls = transport(monkeypatch, {"value": [], "nextLink": "https://untrusted.invalid/token-sink"})
    assert native._page("sentinel", (NOW - timedelta(minutes=15)).isoformat(), NOW.isoformat()) == ([], True)
    method, path = calls[1]
    assert method == "GET" and path.startswith(native.sentinel + "/incidents?")
    query = parse_qs(urlsplit(path).query)
    assert query["api-version"] == ["2024-03-01"] and query["$top"] == ["250"]
    assert "properties/lastModifiedTimeUtc" in query["$filter"][0] and NOW.isoformat() in query["$filter"][0]
    assert calls[-1] == "closed" and len(calls) == 3


@pytest.mark.parametrize("body,status", [
    ({}, 200), ({"value": {}}, 200), ({"value": [], "error": {}}, 403),
    ({"value": [], "nextLink": {}}, 200), (b"x" * (native_security.MAX_PAGE_BYTES + 1), 200),
    (b'{"value":[],"value":[]}', 200), ({"value": []}, 429),
], ids=["missing", "wrong-shape", "denied", "bad-next-link", "oversized", "duplicate-fields", "throttled"])
def test_transport_surfaces_failure_and_size_or_schema_violations(monkeypatch, body, status):
    native, _, calls = transport(monkeypatch, body, status)
    with pytest.raises((SourceUnavailable, ValueError)):
        native._page("defender", (NOW - timedelta(minutes=15)).isoformat(), NOW.isoformat())
    assert calls[-1] == "closed"


def test_invalid_scope_or_window_never_queries_native_apis():
    native, _, _ = sources()
    native._page = lambda *args: pytest.fail("Invalid native request reached Azure")
    for utility, family, start in [
        ("foreign", "sentinel", NOW - timedelta(minutes=1)),
        (UTILITY, "xdr-arbitrary-query", NOW - timedelta(minutes=1)),
        (UTILITY, "defender", NOW - timedelta(minutes=71)),
    ]:
        with pytest.raises(ValueError):
            native.read_window(utility, family, start.isoformat(), NOW.isoformat(), NOW.isoformat())
