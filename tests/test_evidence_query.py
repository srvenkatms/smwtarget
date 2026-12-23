from datetime import datetime, timezone
import json
from types import SimpleNamespace

import pytest

from target.evidence import COLUMNS, VM_IDS, owned_vm_ids, normalize
from target.evidence_query import MonitorEvidence, PrivateConnection, SourceUnavailable, query_text
from test_evidence import WORKSPACE, process_row


def test_query_templates_are_fixed_bounded_and_owned():
    for family in ("process", "audit", "health", "hosts"):
        text = query_text(family, 15)
        assert "top 250" in text and "ago(15m)" in text and "ingestion_time()" in text
    assert all(value in query_text("hosts", 15) for value in VM_IDS.values())
    with pytest.raises(ValueError):
        query_text("arbitrary-query", 15)
    with pytest.raises(ValueError):
        query_text("process", 61)


def test_replacement_generation_uses_logical_roles_but_only_current_host_resources(monkeypatch):
    current = owned_vm_ids("r1")
    for role, identifier in current.items():
        monkeypatch.setitem(VM_IDS, role, identifier)
    text = query_text("hosts", 15)
    assert f'_ResourceId =~ "{current["hmi"]}","hmi"' in text
    assert "vm-tgt-hmi-r1" in text and 'Source=case(' in text
    stamp = datetime.now(timezone.utc).isoformat()
    row = ["a" * 64, stamp, stamp, "hmi", "heartbeat", "{}", current["hmi"]]
    assert normalize(row, WORKSPACE, datetime.now(timezone.utc))["sourceAssetId"] == current["hmi"]
    row[-1] = current["hmi"].removesuffix("-r1")
    with pytest.raises(ValueError, match="owned"):
        normalize(row, WORKSPACE, datetime.now(timezone.utc))
    with pytest.raises(ValueError, match="generation"):
        owned_vm_ids("../../other")


def test_private_dns_guard_fails_before_any_connection_or_token(monkeypatch):
    monkeypatch.setattr("target.evidence_query.socket.getaddrinfo", lambda *a, **k: [
        (0, 0, 0, "", ("10.60.2.4", 443)), (0, 0, 0, "", ("20.1.1.1", 443))])
    monkeypatch.setattr("target.evidence_query.socket.create_connection",
                        lambda *a, **k: pytest.fail("Mixed/public DNS must not connect"))
    with pytest.raises(SourceUnavailable, match="private"):
        PrivateConnection("api.loganalytics.azure.com").connect()


def test_private_tls_connection_is_pinned_to_validated_ip(monkeypatch):
    calls = []
    raw = SimpleNamespace(close=lambda: None)
    monkeypatch.setattr("target.evidence_query.socket.getaddrinfo",
                        lambda *a, **k: [(0, 0, 0, "", ("10.60.2.7", 443))])
    monkeypatch.setattr("target.evidence_query.socket.create_connection",
                        lambda address, timeout: calls.append(address) or raw)
    connection = PrivateConnection("api.loganalytics.azure.com")
    connection._context = SimpleNamespace(wrap_socket=lambda sock, server_hostname: calls.append(server_hostname) or sock)
    connection.connect()
    assert calls == [("10.60.2.7", 443), "api.loganalytics.azure.com"]


def test_source_failure_does_not_masquerade_as_no_events(monkeypatch):
    provider = MonitorEvidence(WORKSPACE, None)
    def query(family, minutes):
        if family == "hosts":
            raise SourceUnavailable("No connectivity")
        if family == "process":
            return [process_row(observed=datetime.now(timezone.utc), ingested=datetime.now(timezone.utc))]
        return []
    monkeypatch.setattr(provider, "query", query)
    body = provider.snapshot(15)
    assert body["process"] is not None and body["sourceErrors"] == ["hosts"]
    assert all(h["status"] == "unavailable" for h in body["health"] if h["kind"] == "heartbeat")


def test_corrupt_source_discards_whole_family_not_partial_success(monkeypatch):
    provider = MonitorEvidence(WORKSPACE, None)
    monkeypatch.setattr(provider, "query", lambda family, minutes: [process_row(), []] if family == "process" else [])
    body = provider.snapshot(15)
    assert body["process"] is None and body["sourceErrors"] == ["process"]


def test_query_family_cannot_accept_other_valid_evidence(monkeypatch):
    provider = MonitorEvidence(WORKSPACE, None)
    monkeypatch.setattr(provider, "query", lambda family, minutes: [
        process_row(observed=datetime.now(timezone.utc), ingested=datetime.now(timezone.utc))]
        if family == "audit" else [])
    body = provider.snapshot(15)
    assert body["records"] == [] and body["sourceErrors"] == ["audit"]


@pytest.mark.parametrize("damage", ["redirect", "partial", "columns", "table", "oversize"])
def test_monitor_transport_does_not_follow_redirects_or_accept_partial_invalid_results(monkeypatch, damage):
    body = {"tables": [{"name": "PrimaryResult",
                       "columns": [{"name": name} for name in COLUMNS], "rows": []}]}
    if damage == "partial":
        body["error"] = {"code": "PartialError"}
    elif damage == "columns":
        body["tables"][0]["columns"] = [None]
    elif damage == "table":
        body["tables"] = [None]
    data = b"x" * 2_000_001 if damage == "oversize" else json.dumps(body).encode()
    calls = []
    connection = SimpleNamespace(
        connect=lambda: calls.append("private-TLS"),
        request=lambda *args, **kwargs: calls.append(kwargs["headers"]["Authorization"]),
        getresponse=lambda: SimpleNamespace(status=302 if damage == "redirect" else 200,
                                             read=lambda limit: data),
        close=lambda: calls.append("closed"))
    monkeypatch.setattr("target.evidence_query.PrivateConnection", lambda *args, **kwargs: connection)
    identity = SimpleNamespace(get_token=lambda scope: calls.append(scope) or SimpleNamespace(token="fixture-server-token"))
    with pytest.raises(SourceUnavailable):
        MonitorEvidence(WORKSPACE, identity).query("process", 15)
    assert calls == ["private-TLS", "https://api.loganalytics.io/.default", "Bearer fixture-server-token", "closed"]
