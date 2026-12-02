from datetime import datetime, timedelta, timezone
import io
import json
import socket
import ssl
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler

import pytest

import verify_ingestion as ingestion

NOW = datetime(2026, 11, 23, 22, tzinfo=timezone.utc)
EXPECTED = {("plant", "process"): timedelta(minutes=5)}
WORKSPACE = "12345678-1234-1234-1234-123456789abc"


@pytest.mark.parametrize("seconds,accepted", [(299, True), (301, False), (-59, True), (-61, False)])
def test_actual_record_age_thresholds(seconds, accepted):
    rows = [["plant", "process", 1, (NOW - timedelta(seconds=seconds)).isoformat()]]
    if accepted:
        assert ingestion.require_records(rows, EXPECTED, NOW)[0]["records"] == 1
    else:
        with pytest.raises(RuntimeError, match="stale or future"):
            ingestion.require_records(rows, EXPECTED, NOW)


@pytest.mark.parametrize("rows", [
    [], [["hmi", "hmi-health", 1, NOW.isoformat()]],
    [["plant", "process", 0, NOW.isoformat()]],
    [["plant", "process", True, NOW.isoformat()]],
    [["plant", "process", 1, NOW.replace(tzinfo=None).isoformat()]],
    [["plant", "process", 1, NOW.isoformat()]] * 2,
])
def test_missing_invalid_or_duplicate_records_cannot_prove_ingestion(rows):
    with pytest.raises((ValueError, RuntimeError)):
        ingestion.require_records(rows, EXPECTED, NOW)


@pytest.fixture
def private_query(monkeypatch):
    events = []
    def private(url):
        assert url == "https://api.loganalytics.azure.com"
        events.append("private-tls")
    monkeypatch.setattr(ingestion.verify, "private_endpoint", private)
    identity = MagicMock()
    def token(scope):
        assert scope == "https://api.loganalytics.io/.default" and events == ["private-tls"]
        events.append("token")
        return SimpleNamespace(token="dummy-test-token")
    identity.get_token.side_effect = token
    opener = MagicMock()
    def build(*handlers):
        assert any(isinstance(handler, ProxyHandler) and handler.proxies == {} for handler in handlers)
        assert any(isinstance(handler, ingestion.NoRedirect) for handler in handlers)
        return opener
    monkeypatch.setattr(ingestion, "build_opener", build)
    return identity, opener


def test_query_uses_original_workspace_private_tls_before_token_and_summarized_results(private_query):
    identity, opener = private_query
    payload = {"tables": [{"name": "PrimaryResult",
                          "columns": [{"name": name} for name in ("Source", "Kind", "Records", "LastSeen")],
                          "rows": [["plant", "process", 2, NOW.isoformat()]]}]}
    opener.open.return_value = io.BytesIO(json.dumps(payload).encode())
    assert ingestion.query(identity, WORKSPACE, ingestion.EVIDENCE_QUERY) == payload["tables"][0]["rows"]
    request = opener.open.call_args.args[0]
    assert request.full_url == f"https://api.loganalytics.azure.com/v1/workspaces/{WORKSPACE}/query"
    assert json.loads(request.data) == {"query": ingestion.EVIDENCE_QUERY, "timespan": "P1D"}
    assert request.get_header("Authorization") == "Bearer dummy-test-token"


def test_public_or_invalid_private_tls_never_receives_query_token(private_query, monkeypatch):
    identity, opener = private_query
    def blocked(url):
        raise RuntimeError("Not private")
    monkeypatch.setattr(ingestion.verify, "private_endpoint", blocked)
    with pytest.raises(RuntimeError, match="Not private"):
        ingestion.query(identity, WORKSPACE, ingestion.EVIDENCE_QUERY)
    identity.get_token.assert_not_called()
    opener.open.assert_not_called()


@pytest.mark.parametrize("code", [302, 401, 403, 429])
def test_query_http_errors_have_no_token_leak_or_success_fallback(private_query, code):
    identity, opener = private_query
    opener.open.side_effect = HTTPError(ingestion.API, code, "dummy-test-token", {}, None)
    with pytest.raises(RuntimeError, match=f"HTTP {code}") as error:
        ingestion.query(identity, WORKSPACE, ingestion.EVIDENCE_QUERY)
    assert "dummy-test-token" not in str(error.value)


def test_query_preserves_dns_error_wrapped_by_https_transport(private_query):
    identity, opener = private_query
    reason = socket.gaierror(11001, "No such host is known")
    opener.open.side_effect = URLError(reason)
    with pytest.raises(socket.gaierror) as error:
        ingestion.query(identity, WORKSPACE, ingestion.EVIDENCE_QUERY)
    assert error.value is reason


@pytest.mark.parametrize("reason", [
    TimeoutError(10060, "dummy-test-token"),
    ssl.SSLError(1, "dummy-test-token"),
    "dummy-test-token",
])
def test_other_transport_errors_report_safe_reason_type_without_secrets(private_query, reason):
    identity, opener = private_query
    opener.open.side_effect = URLError(reason)
    with pytest.raises(RuntimeError, match="transport failed") as error:
        ingestion.query(identity, WORKSPACE, ingestion.EVIDENCE_QUERY)
    assert type(reason).__name__ in str(error.value)
    if isinstance(reason, OSError):
        assert f"errno {reason.errno}" in str(error.value)
    assert "dummy-test-token" not in str(error.value)


@pytest.mark.parametrize("payload", [
    {"error": {"code": "PartialError"}, "tables": []},
    {"tables": []},
    {"tables": [{"name": "PrimaryResult", "columns": [{"name": "Unexpected"}], "rows": []}]},
])
def test_partial_or_wrong_schema_results_are_not_accepted(private_query, payload):
    identity, opener = private_query
    opener.open.return_value = io.BytesIO(json.dumps(payload).encode())
    with pytest.raises((ValueError, RuntimeError)):
        ingestion.query(identity, WORKSPACE, ingestion.EVIDENCE_QUERY)


@pytest.mark.parametrize("windows_events_present", [True, False])
def test_cloud_acceptance_requires_both_collection_streams_and_all_native_host_paths(monkeypatch, windows_events_present):
    for name in ("gates", "context", "assert_owned"):
        monkeypatch.setattr(ingestion.lifecycle, name, lambda *args: None)
    monkeypatch.setattr(ingestion.lifecycle, "az", lambda *args: {})
    monkeypatch.setattr(ingestion.lifecycle, "outputs", lambda: {"foundation": {"workspaceCustomerId": WORKSPACE}})
    monkeypatch.setattr(ingestion.azure_credentials, "credential", MagicMock())
    now = datetime.now(timezone.utc).isoformat()
    evidence = [["plant", "process", 2, now], ["hmi", "hmi-health", 2, now]]
    hosts = ["vm-tgt-" + role for role in ("plant", "hmi", "gateway", "operator")]
    native = [[host, "heartbeat", 1, now] for host in hosts]
    native += [[host, "syslog", 1, now] for host in hosts[:3]]
    if windows_events_present:
        native.append(["vm-tgt-operator", "windows-event", 1, now])
    monkeypatch.setattr(ingestion, "query", lambda identity, workspace, query: (
        evidence if query == ingestion.EVIDENCE_QUERY else native))
    if windows_events_present:
        report = ingestion.check({})
        assert len(report["actualPrivateCloudRecords"]) == 2 and len(report["actualNativeHostRecords"]) == 8
    else:
        with pytest.raises(RuntimeError, match="vm-tgt-operator/windows-event"):
            ingestion.check({})
