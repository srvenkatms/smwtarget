from datetime import datetime, timedelta, timezone
from email.message import Message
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


@pytest.mark.parametrize("phase,total,phase_elapsed", [
    ("private-validation", 2, 2), ("open-headers", 12, 7), ("body-read", 23, 11),
])
def test_diagnostics_distinguish_private_open_and_body_timeouts_without_sensitive_content(
        private_query, monkeypatch, phase, total, phase_elapsed):
    identity, opener = private_query
    clock = [0]
    monkeypatch.setattr(ingestion.time, "monotonic", lambda: clock[0])
    failure = TimeoutError(10060, "dummy-test-token password-secret query-secret response-secret")
    original_private = ingestion.verify.private_endpoint
    original_token = identity.get_token.side_effect

    def private(url):
        clock[0] += 2
        if phase == "private-validation":
            raise failure
        original_private(url)

    def token(scope):
        clock[0] += 3
        return original_token(scope)

    class Body(io.BytesIO):
        headers = {"x-ms-request-id": "00112233-4455-6677-8899-aabbccddeeff",
                   "Authorization": "Bearer dummy-test-token"}

        def read(self, *args):
            clock[0] += 11
            raise failure

    def open_request(request, timeout):
        assert timeout == 60
        clock[0] += 7
        if phase == "open-headers":
            raise failure
        return Body()

    monkeypatch.setattr(ingestion.verify, "private_endpoint", private)
    identity.get_token.side_effect = token
    opener.open.side_effect = open_request
    diagnostics = []
    with pytest.raises(TimeoutError) as error:
        ingestion.query(identity, WORKSPACE, "query-secret", on_diagnostic=diagnostics.append)
    assert error.value is failure
    assert len(diagnostics) == 1
    receipt = diagnostics[0]
    assert receipt["phase"] == phase
    assert receipt["elapsedSeconds"] == total and receipt["phaseElapsedSeconds"] == phase_elapsed
    assert receipt["exceptionType"] == "TimeoutError" and receipt["errno"] == 10060
    assert receipt["status"] == "failed"
    keys = {
        "attemptId", "observedAt", "phase", "status", "elapsedSeconds",
        "phaseElapsedSeconds", "exceptionType", "errno",
    }
    if phase == "body-read":
        keys.add("requestIds")
        assert receipt["requestIds"] == {"x-ms-request-id": "00112233-4455-6677-8899-aabbccddeeff"}
    assert set(receipt) == keys
    assert not any(secret in json.dumps(receipt) for secret in (
        "dummy-test-token", "password-secret", "query-secret", "response-secret"))
    assert identity.get_token.call_count == (0 if phase == "private-validation" else 1)


@pytest.mark.parametrize("http_error", [False, True])
def test_diagnostics_admit_only_allowlisted_guid_request_ids(private_query, http_error):
    identity, opener = private_query
    headers = Message()
    request_id = "12345678-1234-1234-1234-123456789abc"
    correlation_id = "11223344-5566-7788-99aa-bbccddeeff00"
    excluded_id = "87654321-4321-4321-4321-cba987654321"
    headers["X-MS-Request-ID"] = request_id.upper()
    headers["x-ms-correlation-request-id"] = correlation_id if http_error else "password-secret"
    headers["x-ms-client-request-id"] = excluded_id
    headers["Authorization"] = "Bearer dummy-test-token"
    headers["Set-Cookie"] = "password-secret"
    if http_error:
        opener.open.side_effect = HTTPError(ingestion.API, 403, "response-secret", headers, None)
    else:
        response = io.BytesIO(json.dumps({
            "tables": [{"name": "PrimaryResult",
                        "columns": [{"name": name} for name in ("Source", "Kind", "Records", "LastSeen")],
                        "rows": []}],
            "debug": "response-secret",
        }).encode())
        response.headers = headers
        opener.open.return_value = response
    diagnostics = []
    if http_error:
        with pytest.raises(RuntimeError, match="HTTP 403"):
            ingestion.query(identity, WORKSPACE, "query-secret", on_diagnostic=diagnostics.append)
    else:
        assert ingestion.query(identity, WORKSPACE, "query-secret",
                               on_diagnostic=diagnostics.append) == []
    assert len(diagnostics) == 1
    receipt = diagnostics[0]
    identifiers = {"x-ms-request-id": request_id}
    if http_error:
        identifiers["x-ms-correlation-request-id"] = correlation_id
    assert receipt["requestIds"] == identifiers
    if http_error:
        assert receipt["phase"] == "open-headers"
        assert receipt["exceptionType"] == "HTTPError" and receipt["httpStatus"] == 403
    else:
        assert receipt["status"] == "succeeded"
        assert "exceptionType" not in receipt
    assert not any(secret in json.dumps(receipt) for secret in (
        "dummy-test-token", "password-secret", "query-secret", "response-secret", excluded_id))


@pytest.mark.parametrize("query_fails", [False, True])
@pytest.mark.parametrize("write_error", [OSError, ValueError, TypeError, RuntimeError])
def test_diagnostic_write_failure_is_explicit_not_a_result_or_raw_error_leak(
        private_query, query_fails, write_error):
    identity, opener = private_query
    if query_fails:
        opener.open.side_effect = TimeoutError("response-secret")
    else:
        opener.open.return_value = io.BytesIO(json.dumps({
            "tables": [{"name": "PrimaryResult",
                        "columns": [{"name": name} for name in ("Source", "Kind", "Records", "LastSeen")],
                        "rows": []}],
        }).encode())
    sink = MagicMock(side_effect=write_error("password-secret"))
    with pytest.raises(ingestion.QueryDiagnosticError, match="persistence failed") as error:
        ingestion.query(identity, WORKSPACE, "query-secret", on_diagnostic=sink)
    assert ("query outcome: TimeoutError" if query_fails else "query outcome: succeeded") in str(error.value)
    assert write_error.__name__ in str(error.value)
    assert not any(secret in str(error.value) for secret in ("password-secret", "response-secret", "query-secret"))
    assert opener.open.call_count == sink.call_count == 1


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
