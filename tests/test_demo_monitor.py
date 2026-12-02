from datetime import datetime, timedelta, timezone
import io
import json
import socket
from unittest.mock import MagicMock
from urllib.error import URLError

import pytest

import demo_monitor as monitor


@pytest.fixture
def window(tmp_path, monkeypatch):
    start = datetime(2026, 12, 2, tzinfo=timezone.utc)
    clock = [start]

    def sleep(seconds):
        clock[0] += timedelta(seconds=seconds)

    monkeypatch.setattr(monitor.recovery, "now", lambda: clock[0])
    monkeypatch.setattr(monitor.time, "sleep", sleep)
    plan = {"deadline": (start + timedelta(minutes=25, seconds=16)).isoformat(),
            "foundation": {"workspaceCustomerId": "workspace"}}
    return tmp_path, plan, start, clock


@pytest.mark.parametrize("failure_call", [1, 2])
def test_transient_dns_in_summary_or_login_recovers_without_claiming_acceptance(
        window, monkeypatch, failure_call):
    directory, plan, start, clock = window
    calls = []

    def query(*args, **kwargs):
        calls.append(True)
        if len(calls) == failure_call:
            raise socket.gaierror(11001, "No such host is known")
        return []

    monkeypatch.setattr(monitor.verify_ingestion, "query", query)
    report = monitor.observe(None, directory, plan)
    assert len(calls) == failure_call + 2
    assert report["cloudQueryAvailable"] is True
    assert report["dnsRecoveredAt"] == (start + timedelta(seconds=5)).isoformat()
    assert report["humanControlVerified"] is False
    assert report["freshProcessAndHmiCollectionVerified"] is False
    assert report["observeUntil"] == (start + timedelta(seconds=16)).isoformat()
    failures = list(directory.glob("*-demo-dns-resolution-failure.json"))
    assert len(failures) == 1
    assert json.loads(failures[0].read_text())["privateEndpointVerificationRequired"] is True


@pytest.mark.parametrize("seconds,expected_queries", [(10, 2), (90, 13)])
def test_continuous_dns_failure_stops_at_retry_or_observation_bound(
        window, monkeypatch, seconds, expected_queries):
    directory, plan, start, clock = window
    plan["deadline"] = (start + timedelta(minutes=25, seconds=seconds)).isoformat()
    original_deadline = plan["deadline"]
    calls = []

    def query(*args, **kwargs):
        calls.append(True)
        raise socket.gaierror(11001, "No such host is known")

    monkeypatch.setattr(monitor.verify_ingestion, "query", query)
    with pytest.raises(socket.gaierror):
        monitor.observe(None, directory, plan)
    report = json.loads((directory / "demo-progress.json").read_text())
    assert len(calls) == expected_queries
    assert clock[0] == start + timedelta(seconds=min(seconds, 60))
    assert report["status"] == "private-dns-retry-exhausted"
    assert report["cloudQueryAvailable"] is False
    assert report["humanControlVerified"] is False
    assert report["observeUntil"] == (start + timedelta(seconds=seconds)).isoformat()
    assert plan["deadline"] == original_deadline


@pytest.mark.parametrize("error", [
    ValueError("Private endpoint resolved to a public address"),
    RuntimeError("Private query failed: HTTP 403"),
])
def test_endpoint_or_authorization_failure_is_not_retried(window, monkeypatch, error):
    directory, plan, start, clock = window

    def query(*args, **kwargs):
        raise error

    monkeypatch.setattr(monitor.verify_ingestion, "query", query)
    with pytest.raises(type(error), match=str(error)):
        monitor.observe(None, directory, plan)
    assert clock[0] == start
    assert not list(directory.glob("*-demo-dns-resolution-failure.json"))
    report = json.loads((directory / "demo-progress.json").read_text())
    assert report["status"] == "observation-failed"
    assert report["cloudQueryAvailable"] is False
    assert report["failureType"] == type(error).__name__


def test_https_wrapped_dns_failure_revalidates_private_endpoint_before_recovery(window, monkeypatch):
    directory, plan, start, clock = window
    plan["foundation"]["workspaceCustomerId"] = "12345678-1234-1234-1234-123456789abc"
    identity = MagicMock()
    identity.get_token.return_value.token = "dummy-test-token"
    monkeypatch.setattr(monitor, "QueryIdentity", lambda azure: identity)
    private = MagicMock()
    monkeypatch.setattr(monitor.verify_ingestion.verify, "private_endpoint", private)
    opener = MagicMock()

    def payload(columns):
        return io.BytesIO(json.dumps({"tables": [{
            "name": "PrimaryResult",
            "columns": [{"name": column} for column in columns],
            "rows": [],
        }]}).encode())

    opener.open.side_effect = [
        URLError(socket.gaierror(11001, "No such host is known")),
        payload(("Source", "Kind", "Records", "LastSeen")),
        payload(monitor.verify_hmi_login.COLUMNS),
    ]
    monkeypatch.setattr(monitor.verify_ingestion, "build_opener", lambda *handlers: opener)
    report = monitor.observe(None, directory, plan)
    assert opener.open.call_count == private.call_count == 3
    assert report["dnsRecoveredAt"] == (start + timedelta(seconds=5)).isoformat()
    assert report["cloudQueryAvailable"] is True
    assert report["humanControlVerified"] is False
    assert report["observeUntil"] == (start + timedelta(seconds=16)).isoformat()
    receipts = [json.loads(path.read_text()) for path in directory.glob("*-monitor-query-*.json")]
    assert len(receipts) == len({receipt["attemptId"] for receipt in receipts}) == 3
    failure = next(receipt for receipt in receipts if receipt["status"] == "failed")
    assert failure["phase"] == "open-headers" and failure["exceptionType"] == "URLError"
    assert failure["reasonType"] == "gaierror" and failure["errno"] == 11001
    assert not any("dummy-test-token" in json.dumps(receipt) for receipt in receipts)


@pytest.mark.parametrize("phase", ["open-headers", "body-read"])
def test_direct_read_timeout_persists_phase_receipt_and_terminal_unavailable_state(
        window, monkeypatch, phase):
    directory, plan, start, clock = window
    plan["foundation"]["workspaceCustomerId"] = "12345678-1234-1234-1234-123456789abc"
    deadline = plan["deadline"]
    identity = MagicMock()
    identity.get_token.return_value.token = "dummy-test-token"
    monkeypatch.setattr(monitor, "QueryIdentity", lambda azure: identity)
    private = MagicMock()
    monkeypatch.setattr(monitor.verify_ingestion.verify, "private_endpoint", private)
    failure = TimeoutError("dummy-test-token response-secret")

    class Body(io.BytesIO):
        def read(self, *args):
            raise failure

    opener = MagicMock()
    if phase == "open-headers":
        opener.open.side_effect = failure
    else:
        opener.open.return_value = Body()
    monkeypatch.setattr(monitor.verify_ingestion, "build_opener", lambda *handlers: opener)
    with pytest.raises(TimeoutError) as error:
        monitor.observe(None, directory, plan)
    assert error.value is failure
    receipt, = [json.loads(path.read_text()) for path in directory.glob("*-monitor-query-*.json")]
    assert receipt["phase"] == phase and receipt["exceptionType"] == "TimeoutError"
    assert receipt["elapsedSeconds"] >= receipt["phaseElapsedSeconds"] >= 0
    assert "dummy-test-token" not in json.dumps(receipt) and "response-secret" not in json.dumps(receipt)
    report = json.loads((directory / "demo-progress.json").read_text())
    assert report["status"] == "observation-failed" and report["cloudQueryAvailable"] is False
    assert report["failureType"] == "TimeoutError" and report["humanControlVerified"] is False
    assert clock[0] == start and plan["deadline"] == deadline
    assert opener.open.call_count == private.call_count == 1
    assert not list(directory.glob("*-demo-dns-resolution-failure.json"))


def test_request_receipt_failure_is_terminal_and_still_writes_unavailable_state(window, monkeypatch):
    directory, plan, start, clock = window
    plan["foundation"]["workspaceCustomerId"] = "12345678-1234-1234-1234-123456789abc"
    identity = MagicMock()
    identity.get_token.return_value.token = "dummy-test-token"
    monkeypatch.setattr(monitor, "QueryIdentity", lambda azure: identity)
    monkeypatch.setattr(monitor.verify_ingestion.verify, "private_endpoint", MagicMock())
    opener = MagicMock()
    opener.open.side_effect = URLError(socket.gaierror(11001, "dummy-test-token"))
    monkeypatch.setattr(monitor.verify_ingestion, "build_opener", lambda *handlers: opener)
    sink = MagicMock(side_effect=OSError(28, "password-secret"))
    monkeypatch.setattr(monitor.recovery, "record", sink)
    with pytest.raises(monitor.verify_ingestion.QueryDiagnosticError) as error:
        monitor.observe(None, directory, plan)
    assert "dummy-test-token" not in str(error.value) and "password-secret" not in str(error.value)
    report = json.loads((directory / "demo-progress.json").read_text())
    assert report["status"] == "observation-failed" and report["cloudQueryAvailable"] is False
    assert report["failureType"] == "QueryDiagnosticError"
    assert clock[0] == start and opener.open.call_count == sink.call_count == 1
    assert not list(directory.glob("*-demo-dns-resolution-failure.json"))


def test_query_failure_clears_previous_successful_availability(window, monkeypatch):
    directory, plan, start, clock = window
    plan["deadline"] = (start + timedelta(minutes=25, seconds=36)).isoformat()
    calls = []

    def query(*args, **kwargs):
        calls.append(True)
        if len(calls) == 3:
            previous = json.loads((directory / "demo-progress.json").read_text())
            assert previous["cloudQueryAvailable"] is True
            raise RuntimeError("Private cloud-record query transport failed")
        return []

    monkeypatch.setattr(monitor.verify_ingestion, "query", query)
    with pytest.raises(RuntimeError, match="transport failed"):
        monitor.observe(None, directory, plan)
    report = json.loads((directory / "demo-progress.json").read_text())
    assert len(calls) == 3
    assert report["status"] == "observation-failed"
    assert report["cloudQueryAvailable"] is False
    assert report["lastObservedAt"] == start.isoformat()
    assert report["completedAt"] == (start + timedelta(seconds=20)).isoformat()
    assert report["humanControlVerified"] is False


def test_dns_during_final_latency_query_cannot_accept_partial_human_evidence(window, monkeypatch):
    directory, plan, start, clock = window
    events = ["intent-1", "result-1", "intent-2", "result-2"]
    latency_calls = []

    def query(identity, workspace, text, **kwargs):
        if text == monitor.verify_ingestion.EVIDENCE_QUERY:
            return [[source, kind, 1, start.isoformat()]
                    for source, kind in (("plant", "process"), ("hmi", "hmi-health"))]
        if kwargs.get("columns") == monitor.verify_hmi_login.COLUMNS:
            return [["human-login"]]
        assert kwargs["columns"] == monitor.LATENCY_COLUMNS
        latency_calls.append(True)
        if len(latency_calls) == 1:
            progress = json.loads((directory / "demo-progress.json").read_text()) if (
                directory / "demo-progress.json").exists() else {}
            assert progress.get("humanControlVerified") is not True
            raise socket.gaierror(11001, "No such host is known")
        return [[event, start.isoformat(), (start + timedelta(seconds=1)).isoformat()]
                for event in events]

    monkeypatch.setattr(monitor.verify_ingestion, "query", query)
    monkeypatch.setattr(monitor.verify_hmi_login, "verified_records", lambda *args: ["verified-login"])
    monkeypatch.setattr(monitor.verify_hmi_control, "check", lambda *args, **kwargs: {
        "commands": [{"intent": {"EventId": events[i]}, "completion": {"EventId": events[i + 1]}}
                     for i in (0, 2)]})
    report = monitor.observe(None, directory, plan)
    assert len(latency_calls) == 2
    assert clock[0] == start + timedelta(seconds=5)
    assert report["humanControlVerified"] is True
    assert report["cloudQueryAvailable"] is True
    assert report["operatorEventIngestionLatencySeconds"] == dict.fromkeys(events, 1.0)
