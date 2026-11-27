from contextlib import nullcontext
from datetime import datetime, timezone
import json

import pytest

import verify_hmi_login as audit

START = "2026-11-24T21:45:00Z"
END = "2026-11-24T21:56:00Z"
NOW = datetime(2026, 11, 24, 22, tzinfo=timezone.utc)


def record():
    return ["e1f9f11d-20e9-4746-8a56-53f9af84e154", "2026-11-24T21:53:40Z",
            audit.operator_username(), 200, "10.250.0.2", "sign-in", "b6a94540-b609-44e4-b209-aa33d8840540"]


@pytest.mark.parametrize("start,end", [
    ("2026-11-24T21:45:00Z) | take 1", END),
    ("2026-11-24T21:45:00", END),
    ("2026-11-24T20:45:00Z", END),
    (END, START),
    ("2026-11-22T21:45:00Z", "2026-11-22T21:56:00Z"),
    (START, "2026-11-24T22:02:00Z"),
    (None, END),
])
def test_rejects_unbounded_or_non_utc_window(start, end):
    with pytest.raises(ValueError):
        audit.window(start, end, now=NOW)


@pytest.mark.parametrize("index,value", [
    (0, "not-an-event-id"), (1, "2026-11-24T21:40:00Z"),
    (2, "another-operator"), (3, 401), (3, True), (4, "100.75.192.28"), (5, "setpoint"),
])
def test_rejects_unrelated_or_unsuccessful_records(index, value):
    row = record()
    row[index] = value
    start, end = audit.window(START, END, now=NOW)
    with pytest.raises(ValueError):
        audit.verified_records([row], start, end)


@pytest.fixture
def private_check(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", "a" * 40)
    real_window = audit.window
    monkeypatch.setattr(audit, "window", lambda start, end: real_window(start, end, now=NOW))
    monkeypatch.setattr(audit, "checked_site", lambda manifest: manifest)
    monkeypatch.setattr(audit, "identities", lambda manifest: {"hmi": "original"})
    monkeypatch.setattr(audit.runner, "reference", lambda: "123-1")
    monkeypatch.setattr(audit.lifecycle, "outputs", lambda: {"foundation": {"workspaceCustomerId": "workspace"}})
    monkeypatch.setattr(audit.azure_credentials, "credential", lambda: nullcontext("identity"))
    calls = []

    def query(identity, workspace, text, *, columns):
        calls.append((identity, workspace, text, columns))
        return [record()]

    monkeypatch.setattr(audit.verify_ingestion, "query", query)
    return {"fullDeployment": {"finalizeProvisionReference": "100-1"}}, calls


def test_private_login_record_does_not_accept_control(private_check):
    manifest, calls = private_check
    report = audit.check(manifest, START, END)
    assert len(calls) == 1
    assert "utility-demo-001" in calls[0][2] and '"/login"' in calls[0][2]
    assert report["loginAuditVerified"] is True
    assert report["records"][0]["Actor"] == audit.operator_username()
    assert report["operatorControlVerified"] is False
    assert report["agentSignedIn"] is False
    assert report["agentControlPosted"] is False


def test_optional_control_proof_runs_inside_the_live_credential_context(private_check, monkeypatch):
    from contextlib import contextmanager
    import verify_hmi_control
    manifest, _ = private_check
    active = False
    @contextmanager
    def credential():
        nonlocal active
        active = True
        try:
            yield "identity"
        finally:
            active = False
    def control(*args):
        assert active is True
        return {"operatorControlVerified": True}
    monkeypatch.setattr(audit.azure_credentials, "credential", credential)
    monkeypatch.setattr(verify_hmi_control, "check", control)
    report = audit.check(manifest, START, END, dose_demo=True)
    assert report["operatorControlVerified"] is True and active is False


def test_missing_record_preserves_failed_receipt(private_check, monkeypatch, tmp_path):
    manifest, _ = private_check
    monkeypatch.setattr(audit.verify_ingestion, "query", lambda *args, **kwargs: [])
    with pytest.raises(RuntimeError, match="No matching"):
        audit.check(manifest, START, END)
    report = json.loads((tmp_path / ".local" / "hmi-login-audit-receipt.json").read_text())
    assert report["loginAuditVerified"] is False


def test_changed_generation_cannot_accept_login(private_check, monkeypatch, tmp_path):
    manifest, _ = private_check
    values = iter(({"hmi": "original"}, {"hmi": "recreated"}))
    monkeypatch.setattr(audit, "identities", lambda manifest: next(values))
    with pytest.raises(RuntimeError, match="identities changed"):
        audit.check(manifest, START, END)
    report = json.loads((tmp_path / ".local" / "hmi-login-audit-receipt.json").read_text())
    assert report["loginAuditVerified"] is False
