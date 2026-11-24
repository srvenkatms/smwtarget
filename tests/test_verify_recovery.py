import json

import pytest

import verify_recovery


@pytest.fixture
def recovery(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", "a" * 40)
    monkeypatch.setattr(verify_recovery, "checked_site", lambda manifest: manifest)
    monkeypatch.setattr(verify_recovery.runner, "reference", lambda: "123-1")
    calls = []
    monkeypatch.setattr(verify_recovery, "identities", lambda manifest: {"plant": "original-principal"})
    for name, module, function in (
        ("services", verify_recovery.site_health, "inspect_site"),
        ("native", verify_recovery.native_security, "inspect"),
        ("ingestion", verify_recovery.verify_ingestion, "check"),
    ):
        def check(manifest, name=name):
            calls.append(name)
            return {"verified": name}
        monkeypatch.setattr(module, function, check)
    return {"fullDeployment": {"finalizeProvisionReference": "100-1"}}, calls


def test_recovery_requires_services_native_and_private_ingestion(recovery):
    manifest, calls = recovery
    report = verify_recovery.check(manifest)
    assert calls == ["services", "native", "ingestion"]
    assert report["recoveryVerified"] is True
    assert report["humanControlVerified"] is False
    assert report["nativeSecurityEventIngestionVerified"] is False
    assert report["identityPrincipals"] == {"plant": "original-principal"}


def test_failed_ingestion_preserves_actual_service_and_native_findings(recovery, monkeypatch, tmp_path):
    manifest, _ = recovery
    def fail(manifest):
        raise RuntimeError("Missing fresh cloud records")
    monkeypatch.setattr(verify_recovery.verify_ingestion, "check", fail)
    with pytest.raises(RuntimeError, match="Missing fresh"):
        verify_recovery.check(manifest)
    report = json.loads((tmp_path / ".local" / "recovery-receipt.json").read_text())
    assert report["recoveryVerified"] is False
    assert report["services"] == {"verified": "services"}
    assert report["nativeProtection"] == {"verified": "native"}
    assert "privateIngestion" not in report


def test_changed_identity_cannot_receive_recovery_acceptance(recovery, monkeypatch, tmp_path):
    manifest, _ = recovery
    identities = iter(({"plant": "original"}, {"plant": "recreated"}))
    monkeypatch.setattr(verify_recovery, "identities", lambda manifest: next(identities))
    with pytest.raises(RuntimeError, match="identities changed"):
        verify_recovery.check(manifest)
    report = json.loads((tmp_path / ".local" / "recovery-receipt.json").read_text())
    assert report["recoveryVerified"] is False
