import json
from types import SimpleNamespace

import pytest

import native_security


@pytest.mark.parametrize("change,expected", [
    ({}, True), ({"licensed": False}, False), ({"healthy": False}, False),
    ({"real_time_protection_enabled": False}, False), ({"passive_mode_enabled": True}, False),
])
def test_native_health_requires_licensed_active_protection_without_exposing_raw_agent_details(monkeypatch, change, expected):
    health = {"healthy": True, "licensed": True, "real_time_protection_enabled": True,
              "passive_mode_enabled": False, "org_id": "withheld-organization",
              "sensitive_diagnostic": "must-not-be-emitted", **change}
    monkeypatch.setattr(native_security.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=json.dumps(health)))
    report = native_security.guest({"role": "plant"})
    assert report["healthy"] is expected
    assert report["nativeSecurityEventIngestionVerified"] is False
    assert "must-not-be-emitted" not in json.dumps(report)
    assert "withheld-organization" not in json.dumps(report)


def test_missing_agent_is_explicitly_unhealthy_not_extension_success(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("missing")
    monkeypatch.setattr(native_security.subprocess, "run", missing)
    assert native_security.guest({"role": "gateway"}) == {
        "role": "gateway", "healthy": False, "failure": "mdatp-not-installed",
        "nativeSecurityEventIngestionVerified": False}


def test_schema_diagnostic_reports_only_types_and_binary_identity_not_health_values(monkeypatch, tmp_path):
    executable = tmp_path / "mdatp"
    executable.write_bytes(b"native-binary")
    health = {"healthy": True, "licensed": True, "org_id": "must-not-be-emitted",
              "real_time_protection_enabled": None}
    monkeypatch.setattr(native_security.shutil, "which", lambda name: str(executable))
    monkeypatch.setattr(native_security.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=json.dumps(health)))
    report = native_security.guest({"role": "plant"}, schema_only=True)
    assert report["reportedHealthy"] is True and report["reportedLicensed"] is True
    assert report["fieldTypes"]["real_time_protection_enabled"] == "NoneType"
    assert "must-not-be-emitted" not in json.dumps(report)


@pytest.mark.parametrize("passive,realtime,expected", [(False, True, True), (True, False, False)])
def test_actual_camelcase_wrappers_use_value_not_display_flag(monkeypatch, passive, realtime, expected):
    health = {"healthy": True, "licensed": True, "orgId": "withheld",
              "passiveModeEnabled": {"value": passive, "displayValue": True, "isManaged": False},
              "realTimeProtectionEnabled": {"value": realtime, "displayValue": True, "isManaged": False},
              "definitionsStatus": {}, "appVersion": "101.25042.0001"}
    monkeypatch.setattr(native_security.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=json.dumps(health)))
    report = native_security.guest({"role": "hmi"})
    assert report["healthy"] is expected and report["sensorHealthy"] is True
    assert report["passive_mode_enabled"] is passive and report["real_time_protection_enabled"] is realtime
    assert "withheld" not in json.dumps(report)


@pytest.mark.parametrize("health", [
    {"realTimeProtectionEnabled": {"displayValue": True}},
    {"realTimeProtectionEnabled": {"value": "true"}},
    {"real_time_protection_enabled": True, "realTimeProtectionEnabled": {"value": False}},
])
def test_unknown_or_conflicting_status_is_not_success_shaped(health):
    with pytest.raises(ValueError):
        native_security.protection_value(health, "real_time_protection_enabled", "realTimeProtectionEnabled")
