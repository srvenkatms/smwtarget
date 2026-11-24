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
