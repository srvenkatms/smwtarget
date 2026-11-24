import copy

import pytest

import operator_login_diagnostics as diagnostics


def report():
    return {"role": "operator", "operation": "diagnose-operator-login",
            "computerName": "vm-tgt-operator", "azureAdJoined": True,
            "tenantId": diagnostics.lifecycle.TENANT, "deviceIdSha256": "a" * 64,
            "deviceAuthStatus": "SUCCESS", "termServiceRunning": True,
            "deviceKeySignTest": "PASSED", "deviceCertificateValidNow": True,
            "deviceCertificateValidThrough": "2030-01-01T00:00:00+00:00",
            "remoteDesktopEnabled": True, "nlaRequired": True, "humanSignInVerified": False}


@pytest.mark.parametrize("status", ["SUCCESS", "FAILED", "NOT_REPORTED"])
def test_device_auth_diagnostic_preserves_actual_status_without_login_claim(status):
    data = report()
    data["deviceAuthStatus"] = status
    assert diagnostics.validate(data)["deviceAuthStatus"] == status
    assert diagnostics.validate(data)["humanSignInVerified"] is False


@pytest.mark.parametrize("change", [
    {"computerName": "another-vm"},
    {"humanSignInVerified": True},
    {"azureAdJoined": "YES"},
    {"deviceIdSha256": "not-a-hash"},
    {"deviceAuthStatus": "assumed-success"},
    {"unexpectedRawOutput": "must-not-be-published"},
    {"azureAdJoined": False},
    {"deviceKeySignTest": "assumed-passed"},
    {"deviceCertificateValidNow": "true"},
    {"deviceCertificateValidNow": None},
    {"deviceCertificateValidThrough": "2030-01-01T00:00:00"},
])
def test_operator_diagnostics_rejects_ambiguous_or_sensitive_output(change):
    data = copy.deepcopy(report())
    data.update(change)
    with pytest.raises(ValueError):
        diagnostics.validate(data)


def test_unjoined_device_reports_missing_binding_explicitly():
    data = report()
    data.update(azureAdJoined=False, tenantId=None, deviceIdSha256=None,
                deviceAuthStatus="NOT_REPORTED", deviceKeySignTest="NOT_REPORTED",
                deviceCertificateValidNow=None, deviceCertificateValidThrough=None)
    assert diagnostics.validate(data)["azureAdJoined"] is False


def test_device_key_failure_and_unreported_certificate_are_not_assumed_healthy():
    data = report()
    data.update(deviceKeySignTest="FAILED", deviceCertificateValidNow=None,
                deviceCertificateValidThrough=None)
    assert diagnostics.validate(data)["deviceKeySignTest"] == "FAILED"
    assert diagnostics.validate(data)["deviceCertificateValidNow"] is None
