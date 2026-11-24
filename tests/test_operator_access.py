import base64
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import serialization
import pytest

import operator_access
import runtime_recovery


@pytest.fixture(scope="module")
def recovery():
    return runtime_recovery.generate()


def test_only_public_certificate_leaves_reviewed_recovery(monkeypatch, recovery):
    monkeypatch.setattr(operator_access, "checked_record", lambda: (recovery, {}))
    encoded, digest = operator_access.public_certificate()
    der = base64.b64decode(encoded, validate=True)
    certificate = x509.load_der_x509_certificate(der)
    assert certificate.public_bytes(serialization.Encoding.PEM).decode() == recovery["hmi"]["ca.pem"]
    assert hashlib.sha256(der).hexdigest() == digest
    for private in (recovery["operatorPassword"], recovery["caPrivateKey"],
                    recovery["hmi"]["server.key"], recovery["hmi"]["HMI_SESSION_KEY"]):
        assert private not in encoded


@pytest.mark.parametrize("outcome", ["success", "failed", "wrong-ca", "wrong-role", "tls-failed", "claims-human"])
def test_operator_requires_owned_vm_exact_public_ca_and_actual_windows_https(monkeypatch, outcome):
    events = []
    for name in ("gates", "context"):
        monkeypatch.setattr(operator_access.lifecycle, name, lambda *args: None)
    monkeypatch.setattr(operator_access.site_activation, "intended_vm",
                        lambda manifest, role: events.append(("owned", role)))
    monkeypatch.setattr(operator_access, "public_certificate", lambda: ("public-only", "a" * 64))
    monkeypatch.setattr(operator_access.runner, "reference", lambda: "999-1")
    def deploy(template, name, values, *, resource_group):
        assert events == [("owned", "operator")]
        assert template == "site-command.bicep" and resource_group == operator_access.lifecycle.GROUPS[0]
        assert values == {"location": "westus3", "vmName": "vm-tgt-operator",
                          "operation": "trust-hmi-ca", "runReference": "999-1",
                          "publicCertificateBase64": "public-only", "publicCertificateSha256": "a" * 64}
        events.append(("deployed", name))
    monkeypatch.setattr(operator_access.runner, "deploy_template", deploy)
    result = {"role": "other" if outcome == "wrong-role" else "operator", "operation": "trust-hmi-ca",
              "publicCaSha256": "b" * 64 if outcome == "wrong-ca" else "a" * 64, "trusted": True,
              "verifiedHttps": outcome != "tls-failed", "humanSignInVerified": outcome == "claims-human"}
    monkeypatch.setattr(operator_access.lifecycle, "az", lambda *args: {
        "instanceView": {"executionState": "Failed" if outcome == "failed" else "Succeeded",
                         "exitCode": 0, "output": json.dumps(result)}})
    if outcome == "success":
        assert operator_access.configure({"location": "westus3"}) == result
    else:
        with pytest.raises((ValueError, RuntimeError), match="Windows|desktop"):
            operator_access.configure({"location": "westus3"})
