import copy
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

import environment
import lifecycle
import restore_runtime_secrets as restore
import runtime_recovery as recovery


@pytest.fixture(scope="module")
def record():
    return recovery.generate()


def test_recovered_runtime_material_matches_credentials_and_certificate_pairs(record):
    restored = json.loads(recovery.canonical(record))
    assert recovery.digest(restored) == recovery.digest(record)
    metadata = recovery.validate(restored)
    assert metadata["hmi"] == recovery.digest(record["hmi"])
    assert metadata["edge"] == recovery.digest(record["edge"])
    assert len(recovery.canonical(record).encode()) < 48 * 1024


@pytest.mark.parametrize("case", ["tenant", "key-pair", "trust", "password", "unrecognized-field"])
def test_invalid_recovery_material_cannot_be_published(record, case):
    changed = copy.deepcopy(record)
    if case == "tenant":
        changed["tenantId"] = "00000000-0000-0000-0000-000000000000"
    elif case == "key-pair":
        changed["hmi"]["server.key"] = changed["caPrivateKey"]
    elif case == "trust":
        changed["edge"]["ca.pem"] = "untrusted"
    elif case == "password":
        changed["operatorPassword"] = "different-password-with-adequate-length"
    else:
        changed["hmi"]["unexpected"] = "not allowed"
    with pytest.raises(ValueError):
        recovery.validate(changed)


@pytest.mark.parametrize("case", ["expired", "missing-ip-san", "wrong-tls-usage"])
def test_certificate_acceptance_checks_actual_time_host_and_usage(record, case):
    changed = copy.deepcopy(record)
    original = x509.load_pem_x509_certificate(record["hmi"]["server.pem"].encode())
    ca = serialization.load_pem_private_key(record["caPrivateKey"].encode(), password=None)
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(original.subject)
                   .issuer_name(original.issuer).public_key(original.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=2))
                   .not_valid_after(now + timedelta(days=-1 if case == "expired" else 1))
                   .add_extension(x509.ExtendedKeyUsage([
                       ExtendedKeyUsageOID.CLIENT_AUTH if case == "wrong-tls-usage"
                       else ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    if case != "missing-ip-san":
        certificate = certificate.add_extension(
            original.extensions.get_extension_for_class(x509.SubjectAlternativeName).value,
            critical=False)
    changed["hmi"]["server.pem"] = (certificate.sign(ca, hashes.SHA256())
                                    .public_bytes(serialization.Encoding.PEM).decode())
    with pytest.raises((ValueError, x509.ExtensionNotFound)):
        recovery.validate(changed)


@pytest.fixture
def authorized_restore(monkeypatch, record):
    monkeypatch.setattr(environment, "authorize_github", lambda: None)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", "a" * 40)
    monkeypatch.setenv("TARGET_RUNTIME_RECOVERY_JSON", recovery.canonical(record))
    monkeypatch.setenv("TARGET_RUNTIME_RECOVERY_SHA256", recovery.digest(record))


def test_changed_github_recovery_fails_before_any_azure_call(authorized_restore, monkeypatch, record):
    changed = copy.deepcopy(record)
    changed["operatorPassword"] = "tampered-password"
    monkeypatch.setenv("TARGET_RUNTIME_RECOVERY_JSON", recovery.canonical(changed))
    monkeypatch.setattr(lifecycle, "context", lambda: pytest.fail("Azure must not be called"))
    with pytest.raises(ValueError, match="fingerprint"):
        restore.restore()


def test_restore_requires_recorded_fingerprint_and_real_workflow(authorized_restore, monkeypatch):
    monkeypatch.delenv("TARGET_RUNTIME_RECOVERY_SHA256")
    with pytest.raises(ValueError, match="fingerprint"):
        restore.checked_record()
    monkeypatch.setenv("GITHUB_ACTIONS", "false")
    with pytest.raises(ValueError, match="GitHub workflow"):
        restore.checked_record()


@pytest.fixture
def publication(authorized_restore, monkeypatch, tmp_path):
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    template = tmp_path / "runtime-secrets.json"
    template.write_text('{"$schema":"test","resources":[]}')
    monkeypatch.setattr(lifecycle, "bicep_template", lambda name: template)
    monkeypatch.setattr(lifecycle, "context", lambda: {
        "user": {"type": "servicePrincipal", "name": "23eecca4-83c9-4227-ba62-09ac3ad339ce"}})
    vault = {"id": recovery.VAULT_ID, "tags": {"managedBy": "smwtarget",
                                              "environment": "swutgt-retained-secrets"},
             "properties": {"enableRbacAuthorization": True, "publicNetworkAccess": "Disabled",
                            "enablePurgeProtection": True, "networkAcls": {"bypass": "None"}}}
    identity = {
        "id": f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/rg-swutgt-authentication/"
              "providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-swutgt-github-actions",
        "clientId": "23eecca4-83c9-4227-ba62-09ac3ad339ce",
    }
    monkeypatch.setattr(lifecycle, "az", lambda *args: identity if args[0] == "identity" else vault)
    monkeypatch.setattr(restore.shutil, "which", lambda name: name)
    return tmp_path, vault


def test_restore_publishes_secure_parameters_and_only_a_nonsecret_receipt(
        publication, monkeypatch, record, capsys):
    root, _ = publication
    paths = []

    def command(args, **kwargs):
        assert "TARGET_RUNTIME_RECOVERY_JSON" not in os.environ
        assert args[:4] == ["az", "deployment", "group", "create"]
        assert args[args.index("--resource-group") + 1] == recovery.GROUP
        assert record["operatorPassword"] not in " ".join(args)
        path = Path(args[args.index("--parameters") + 1][1:])
        paths.append(path)
        values = json.loads(path.read_text())["parameters"]
        assert values["hmiPayload"]["value"] == record["hmi"]
        assert values["edgePayload"]["value"] == record["edge"]
        return SimpleNamespace(returncode=0, stdout=json.dumps({
            f"{role}SecretUri": {"value": f"https://{recovery.VAULT}.vault.azure.net/secrets/{role}-runtime/" + "b" * 32}
            for role in ("hmi", "edge")}))

    monkeypatch.setattr(restore.subprocess, "run", command)
    restore.restore()
    assert all(not path.exists() for path in paths)
    receipt = (root / ".local" / "runtime-recovery-receipt.json").read_text()
    assert record["operatorPassword"] not in receipt + capsys.readouterr().out
    assert "PRIVATE KEY" not in receipt
    assert json.loads(receipt)["privateValueReadVerified"] is False


def test_restore_rejects_public_or_foreign_vault_before_publication(publication, monkeypatch):
    _, vault = publication
    vault["properties"]["publicNetworkAccess"] = "Enabled"
    monkeypatch.setattr(restore.subprocess, "run", lambda *a, **k: pytest.fail("Must not publish"))
    with pytest.raises(ValueError, match="security configuration"):
        restore.restore()


def test_failed_arm_publication_does_not_echo_secure_service_errors(
        publication, monkeypatch, record, capsys):
    monkeypatch.setattr(restore.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=1, stdout="", stderr=record["operatorPassword"]))
    with pytest.raises(RuntimeError, match="secure output suppressed"):
        restore.restore()
    assert record["operatorPassword"] not in capsys.readouterr().out


def test_restore_rejects_noncanonical_automation_identity(publication, monkeypatch):
    monkeypatch.setattr(lifecycle, "az", lambda *args: {
        "id": "/subscriptions/foreign/resourceGroups/foreign/providers/Microsoft.ManagedIdentity/userAssignedIdentities/foreign",
        "clientId": "23eecca4-83c9-4227-ba62-09ac3ad339ce",
    })
    monkeypatch.setattr(restore.subprocess, "run", lambda *a, **k: pytest.fail("Must not publish"))
    with pytest.raises(ValueError, match="canonical target automation"):
        restore.restore()


def test_runtime_restore_rechecks_owner_before_reading_secrets(monkeypatch):
    def reject():
        raise ValueError("Owner authorization denied")

    monkeypatch.setattr(environment, "authorize_github", reject)
    monkeypatch.setenv("TARGET_RUNTIME_RECOVERY_JSON", "not even JSON")
    with pytest.raises(ValueError, match="Owner authorization denied"):
        restore.checked_record()
