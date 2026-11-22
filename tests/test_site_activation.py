import base64
import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import bootstrap
import lifecycle
import site_activation
import site_command


@pytest.fixture
def secret(monkeypatch):
    payload = {"test-only": "runtime-material"}
    uri = "https://kv-test.vault.azure.net/secrets/hmi-runtime/" + "a" * 32
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    config = {"role": "hmi", "secretUri": uri}
    monkeypatch.setattr(site_command.socket, "getaddrinfo", lambda *args, **kwargs: [(None, None, None, None, ("10.60.2.4", 443))])
    calls = []
    def token(resource):
        calls.append(resource)
        return "test-only-managed-identity-token"
    def request(url, headers):
        calls.append(url)
        assert headers == {"Authorization": "Bearer test-only-managed-identity-token"}
        return {"value": json.dumps(payload)}
    monkeypatch.setattr(site_command, "bootstrap", SimpleNamespace(token=token, request=request))
    return config, uri, digest, payload, calls


def test_intended_guest_checks_private_value_against_preserved_payload_hash(secret):
    config, uri, digest, _, calls = secret
    assert site_command.verify_secret(config, uri, digest) == digest
    assert calls == ["https://vault.azure.net", uri + "?api-version=7.4"]


@pytest.mark.parametrize("code,properties", [
    (0, "LoadState=loaded\nActiveState=active"),
    (0, "LoadState=not-found\nActiveState=inactive"),
    (0, "LoadState=loaded\nActiveState=failed"),
    (1, ""),
    (4, ""),
])
def test_unknown_or_active_service_state_prevents_secret_read_and_activation(monkeypatch, code, properties):
    monkeypatch.setattr(site_command.Path, "read_text", lambda *args, **kwargs: json.dumps({"role": "plant"}))
    monkeypatch.setattr(site_command.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=code, stdout=properties))
    monkeypatch.setattr(site_command, "verify_secret", lambda *args: pytest.fail("No private read permitted"))
    with pytest.raises((ValueError, RuntimeError)):
        site_command.main("activate")


def test_loaded_inactive_service_can_activate_after_staging(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(site_command.Path, "read_text", lambda *args, **kwargs: json.dumps({"role": "plant"}))
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="ActiveState=inactive\nLoadState=loaded\n")
    monkeypatch.setattr(site_command.subprocess, "run", run)
    site_command.main("activate")
    assert calls[-1] == ["systemctl", "enable", "--now", "target-bootstrap"]
    assert json.loads(capsys.readouterr().out)["operation"] == "activate"


@pytest.mark.parametrize("mismatch", ["public-dns", "mixed-dns", "role", "version", "hash"])
def test_guest_secret_failure_never_starts_software(secret, monkeypatch, mismatch):
    config, uri, digest, _, calls = secret
    if mismatch in ("public-dns", "mixed-dns"):
        addresses = ["20.1.2.3"] if mismatch == "public-dns" else ["10.60.2.4", "20.1.2.3"]
        monkeypatch.setattr(site_command.socket, "getaddrinfo", lambda *args, **kwargs: [
            (None, None, None, None, (address, 443)) for address in addresses])
    elif mismatch == "role":
        config["role"] = "plant"
    elif mismatch == "version":
        uri = uri[:-1] + "b"
    else:
        digest = "0" * 64
    monkeypatch.setattr(site_command.subprocess, "run", lambda *args, **kwargs: pytest.fail("No activation allowed"))
    with pytest.raises((ValueError, RuntimeError)):
        site_command.verify_secret(config, uri, digest)
    if mismatch != "hash":
        assert not calls


def test_full_cloud_init_never_starts_or_enables_utility_software_before_verification():
    data = json.loads((lifecycle.ROOT / "config" / "deployment.example.json").read_text())
    registry = "test.azurecr.io"
    data.update(runtimeImage=registry + "/runtime@sha256:" + "a" * 64,
                openplcImage=registry + "/openplc@sha256:" + "b" * 64,
                fullDeployment={"workspaceGeneration": "12345-1"})
    for role in ("hmi", "edge"):
        data[f"{role}SecretUri"] = f"https://kv-test.vault.azure.net/secrets/{role}-runtime/" + "c" * 32
        data[f"{role}SecretResourceId"] = (
            f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/retained"
            f"/providers/Microsoft.KeyVault/vaults/kv-test/secrets/{role}-runtime")
    result = bootstrap.render(data, {"registry": registry, "dceEndpoint": "https://dce.invalid", "dcrImmutableId": "test"})
    for document in result.values():
        config = json.loads(base64.b64decode(document).decode().split("\n", 1)[1])
        assert ["systemctl", "disable", "target-bootstrap"] in config["runcmd"]
        assert not any("target-bootstrap" in command and ("enable" in command or "--now" in command)
                       for command in config["runcmd"])
        assert "/opt/target/site_command.py" in {file["path"] for file in config["write_files"]}


@pytest.fixture
def staged(monkeypatch):
    manifest = {"approvalReference": "test-only-full-approval",
                "fullDeployment": {"workspaceGeneration": "12345-1"},
                "runtimeImage": "test-runtime-digest", "openplcImage": "test-openplc-digest",
                "hmiSecretUri": "test-hmi-version", "edgeSecretUri": "test-edge-version"}
    metadata = {"hmi": "a" * 64, "edge": "b" * 64}
    calls = []
    monkeypatch.setattr(lifecycle, "preparation_gates", lambda *args: None)
    monkeypatch.setattr(lifecycle, "gates", lambda *args: None)
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(site_activation, "checked_record", lambda: ({"test-only": "preserved"}, metadata))
    monkeypatch.setattr(site_activation.runner, "reference", lambda: "12345-1")
    monkeypatch.setattr(site_activation, "intended_vm", lambda data, role: "test-principal-" + role)
    def guest(data, role, operation, digest=""):
        calls.append((role, operation))
        return "test-principal-" + role
    monkeypatch.setattr(site_activation, "guest_command", guest)
    return manifest, metadata, calls


def test_activation_follows_both_intended_private_reads_and_keeps_original_flags(staged):
    manifest, _, calls = staged
    before = copy.deepcopy(manifest)
    receipt = site_activation.verify_runtime_secrets(manifest)
    assert calls == [("hmi", "verify-secret"), ("edge", "verify-secret")]
    assert receipt["privateValueReadVerified"] is True
    assert receipt["utilitySoftwareActivated"] is False
    assert manifest == before
    site_activation.activate(manifest, receipt)
    assert calls[2:] == [("plant", "activate"), ("hmi", "activate"), ("edge", "activate")]


def test_second_private_read_failure_prevents_any_activation(staged, monkeypatch):
    manifest, _, calls = staged
    def guest(data, role, operation, digest=""):
        calls.append((role, operation))
        if role == "edge":
            raise ValueError("Private payload mismatch")
        return "test-principal-hmi"
    monkeypatch.setattr(site_activation, "guest_command", guest)
    with pytest.raises(ValueError, match="mismatch"):
        site_activation.verify_runtime_secrets(manifest)
    assert all(operation == "verify-secret" for _, operation in calls)


@pytest.mark.parametrize("mismatch", ["generation", "payload", "identity", "image", "version"])
def test_stale_or_changed_runtime_receipts_prevent_activation(staged, mismatch):
    manifest, _, calls = staged
    receipt = site_activation.verify_runtime_secrets(manifest)
    if mismatch == "generation":
        receipt["workspaceGeneration"] = "999-1"
    elif mismatch == "payload":
        receipt["payloadSha256"]["hmi"] = "0" * 64
    elif mismatch == "identity":
        receipt["intendedPrincipalIds"]["hmi"] = "foreign"
    elif mismatch == "image":
        receipt["runtimeImages"]["runtimeImage"] = "foreign"
    else:
        receipt["secretUris"]["hmi"] = "foreign"
    with pytest.raises(ValueError):
        site_activation.activate(manifest, receipt)
    assert all(operation == "verify-secret" for _, operation in calls)
