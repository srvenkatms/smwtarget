import copy
import base64
import json
from pathlib import Path

import pytest

import environment
import foundation_trial
import lifecycle
import post_deploy
import repair_logging


@pytest.fixture
def activated_site(tmp_path, monkeypatch):
    manifest = json.loads((lifecycle.ROOT / "config" / "deployment.example.json").read_text())
    manifest["fullDeployment"] = {
        "workspaceGeneration": "999-1", "resumeFoundationReference": "111-1",
        "finalizeProvisionReference": "123-1",
        "workspaceAccessApprovalReference": "approved", "workspaceNamingApprovalReference": "approved",
    }
    manifest["approvalReference"] = "approved"
    key = tmp_path / "ssh.pub"
    key.write_text("ssh-ed25519 test-key")
    manifest["sshPublicKeyPath"] = str(key)
    for role in ("hmi", "edge"):
        manifest[f"{role}SecretResourceId"] = (
            f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/retained"
            f"/providers/Microsoft.KeyVault/vaults/owned/secrets/{role}")
        manifest[f"{role}SecretUri"] = f"https://owned.vault.azure.net/secrets/{role}/" + "a" * 32
    foundation = dict(registry="owned.azurecr.io", dceEndpoint="https://owned.ingest.monitor.azure.com",
                      dcrImmutableId="dcr-owned")
    images = {key: f"owned.azurecr.io/target-{kind}@sha256:" + "a" * 64
              for key, kind in (("runtimeImage", "runtime"), ("openplcImage", "openplc"))}
    monkeypatch.setenv("TARGET_WINDOWS_PASSWORD", "long-test-password")
    monkeypatch.setenv("TARGET_TUNNEL_KEY", "a" * 32)
    parameters = lifecycle.parameters({**manifest, **images}, deploy_site=True, foundation=foundation)["parameters"]
    principal_ids = ["principal-" + name for name in post_deploy.VM_NAMES]
    prior = dict(provisioningState="Succeeded", timestamp="2026-01-01T11:00:00Z",
                 parameters=parameters, outputs={"foundation": {"value": foundation}})
    machines = dict(provisioningState="Succeeded", timestamp="2026-01-01T10:59:00Z",
                    outputs={"principalIds": {"value": principal_ids}})
    vms = [dict(name=name, id=(
        f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
        f"/providers/Microsoft.Compute/virtualMachines/{name}"),
        provisioningState="Succeeded", identity={"type": "SystemAssigned", "principalId": principal_ids[i]},
        tags={"managedBy": "smwtarget", "environment": "swutgt-phase1", "approval": "approved"})
        for i, name in enumerate(post_deploy.VM_NAMES)]
    metadata = {"hmi": "b" * 64, "edge": "c" * 64}
    commands = {}
    for operation, roles in (("verify-secret", ("hmi", "edge")), ("activate", ("plant", "hmi", "edge"))):
        for role in roles:
            commands[operation, role] = {
                "source": {"script": "set -eu\ncloud-init status --wait >/dev/null\n"
                           "python3 /opt/target/site_command.py " + operation},
                "parameters": [
                    {"name": "TARGET_SECRET_URI", "value": manifest[f"{role}SecretUri"] if role != "plant" else ""},
                    {"name": "TARGET_PAYLOAD_SHA256", "value": metadata[role] if role != "plant" else ""},
                ],
                "instanceView": {"executionState": "Succeeded", "exitCode": 0, "output": json.dumps({
                    "role": "gateway" if role == "edge" else role, "operation": operation,
                    "payloadSha256": metadata[role] if role != "plant" else None,
                    "privateValueReadVerified": role != "plant"})},
            }
    monkeypatch.setattr(foundation_trial, "completed_failed_run", lambda reference: {
        "created_at": "2026-01-01T10:00:00Z", "updated_at": "2026-01-01T12:00:00Z"})
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(lifecycle, "preparation_gates", lambda value: value)
    monkeypatch.setattr(lifecycle, "gates", lambda value: value)
    monkeypatch.setattr(post_deploy, "checked_record", lambda: ({}, metadata))
    calls = []
    def az(*args):
        calls.append(args)
        if args[:3] == ("deployment", "sub", "show"):
            return {"properties": prior}
        if args[:3] == ("deployment", "group", "show"):
            return {"properties": machines}
        if args[:2] == ("group", "show"):
            return {"name": args[-1], "tags": dict(
                managedBy="smwtarget", environment="swutgt-phase1", approval="approved")}
        if args[:2] == ("vm", "list"):
            return vms
        if args[:3] == ("vm", "run-command", "show"):
            operation = "verify-secret" if "verify-secret" in args[args.index("--name") + 1] else "activate"
            name = args[args.index("--vm-name") + 1]
            role = "edge" if name.endswith("gateway") else name.removeprefix("vm-tgt-")
            return commands[operation, role]
        pytest.fail(f"No mutation or unexpected Azure call allowed: {args}")
    monkeypatch.setattr(lifecycle, "az", az)
    return manifest, prior, machines, vms, commands, calls


def test_finalization_reuses_only_verified_existing_identities_images_and_activation(activated_site):
    manifest, prior, machines, vms, commands, calls = activated_site
    original = copy.deepcopy(manifest)
    effective = post_deploy.checked_site(manifest)
    assert effective["prerequisites"]["externalSecretBackupVerified"] is True
    assert "@sha256:" in effective["runtimeImage"]
    assert manifest == original and manifest["prerequisites"]["externalSecretBackupVerified"] is False
    assert len([call for call in calls if call[:3] == ("vm", "run-command", "show")]) == 5


def test_finalization_recognizes_only_the_exact_original_syslog_transport_source(activated_site):
    manifest, prior, *_ = activated_site
    prior["parameters"]["linuxCustomData"]["value"] = repair_logging.legacy_custom_data(
        prior["parameters"]["linuxCustomData"]["value"])
    assert post_deploy.checked_site(manifest)["prerequisites"]["externalSecretBackupVerified"] is True


@pytest.mark.parametrize("tamper", ["unit", "bootstrap"])
def test_logging_compatibility_cannot_adopt_other_bootstrap_changes(activated_site, tamper):
    manifest, prior, *_ = activated_site
    data = repair_logging.legacy_custom_data(prior["parameters"]["linuxCustomData"]["value"])
    header, encoded = base64.b64decode(data["plant"]).decode().split("\n", 1)
    document = json.loads(encoded)
    target = "/etc/systemd/system/target-bootstrap.service" if tamper == "unit" else "/opt/target/bootstrap.py"
    item = next(item for item in document["write_files"] if item["path"] == target)
    item["content"] += "unreviewed"
    data["plant"] = base64.b64encode((header + "\n" + json.dumps(document)).encode()).decode()
    prior["parameters"]["linuxCustomData"]["value"] = data
    with pytest.raises(ValueError, match="Finalization"):
        post_deploy.checked_site(manifest)


@pytest.mark.parametrize("mutation", [
    "running", "other-run-time", "foundation-only", "changed-parameters",
    "missing-vm", "replaced-identity", "later-machine-deployment",
    "failed-verification", "wrong-activation", "changed-command",
])
def test_finalization_rejects_partial_or_changed_site_without_mutation(activated_site, mutation):
    manifest, prior, machines, vms, commands, calls = activated_site
    if mutation == "running":
        prior["provisioningState"] = "Running"
    elif mutation == "other-run-time":
        prior["timestamp"] = "2026-01-02T11:00:00Z"
    elif mutation == "foundation-only":
        prior["parameters"]["deploySite"]["value"] = False
    elif mutation == "changed-parameters":
        prior["parameters"]["publisherObjectId"]["value"] = "other-publisher"
    elif mutation == "missing-vm":
        vms.pop()
    elif mutation == "replaced-identity":
        vms[1]["identity"]["principalId"] = "replacement"
    elif mutation == "later-machine-deployment":
        machines["timestamp"] = "2026-01-02T11:00:00Z"
    elif mutation == "failed-verification":
        commands["verify-secret", "edge"]["instanceView"]["exitCode"] = 1
    elif mutation == "wrong-activation":
        commands["activate", "hmi"]["instanceView"]["output"] = "{}"
    else:
        commands["activate", "plant"]["source"]["script"] = "echo fabricated"
    with pytest.raises(ValueError, match="Finalization"):
        post_deploy.checked_site(manifest)
    assert manifest["prerequisites"]["externalSecretBackupVerified"] is False


def test_finalize_only_runs_data_configuration_not_images_or_vm_deployment(activated_site, tmp_path, monkeypatch):
    manifest = activated_site[0]
    path = tmp_path / "manifest.json"
    environment.write_json(path, manifest)
    context = tmp_path / "context.json"
    context.write_text("{}")
    monkeypatch.setattr(environment, "validate", lambda value, **kwargs: value)
    monkeypatch.setattr(post_deploy, "checked_site", lambda value: value)
    monkeypatch.setattr(lifecycle, "deploy", lambda *args, **kwargs: pytest.fail("No VM or foundation deployment"))
    monkeypatch.setattr(environment, "prepare_images", lambda *args: pytest.fail("No image build"))
    calls = []
    monkeypatch.setattr(environment, "finish_configuration", lambda *args: calls.append(args))
    environment.finalize(path, context)
    assert calls == [(tmp_path / "manifest.finalized.json", context)]
