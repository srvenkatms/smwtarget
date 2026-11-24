"""Verify runtime recovery using intended VM identities before starting utility software."""
import json
from pathlib import Path
import re
import tempfile

import environment
import lifecycle
import runner
from restore_runtime_secrets import checked_record
import runtime_recovery

VM_NAMES = {"plant": "vm-tgt-plant", "hmi": "vm-tgt-hmi", "edge": "vm-tgt-gateway",
            "operator": "vm-tgt-operator"}


def intended_vm(manifest, role):
    name = VM_NAMES[role]
    vm = lifecycle.az("vm", "show", "--resource-group", lifecycle.GROUPS[0], "--name", name)
    expected_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
                   f"/providers/Microsoft.Compute/virtualMachines/{name}")
    tags = vm.get("tags") or {}
    identity = vm.get("identity") or {}
    if (vm.get("id", "").casefold() != expected_id.casefold()
            or any(tags.get(key) != value for key, value in {
                "managedBy": "smwtarget", "environment": lifecycle.CONFIG["environment"],
                "approval": manifest["approvalReference"]}.items())
            or identity.get("type") != "SystemAssigned"
            or not re.fullmatch(r"[a-fA-F0-9-]{36}", identity.get("principalId", ""))):
        raise ValueError("Runtime verification requires the exact owned VM and its intended system identity")
    return identity["principalId"]


def guest_command(manifest, role, operation, digest=""):
    reference = runner.reference()
    if manifest["fullDeployment"]["workspaceGeneration"] != reference:
        raise ValueError("Runtime verification must belong to this exact full deployment generation")
    principal = intended_vm(manifest, role)
    values = {"location": manifest["location"], "vmName": VM_NAMES[role],
              "operation": operation, "runReference": reference,
              "secretUri": manifest[f"{role}SecretUri"] if role != "plant" else "",
              "payloadSha256": digest}
    with tempfile.TemporaryDirectory(prefix="target-site-command-") as directory:
        path = Path(directory) / "parameters.json"
        environment.write_json(path, {"parameters": {key: {"value": value} for key, value in values.items()}})
        lifecycle.az("deployment", "group", "create", "--resource-group", lifecycle.GROUPS[0],
                     "--name", f"site-{operation}-{role}-{reference}",
                     "--template-file", str(lifecycle.bicep_template("site-command")),
                     "--parameters", f"@{path}")
    result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                          "--vm-name", VM_NAMES[role], "--name", f"target-{operation}-{reference}",
                          "--expand", "instanceView")
    view = result.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError("Guest runtime verification/activation failed; no acceptance inferred")
    expected = {"role": "gateway" if role == "edge" else role, "operation": operation,
                "payloadSha256": digest if role != "plant" else None,
                "privateValueReadVerified": role != "plant"}
    if json.loads(view.get("output", "")) != expected:
        raise ValueError("Guest command did not return the exact expected nonsecret verification result")
    return principal


def verify_runtime_secrets(manifest):
    lifecycle.preparation_gates(manifest)
    lifecycle.context()
    record, metadata = checked_record()
    principals = {}
    for role in ("hmi", "edge"):
        principals[role] = guest_command(manifest, role, "verify-secret", metadata[role])
    return {
        "workspaceGeneration": manifest["fullDeployment"]["workspaceGeneration"],
        "approvalReference": manifest["approvalReference"],
        "recoverySha256": runtime_recovery.digest(record),
        "payloadSha256": {role: metadata[role] for role in ("hmi", "edge")},
        "secretUris": {role: manifest[f"{role}SecretUri"] for role in ("hmi", "edge")},
        "intendedPrincipalIds": principals,
        "runtimeImages": {key: manifest[key] for key in ("runtimeImage", "openplcImage")},
        "privateValueReadVerified": True,
        "utilitySoftwareActivated": False,
    }


def activate(manifest, receipt):
    lifecycle.gates(manifest)
    lifecycle.context()
    record, metadata = checked_record()
    if (receipt.get("workspaceGeneration") != runner.reference()
            or receipt.get("workspaceGeneration") != manifest["fullDeployment"]["workspaceGeneration"]
            or receipt.get("approvalReference") != manifest["approvalReference"]
            or receipt.get("recoverySha256") != runtime_recovery.digest(record)
            or receipt.get("payloadSha256") != {role: metadata[role] for role in ("hmi", "edge")}
            or receipt.get("secretUris") != {role: manifest[f"{role}SecretUri"] for role in ("hmi", "edge")}
            or receipt.get("runtimeImages") != {key: manifest[key] for key in ("runtimeImage", "openplcImage")}
            or receipt.get("privateValueReadVerified") is not True
            or receipt.get("utilitySoftwareActivated") is not False):
        raise ValueError("Activation requires this generation's exact private recovery verification receipt")
    for role in ("hmi", "edge"):
        if receipt.get("intendedPrincipalIds", {}).get(role) != intended_vm(manifest, role):
            raise ValueError("Intended VM identity changed after private recovery verification")
    for role in ("plant", "hmi", "edge"):
        guest_command(manifest, role, "activate", metadata[role] if role != "plant" else "")
