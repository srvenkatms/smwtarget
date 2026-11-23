"""Verify an activated generation before completing only its data configuration."""
import base64
from datetime import datetime
import json

import foundation_trial
import lifecycle
from restore_runtime_secrets import checked_record

VM_NAMES = ("vm-tgt-plant", "vm-tgt-hmi", "vm-tgt-operator", "vm-tgt-gateway")


def checked_site(manifest):
    lifecycle.preparation_gates(manifest)
    reference = manifest["fullDeployment"]["finalizeProvisionReference"]
    run = foundation_trial.completed_failed_run(reference)
    lifecycle.context()
    prior = lifecycle.az("deployment", "sub", "show", "--name", "smwtarget-phase1")["properties"]
    started = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    completed = datetime.fromisoformat(run["updated_at"].replace("Z", "+00:00"))
    timestamp = datetime.fromisoformat(prior["timestamp"].replace("Z", "+00:00"))
    if (prior.get("provisioningState") != "Succeeded"
            or not started <= timestamp <= completed):
        raise ValueError("Finalization requires a succeeded site deployment from the specified failed run")
    parameters = prior["parameters"]
    foundation = prior["outputs"]["foundation"]["value"]
    custom_data = parameters["linuxCustomData"]["value"]
    cloud_init = json.loads(base64.b64decode(custom_data["plant"], validate=True).decode().split("\n", 1)[1])
    configs = [item["content"] for item in cloud_init["write_files"] if item["path"] == "/opt/target/config.json"]
    if len(configs) != 1:
        raise ValueError("Finalization requires the original declarative site configuration")
    config = json.loads(configs[0])
    effective = {**manifest, **{key: config[key] for key in ("runtimeImage", "openplcImage")}}
    expected = lifecycle.parameters(effective, deploy_site=True, foundation=foundation)["parameters"]
    if custom_data != expected["linuxCustomData"]["value"]:
        from repair_logging import legacy_custom_data
        legacy = legacy_custom_data(expected["linuxCustomData"]["value"])
        if custom_data == legacy:
            expected["linuxCustomData"]["value"] = legacy
    if any(parameters.get(key, {}).get("value") != value["value"] for key, value in expected.items()
           if key not in ("windowsPassword", "tunnelKey")):
        raise ValueError("Finalization cannot adopt changed site parameters, images, software or approval")
    for group in lifecycle.GROUPS:
        details = lifecycle.az("group", "show", "--name", group)
        lifecycle.assert_owned(details)
        if details.get("tags", {}).get("approval") != manifest["approvalReference"]:
            raise ValueError("Finalization group has another approval")
    machines = lifecycle.az("deployment", "group", "show", "--resource-group", lifecycle.GROUPS[0],
                            "--name", "four-site-machines")["properties"]
    principals = machines.get("outputs", {}).get("principalIds", {}).get("value")
    if (machines.get("provisioningState") != "Succeeded"
            or not started <= datetime.fromisoformat(machines["timestamp"].replace("Z", "+00:00")) <= completed
            or not isinstance(principals, list) or len(principals) != 4):
        raise ValueError("Finalization requires the original four successful VM identities")
    vms = lifecycle.az("vm", "list", "--resource-group", lifecycle.GROUPS[0])
    if {vm["name"] for vm in vms} != set(VM_NAMES):
        raise ValueError("Finalization requires exactly four existing site VMs")
    for vm in vms:
        tags = vm.get("tags") or {}
        expected_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
                       f"/providers/Microsoft.Compute/virtualMachines/{vm['name']}")
        if (vm.get("id", "").casefold() != expected_id.casefold()
                or vm.get("identity", {}).get("type") != "SystemAssigned"
                or vm["identity"].get("principalId") != principals[VM_NAMES.index(vm["name"])]
                or vm.get("provisioningState") != "Succeeded"
                or any(tags.get(key) != value for key, value in {
                    "managedBy": "smwtarget", "environment": lifecycle.CONFIG["environment"],
                    "approval": manifest["approvalReference"]}.items())):
            raise ValueError("Finalization cannot adopt replaced, foreign or failed VM identities")
    _, metadata = checked_record()
    for operation, roles in (("verify-secret", ("hmi", "edge")), ("activate", ("plant", "hmi", "edge"))):
        for role in roles:
            vm_name = "vm-tgt-gateway" if role == "edge" else "vm-tgt-" + role
            result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                                  "--vm-name", vm_name, "--name", f"target-{operation}-{reference}",
                                  "--expand", "instanceView")
            view = result.get("instanceView") or {}
            expected_output = {
                "role": "gateway" if role == "edge" else role, "operation": operation,
                "payloadSha256": metadata[role] if role != "plant" else None,
                "privateValueReadVerified": role != "plant",
            }
            script = "set -eu\ncloud-init status --wait >/dev/null\npython3 /opt/target/site_command.py " + operation
            expected_parameters = {
                "TARGET_SECRET_URI": manifest[f"{role}SecretUri"] if role != "plant" else "",
                "TARGET_PAYLOAD_SHA256": metadata[role] if role != "plant" else "",
            }
            if (view.get("executionState") != "Succeeded" or view.get("exitCode") != 0
                    or result.get("source", {}).get("script") != script
                    or {item["name"]: item["value"] for item in result.get("parameters", [])} != expected_parameters
                    or json.loads(view.get("output", "null")) != expected_output):
                raise ValueError("Finalization requires the exact original private equality and activation results")
    effective["prerequisites"] = {**effective["prerequisites"], "externalSecretBackupVerified": True}
    lifecycle.gates(effective)
    return effective
