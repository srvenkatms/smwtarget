"""Archive completed, exact-source read-only HMI checks before releasing command slots."""
import hashlib
import json
from pathlib import Path
import re

import environment
import hmi_vpn_access
import lifecycle

# Reviewed site-health sources deployed before and after the graphical HMI changes.
INSPECTION_SCRIPTS = frozenset({
    "7a3194da0c3b9af8565487800dacf7c8d4ec0f5e2874068d05bd65c6baf080ef",
    "dfa63a8313f259f1945ec8f3102fb9696c5aba7ef90438d81133f1108a709e73",
})


def read(name):
    return lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                        "--vm-name", "vm-tgt-hmi", "--name", name, "--expand", "instanceView")


def fingerprint(command, vm_id):
    name = command["name"]
    if (not re.fullmatch(r"target-inspect-(?:[1-9][0-9]*-[1-9][0-9]*|local-[0-9]{12})", name)
            or command["id"].casefold() != (vm_id + "/runCommands/" + name).casefold()):
        raise ValueError("Command history is not an exact read-only child of the original HMI")
    script = command.get("source", {}).get("script", "")
    if hashlib.sha256(script.encode()).hexdigest() not in INSPECTION_SCRIPTS:
        raise ValueError("Command history source is not an explicitly reviewed read-only inspection")
    if (command.get("protectedParameters") or command.get("parameters") != [
            {"name": "TARGET_SECRET_URI", "value": ""},
            {"name": "TARGET_PAYLOAD_SHA256", "value": ""}]):
        raise ValueError("Read-only command history contains unexpected or protected parameters")
    view = command.get("instanceView") or {}
    if (command.get("provisioningState") != "Succeeded"
            or view.get("executionState") != "Succeeded" or view.get("exitCode") != 0
            or not view.get("endTime")):
        raise ValueError("Only completed successful read-only HMI checks may release command slots")
    report = json.loads(view["output"])
    if (report.get("role") != "hmi" or report.get("healthy") is not True
            or report.get("verifiedHttps") is not True):
        raise ValueError("Completed inspection did not establish the original HMI health")
    return hashlib.sha256(json.dumps(command, sort_keys=True).encode()).hexdigest()


def reserve(expected_vm, directory=Path(".local/hmi-command-history")):
    # One update, one service check and one native-health check; never prune another VM.
    prefix = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
              "/providers/Microsoft.Compute/virtualMachines/vm-tgt-hmi")
    if expected_vm["id"].casefold() != prefix.casefold():
        raise ValueError("Command-slot maintenance requires the original HMI resource")
    inventory = lifecycle.az("vm", "run-command", "list", "--resource-group", lifecycle.GROUPS[0],
                             "--vm-name", "vm-tgt-hmi")
    if not isinstance(inventory, list) or len(inventory) > 25:
        raise ValueError("Unexpected HMI managed-command inventory")
    needed = max(0, len(inventory) + 3 - 25)
    if not needed:
        return {"archived": [], "releasedSlots": 0}
    eligible = []
    for item in sorted(inventory, key=lambda command: command["name"]):
        if (not item["name"].startswith("target-inspect-")
                or item.get("provisioningState") != "Succeeded"):
            continue
        command = read(item["name"])
        script = command.get("source", {}).get("script", "")
        if hashlib.sha256(script.encode()).hexdigest() not in INSPECTION_SCRIPTS:
            continue
        digest = fingerprint(command, prefix)
        eligible.append((command, digest))
    if len(eligible) < needed:
        raise RuntimeError("Insufficient exact-source completed HMI inspections to archive; nothing deleted")
    selected = eligible[:needed]
    directory.mkdir(parents=True, exist_ok=True)
    journal = {"operation": "release-completed-readonly-hmi-command-slots",
               "vmId": expected_vm["vmId"], "principalId": expected_vm["identity"]["principalId"],
               "archived": [], "releasedSlots": 0, "requiredFreeSlots": 3}
    for command, digest in selected:
        path = directory / (command["name"] + ".json")
        if path.exists():
            raise RuntimeError("Refuse to overwrite an existing HMI command-history archive")
        environment.write_json(path, command)
        if json.loads(path.read_text()) != command:
            raise RuntimeError("Read-only HMI command archive did not round-trip")
        journal["archived"].append({"name": command["name"], "id": command["id"], "sha256": digest})
    environment.write_json(directory / "receipt.json", journal)
    for command, digest in selected:
        current_vm = lifecycle.az("vm", "show", "--resource-group", lifecycle.GROUPS[0], "--name", "vm-tgt-hmi")
        # VM show adds child-resource metadata that VM list deliberately omits.
        current_vm.pop("resources", None)
        if hmi_vpn_access.normalized(current_vm) != {key: value for key, value in expected_vm.items()
                                                   if key != "resources"}:
            raise RuntimeError("Original HMI generation, principal or configuration changed; stop pruning")
        if fingerprint(read(command["name"]), prefix) != digest:
            raise RuntimeError("Completed HMI command changed after archival; stop pruning")
        lifecycle.az("resource", "delete", "--ids", command["id"])
        journal["releasedSlots"] += 1
        environment.write_json(directory / "receipt.json", journal)
    after = lifecycle.az("vm", "run-command", "list", "--resource-group", lifecycle.GROUPS[0],
                         "--vm-name", "vm-tgt-hmi")
    if ({item["id"].casefold() for item in after}
            != {item["id"].casefold() for item in inventory}
            - {command["id"].casefold() for command, _ in selected} or len(after) + 3 > 25):
        raise RuntimeError("HMI command-slot cleanup readback differs from the exact selected history")
    return journal
