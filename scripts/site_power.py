"""VM-only cost pause; preserves resources and never changes software activation."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from time import monotonic, sleep
import uuid

import lifecycle

ROLES = ("plant", "hmi", "operator", "gateway")


def assert_no_network_idle():
    path = lifecycle.ROOT / ".local" / "network-idle.json"
    if any(item.is_symlink() or getattr(item, "is_junction", lambda: False)()
           for item in (path, *path.parents)):
        raise ValueError("Network-idle receipt cannot traverse links or junctions")
    receipt = json.loads(path.read_text()) if path.exists() else None
    if path.exists() and (not isinstance(receipt, dict) or receipt.get("status") != "resumed"):
        raise ValueError("An active network-idle receipt blocks independent VM power operations")


def assert_no_firewall_pause():
    from firewall_power import receipt_path
    path = receipt_path()
    if any(item.is_symlink() or getattr(item, "is_junction", lambda: False)()
           for item in (path, *path.parents)):
        raise ValueError("Firewall-power receipt cannot traverse links or junctions")
    receipt = json.loads(path.read_text()) if path.exists() else None
    if path.exists() and (not isinstance(receipt, dict) or receipt.get("status") != "resumed"):
        raise ValueError("An active firewall-power receipt blocks independent power/network operations")


def inventory(manifest):
    lifecycle.validate_approval_reference(manifest)
    account = lifecycle.context()
    if account["user"]["type"] != "user":
        raise ValueError("VM-only pause/resume requires existing authorized human access; no Actions grant inferred")
    group = lifecycle.az("group", "show", "--name", lifecycle.GROUPS[0])
    lifecycle.assert_owned(group)
    if group.get("tags", {}).get("approval") != manifest["approvalReference"]:
        raise ValueError("Utility group must match this deployment approval")
    vms = lifecycle.az("vm", "list", "--resource-group", lifecycle.GROUPS[0])
    if len(vms) != 4 or {vm["name"] for vm in vms} != {"vm-tgt-" + role for role in ROLES}:
        raise ValueError("All four utility VMs must exist; no foundation, partial site or extra VM can be paused")
    result = []
    for role in ROLES:
        vm = next(vm for vm in vms if vm["name"] == "vm-tgt-" + role)
        identifier = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
                      f"/providers/Microsoft.Compute/virtualMachines/{vm['name']}")
        expected = {"managedBy": "smwtarget", "environment": lifecycle.CONFIG["environment"],
                    "approval": manifest["approvalReference"]}
        if vm["id"].casefold() != identifier.casefold() or any(
                vm.get("tags", {}).get(key) != value for key, value in expected.items()):
            raise ValueError("Utility VM scope/ownership does not match the approved site")
        principal = vm.get("identity", {}).get("principalId")
        if not isinstance(principal, str):
            raise ValueError("Utility VM managed identity is required")
        principal = str(uuid.UUID(principal))
        result.append({"id": identifier, "principalId": principal})
    return result


def state(vm, *, allow_transitional=False):
    details = lifecycle.az("vm", "get-instance-view", "--ids", vm["id"])
    view = details.get("instanceView", details)
    if not isinstance(view, dict):
        raise ValueError("VM instance view is missing or malformed")
    states = [item["code"] for item in view.get("statuses", [])
              if item.get("code", "").startswith("PowerState/")]
    allowed = {"PowerState/running", "PowerState/stopped", "PowerState/deallocated"}
    if allow_transitional:
        allowed.update({"PowerState/starting", "PowerState/stopping", "PowerState/deallocating"})
    if len(states) != 1 or states[0] not in allowed:
        raise ValueError("VM power state is missing or transitional; retry when stable")
    return states[0]


def wait_state(vm, expected):
    deadline = monotonic() + 300
    while True:
        observed = state(vm, allow_transitional=True)
        if monotonic() >= deadline:
            raise RuntimeError("Timed out observing the requested VM power state; Azure may still be processing. "
                               "The incomplete receipt is preserved; resume after the state stabilizes.")
        if observed == expected:
            return
        sleep(5)


def save(path, receipt):
    if path.is_symlink():
        raise ValueError("Power receipt must not be a symbolic link")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(receipt, file, indent=2)
            file.flush()
            os.fsync(file.fileno())
        for attempt in range(21):
            try:
                temporary.replace(path)
                break
            except PermissionError as error:
                # Windows readers can briefly block an otherwise atomic replacement.
                if getattr(error, "winerror", None) not in (5, 32, 33) or attempt == 20:
                    raise
                sleep(0.05)
    finally:
        temporary.unlink(missing_ok=True)


def verify_paused_receipt(manifest):
    path = lifecycle.ROOT / ".local" / "site-power.json"
    if any(item.is_symlink() or getattr(item, "is_junction", lambda: False)()
           for item in (path, *path.parents)):
        raise ValueError("VM-only pause receipt cannot traverse links or junctions")
    receipt = json.loads(path.read_text())
    vms = inventory(manifest)
    entries = receipt.get("vms") if isinstance(receipt, dict) else None
    if (not isinstance(receipt, dict) or receipt.get("version") != 1
            or receipt.get("status") != "paused"
            or receipt.get("approvalReference") != manifest["approvalReference"]
            or not isinstance(entries, list) or not all(isinstance(vm, dict) for vm in entries)
            or [{key: vm.get(key) for key in ("id", "principalId")} for vm in entries] != vms
            or any(type(vm.get("wasRunning")) is not bool for vm in entries)
            or any(state(vm) != "PowerState/deallocated" for vm in vms)):
        raise ValueError("Completed VM-only pause receipt and unchanged deallocated VMs required")


def operate(operation, manifest):
    if operation not in ("pause", "resume"):
        raise ValueError("Expected VM-only pause or resume")
    assert_no_network_idle()
    assert_no_firewall_pause()
    vms = inventory(manifest)
    path = lifecycle.ROOT / ".local" / "site-power.json"
    if path.is_symlink():
        raise ValueError("Power receipt must not be a symbolic link")
    receipt = json.loads(path.read_text()) if path.exists() else None
    if operation == "pause" and (
            receipt is None or isinstance(receipt, dict) and receipt.get("status") == "resumed"):
        receipt = {"version": 1, "approvalReference": manifest["approvalReference"], "status": "pausing",
                   "vms": [{**vm, "wasRunning": state(vm) == "PowerState/running"} for vm in vms]}
    if (not isinstance(receipt, dict) or receipt.get("version") != 1
            or receipt.get("approvalReference") != manifest["approvalReference"]
            or not isinstance(receipt.get("vms"), list)
            or not all(isinstance(vm, dict) for vm in receipt["vms"])
            or [{key: vm.get(key) for key in ("id", "principalId")} for vm in receipt["vms"]] != vms
            or any(type(vm.get("wasRunning")) is not bool for vm in receipt["vms"])
            or receipt.get("status") not in (
                ("pausing", "paused") if operation == "pause" else ("pausing", "paused", "resuming", "resumed"))):
        raise ValueError("Matching power receipt and unchanged VM identities required; no power operation attempted")
    receipt["status"] = "pausing" if operation == "pause" else "resuming"
    save(path, receipt)
    for vm in receipt["vms"]:
        current = state(vm)
        if operation == "pause" and current != "PowerState/deallocated":
            lifecycle.az("vm", "deallocate", "--ids", vm["id"], "--no-wait")
        elif operation == "resume" and vm["wasRunning"] and current != "PowerState/running":
            lifecycle.az("vm", "start", "--ids", vm["id"], "--no-wait")
        expected = "PowerState/deallocated" if operation == "pause" else "PowerState/running"
        if operation == "pause" or vm["wasRunning"]:
            wait_state(vm, expected)
    receipt["status"] = "paused" if operation == "pause" else "resumed"
    save(path, receipt)
    print("VM power state verified. Networking, disks and evidence remain billable; no software activation or live health claimed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("pause", "resume"))
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args()
    try:
        operate(args.operation, lifecycle.load_manifest(args.manifest))
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
