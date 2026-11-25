import copy
import hashlib
import json

import pytest

import hmi_command_history as history


@pytest.fixture
def history_case(tmp_path, monkeypatch):
    vm_id = (f"/subscriptions/{history.lifecycle.SUBSCRIPTION}/resourceGroups/{history.lifecycle.GROUPS[0]}"
             "/providers/Microsoft.Compute/virtualMachines/vm-tgt-hmi")
    vm = {"id": vm_id, "vmId": "original-generation", "identity": {"principalId": "original-principal"}}
    script = "reviewed-read-only-health-fixture"
    monkeypatch.setattr(history, "INSPECTION_SCRIPTS", {hashlib.sha256(script.encode()).hexdigest()})
    commands = {}
    for index in range(25):
        name = f"target-inspect-{10000 + index}-1" if index < 3 else f"protected-command-{index}"
        commands[name] = {"id": vm_id + "/runCommands/" + name, "name": name,
                          "provisioningState": "Succeeded", "source": {"script": script},
                          "parameters": [{"name": "TARGET_SECRET_URI", "value": ""},
                                         {"name": "TARGET_PAYLOAD_SHA256", "value": ""}],
                          "instanceView": {"executionState": "Succeeded", "exitCode": 0,
                                           "endTime": "2026-11-25T18:00:00Z",
                                           "output": json.dumps({"role": "hmi", "healthy": True,
                                                                 "verifiedHttps": True})}}
    deleted = []
    def az(*args):
        if args[:3] == ("vm", "run-command", "list"):
            return copy.deepcopy(list(commands.values()))
        if args[:3] == ("vm", "run-command", "show"):
            return copy.deepcopy(commands[args[args.index("--name") + 1]])
        if args[:2] == ("vm", "show"):
            return {**copy.deepcopy(vm), "resources": list(commands)}
        assert args[:2] == ("resource", "delete")
        for index in range(3):
            assert (tmp_path / f"target-inspect-{10000 + index}-1.json").is_file()
        identifier = args[args.index("--ids") + 1]
        name = identifier.rsplit("/", 1)[1]
        assert name.startswith("target-inspect-")
        del commands[name]
        deleted.append(identifier)
    monkeypatch.setattr(history.lifecycle, "az", az)
    monkeypatch.setattr(history.hmi_vpn_access, "normalized", lambda value: value)
    return vm, commands, deleted, tmp_path


def test_archives_all_selected_read_only_receipts_before_exact_cleanup(history_case):
    vm, commands, deleted, directory = history_case
    result = history.reserve(vm, directory)
    assert result["releasedSlots"] == 3 and len(commands) == 22
    assert {item["id"] for item in result["archived"]} == set(deleted)
    assert json.loads((directory / "receipt.json").read_text()) == result


@pytest.mark.parametrize("change", ["unknown-source", "running", "foreign-id", "protected", "parameters",
                                  "failed", "wrong-role", "wrong-generation", "changed-command"])
def test_cannot_prune_unverified_foreign_or_changed_history(history_case, monkeypatch, change):
    vm, commands, deleted, directory = history_case
    item = commands["target-inspect-10000-1"]
    if change == "unknown-source":
        item["source"]["script"] = "unreviewed"
    elif change == "running":
        item["instanceView"]["executionState"] = "Running"
    elif change == "foreign-id":
        item["id"] = item["id"].replace("vm-tgt-hmi", "vm-tgt-plant")
    elif change == "protected":
        item["protectedParameters"] = [{"name": "secret", "value": "fixture"}]
    elif change == "parameters":
        item["parameters"][0]["value"] = "not-empty"
    elif change == "failed":
        item["instanceView"]["exitCode"] = 1
    elif change == "wrong-role":
        item["instanceView"]["output"] = '{"role":"plant","healthy":true,"verifiedHttps":true}'
    elif change == "wrong-generation":
        monkeypatch.setattr(history.hmi_vpn_access, "normalized",
                            lambda value: {**value, "vmId": "different-generation"})
    else:
        original_read = history.read
        reads = 0
        def read(name):
            nonlocal reads
            reads += 1
            result = original_read(name)
            if reads > 3:
                result["instanceView"]["output"] += " "
            return result
        monkeypatch.setattr(history, "read", read)
    with pytest.raises((ValueError, RuntimeError)):
        history.reserve(vm, directory)
    assert deleted == []


def test_sufficient_capacity_never_deletes_history(history_case):
    vm, commands, deleted, directory = history_case
    commands.pop("protected-command-24")
    commands.pop("protected-command-23")
    commands.pop("protected-command-22")
    assert history.reserve(vm, directory) == {"archived": [], "releasedSlots": 0}
    assert deleted == []
