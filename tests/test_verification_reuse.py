import copy
from datetime import datetime, timedelta, timezone
import json
import site_command

import pytest

import lifecycle
import site_activation
import verification_reuse as reuse


def test_quiesce_rejects_unexpected_running_workloads_before_stopping_anything(monkeypatch):
    calls = []
    def command(*args):
        calls.append(args)
        if args[0] == "systemctl":
            return "LoadState=loaded\nActiveState=active"
        return "target-hmi\nunrelated-container"
    monkeypatch.setattr(reuse, "command", command)
    with pytest.raises(RuntimeError, match="Unexpected running"):
        reuse.quiesce({"role": "hmi"})
    assert not any("stop" in call for call in calls)


@pytest.mark.parametrize("role,names", [
    ("hmi", {"target-hmi", "target-audit"}),
    ("gateway", {"target-collector", "target-relay"}),
])
def test_quiesce_stops_only_named_role_services_and_retains_configuration(monkeypatch, role, names):
    running = set(names)
    stopped = set()
    calls = []
    def command(*args):
        calls.append(args)
        if args[:2] == ("systemctl", "show"):
            return "LoadState=loaded\nActiveState=" + ("inactive" if args[-1] in stopped else "active")
        if args[:2] == ("systemctl", "stop"):
            stopped.add(args[-1])
        elif args[:2] == ("docker", "ps"):
            return "\n".join(sorted(running))
        elif args[:2] == ("docker", "stop"):
            assert set(args[4:]) == names
            running.clear()
        return ""
    monkeypatch.setattr(reuse, "command", command)
    reuse.quiesce({"role": role})
    assert not running
    assert "target-bootstrap" in stopped
    assert not any(word in {"rm", "delete", "disable", "enable", "start"} for call in calls for word in call)


def test_request_validation_precedes_all_maintenance(monkeypatch):
    monkeypatch.setattr(reuse, "quiesce", lambda *args: pytest.fail("No maintenance for invalid request"))
    with pytest.raises(ValueError, match="request ID"):
        reuse.guest("invalid;value", True)


def test_guest_preserves_installed_verifier_guard_and_never_activates(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(reuse.Path, "read_text", lambda *args: '{"role":"hmi"}')
    monkeypatch.setattr(reuse, "quiesce", lambda config: calls.append("quiesce"))
    def main(operation):
        calls.append(operation)
        print(json.dumps({"role": "hmi", "operation": operation, "payloadSha256": "a"*64,
                          "privateValueReadVerified": True}))
    monkeypatch.setattr(site_command, "main", main)
    reuse.guest("b"*32, True)
    assert calls == ["quiesce", "verify-secret"]
    result = json.loads(capsys.readouterr().out)
    assert result["verificationRequest"] == "b"*32
    assert result["maintenanceApproved"] is True


@pytest.fixture
def existing(monkeypatch):
    manifest = {"location": "westus3", "hmiSecretUri": "https://kv-test.vault.azure.net/secrets/hmi/" + "c"*32}
    prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
    value = {
        "id": prefix + "/providers/Microsoft.Compute/virtualMachines/vm-tgt-hmi/runCommands/target-verify-secret-old-ref",
        "location": "westus3", "source": {"script": "set -eu\ncloud-init status --wait >/dev/null\npython3 /opt/target/site_command.py verify-secret"},
        "parameters": [{"name": "TARGET_SECRET_URI", "value": manifest["hmiSecretUri"]},
                       {"name": "TARGET_PAYLOAD_SHA256", "value": "a"*64}],
        "asyncExecution": False, "treatFailureAsDeploymentFailure": True, "timeoutInSeconds": 2400,
        "instanceView": {"executionState": "Pending", "output": "", "error": "", "exitCode": 0},
    }
    monkeypatch.setattr(site_activation, "intended_vm", lambda *args: "test-principal")
    calls = []
    def az(*args):
        calls.append(args)
        return copy.deepcopy(value)
    monkeypatch.setattr(lifecycle, "az", az)
    return manifest, value, calls


def test_existing_verifier_archival_is_read_only_and_does_not_infer_success(existing):
    manifest, value, calls = existing
    value["location"] = "WestUS3"
    result = reuse.inspect_existing(manifest, "hmi", "old-ref", "a"*64)
    assert result["configuration"]["id"] == value["id"]
    assert result["priorInstanceView"]["executionState"] == "Pending"
    assert all(call[:3] == ("vm", "run-command", "show") for call in calls)
    assert "privateValueReadVerified" not in result


@pytest.mark.parametrize("mismatch", ["source", "scope", "hash", "credential", "evidence"])
def test_changed_configuration_or_unarchived_execution_evidence_prevents_reuse(existing, mismatch):
    manifest, value, _ = existing
    if mismatch == "source":
        value["source"]["script"] += "\necho changed"
    elif mismatch == "scope":
        value["parameters"][0]["value"] += "different-version"
    elif mismatch == "hash":
        value["parameters"][1]["value"] = "b"*64
    elif mismatch == "credential":
        value["protectedParameters"] = [{"name": "unexpected", "value": "test-only"}]
    else:
        value["instanceView"]["output"] = "Existing evidence must not be overwritten"
    with pytest.raises(ValueError):
        reuse.inspect_existing(manifest, "hmi", "old-ref", "a"*64)


def test_only_the_known_static_bootstrap_guard_error_can_be_preserved(existing):
    manifest, value, _ = existing
    error = "ValueError: Utility software must remain stopped until this generation's verification completes"
    value["instanceView"]["error"] = error
    assert reuse.inspect_existing(manifest, "hmi", "old-ref", "a"*64)["priorInstanceView"]["error"] == error
    value["instanceView"]["error"] = "unexpected sensitive output\n" + error
    with pytest.raises(ValueError, match="protected archival"):
        reuse.inspect_existing(manifest, "hmi", "old-ref", "a"*64)


@pytest.mark.parametrize("failure", [None, "pending", "stale", "request", "hash"])
def test_result_requires_fresh_completed_exact_nonce_and_fingerprint(failure):
    now = datetime.now(timezone.utc)
    body = {"role": "hmi", "operation": "verify-secret", "payloadSha256": "a"*64,
            "privateValueReadVerified": True, "verificationRequest": "b"*32, "maintenanceApproved": True}
    view = {"executionState": "Succeeded", "exitCode": 0,
            "startTime": (now-timedelta(seconds=2)).isoformat(),
            "endTime": (now-timedelta(seconds=1)).isoformat()}
    if failure == "pending":
        view["executionState"] = "Pending"
    elif failure == "stale":
        view["startTime"] = (now-timedelta(hours=2)).isoformat()
    elif failure == "request":
        body["verificationRequest"] = "c"*32
    elif failure == "hash":
        body["payloadSha256"] = "c"*64
    view["output"] = json.dumps(body)
    if failure:
        with pytest.raises(ValueError):
            reuse.verified_result({"instanceView": view}, "hmi", "a"*64, "b"*32, now-timedelta(minutes=1))
    else:
        assert reuse.verified_result({"instanceView": view}, "hmi", "a"*64, "b"*32, now-timedelta(minutes=1)) == body
