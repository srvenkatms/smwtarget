"""Quota-safe verifier transport; utility activation remains a separate operation."""
import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys


def request_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value):
        raise ValueError("A fresh 32-character verification request ID is required")
    return value


def command(*args):
    result = subprocess.run(list(args), capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"Verification maintenance command failed: {args[0]}")
    return result.stdout.strip()


def service_state(name):
    value = command("systemctl", "show", "--property=LoadState,ActiveState", "--no-pager", name)
    return dict(line.split("=", 1) for line in value.splitlines() if "=" in line)


def quiesce(config):
    names = {
        "hmi": {"target-hmi", "target-audit"},
        "gateway": {"target-collector", "target-relay"},
    }.get(config.get("role"))
    if names is None:
        raise ValueError("Only HMI and edge utility services may be quiesced")
    bootstrap = service_state("target-bootstrap")
    if (bootstrap.get("LoadState") != "loaded"
            or bootstrap.get("ActiveState") not in ("active", "inactive")):
        raise RuntimeError("Utility bootstrap must be in a known stable state")
    running = set(command("docker", "ps", "--format", "{{.Names}}").splitlines())
    if running - names:
        raise RuntimeError("Unexpected running containers; no maintenance changes made")
    if config["role"] == "hmi":
        ui = service_state("target-hmi-ui")
        if ui.get("LoadState") == "loaded":
            if ui.get("ActiveState") not in ("active", "inactive"):
                raise RuntimeError("HMI UI must be in a known stable state")
            command("systemctl", "stop", "target-hmi-ui")
        elif ui != {"LoadState": "not-found", "ActiveState": "inactive"}:
            raise RuntimeError("Cannot establish the optional HMI UI service state")
    command("systemctl", "stop", "target-bootstrap")
    if running:
        command("docker", "stop", "--time", "20", *sorted(running))
    if (set(command("docker", "ps", "--format", "{{.Names}}").splitlines())
            or service_state("target-bootstrap") != {"LoadState": "loaded", "ActiveState": "inactive"}):
        raise RuntimeError("Utility services did not quiesce; private verification is not permitted")


def guest(reference, maintenance):
    reference = request_id(reference)
    config = json.loads(Path("/opt/target/config.json").read_text())
    if config.get("role") not in ("hmi", "gateway"):
        raise ValueError("Verifier reuse is restricted to the intended HMI and edge hosts")
    if maintenance:
        quiesce(config)
    sys.path.insert(0, "/opt/target")
    import site_command
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        site_command.main("verify-secret")
    result = json.loads(output.getvalue())
    if (set(result) != {"role", "operation", "payloadSha256", "privateValueReadVerified"}
            or result["role"] != config["role"] or result["operation"] != "verify-secret"
            or result["privateValueReadVerified"] is not True
            or not re.fullmatch(r"[a-f0-9]{64}", result["payloadSha256"])):
        raise RuntimeError("Existing verifier did not produce its exact hash-only contract")
    print(json.dumps({**result, "verificationRequest": reference,
                      "maintenanceApproved": maintenance}))


def inspect_existing(manifest, role, reference, digest, operation="verify-secret"):
    import lifecycle
    import site_activation
    if role not in ("hmi", "edge", "plant") or operation not in ("verify-secret", "activate"):
        raise ValueError("Only existing utility verifier/activation commands can be reused")
    if role == "plant" and operation != "activate":
        raise ValueError("Plant is never a private-secret verifier")
    if (not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", reference)
            or (role != "plant" and not re.fullmatch(r"[a-f0-9]{64}", digest))):
        raise ValueError("Exact existing command reference and payload fingerprint required")
    principal = site_activation.intended_vm(manifest, role)
    vm_name = site_activation.VM_NAMES[role]
    name = f"target-{operation}-{reference}"
    value = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                         "--vm-name", vm_name, "--name", name, "--expand", "instanceView")
    expected_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
                   f"/providers/Microsoft.Compute/virtualMachines/{vm_name}/runCommands/{name}")
    parameters = [
        {"name": "TARGET_SECRET_URI", "value": manifest[f"{role}SecretUri"] if role != "plant" else ""},
        {"name": "TARGET_PAYLOAD_SHA256", "value": digest if role != "plant" else ""},
    ]
    source = value.get("source") or {}
    wrapper = f"set -eu\ncloud-init status --wait >/dev/null\npython3 /opt/target/site_command.py {operation}"
    if (value.get("id", "").casefold() != expected_id.casefold()
            or value.get("location", "").casefold() != manifest["location"].casefold()
            or source.get("script") != wrapper
            or any(source.get(key) for key in ("scriptUri", "commandId", "scriptUriManagedIdentity"))
            or value.get("parameters") != parameters or value.get("protectedParameters")
            or value.get("runAsUser") or value.get("runAsPassword")
            or value.get("outputBlobUri") or value.get("errorBlobUri")
            or value.get("asyncExecution") is not False
            or value.get("treatFailureAsDeploymentFailure") is not True
            or value.get("timeoutInSeconds") != 2400):
        raise ValueError("Existing command configuration differs; no automatic adoption or overwrite")
    view = value.get("instanceView") or {}
    expected_output = {"role": "gateway" if role == "edge" else role, "operation": operation,
                       "payloadSha256": digest if role != "plant" else None,
                       "privateValueReadVerified": role != "plant"}
    output = view.get("output")
    if output:
        try:
            preserved = json.loads(output)
        except json.JSONDecodeError as error:
            raise ValueError("Existing output needs separate protected archival before reuse") from error
        if preserved != expected_output:
            raise ValueError("Existing output needs separate protected archival before reuse")
    error = view.get("error")
    if error:
        allowed_lines = {
            "Traceback (most recent call last):",
            "main(sys.argv[1])",
            'raise ValueError("Utility software must remain stopped until this generation\'s verification completes")',
            "ValueError: Utility software must remain stopped until this generation's verification completes",
        }
        lines = error.strip().splitlines()
        if (len(error) > 2048 or not lines
                or lines[-1].strip() != "ValueError: Utility software must remain stopped until this generation's verification completes"
                or any(line.strip() not in allowed_lines and not re.fullmatch(
                    r'File "/opt/target/site_command\.py", line \d+, in (?:<module>|main)', line.strip())
                       for line in lines)):
            raise ValueError("Existing execution evidence needs separate protected archival before reuse")
    config = {"id": value["id"], "location": value["location"], "source": source,
              "parameters": parameters, "asyncExecution": False,
              "treatFailureAsDeploymentFailure": True, "timeoutInSeconds": 2400}
    encoded = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    return {"role": role, "operation": operation, "principalId": principal,
            "configuration": config, "configurationSha256": hashlib.sha256(encoded).hexdigest(),
            "priorProvisioningState": value.get("provisioningState"), "priorInstanceView": view,
            "archivedAt": datetime.now(timezone.utc).isoformat()}


def verified_result(value, role, digest, reference, not_before):
    reference = request_id(reference)
    view = value.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise ValueError("Only successful completed private verification is accepted")
    start = datetime.fromisoformat(view.get("startTime") or "")
    end = datetime.fromisoformat(view.get("endTime") or "")
    if (start.utcoffset() is None or end.utcoffset() is None
            or not not_before <= start <= end <= datetime.now(timezone.utc)):
        raise ValueError("Verifier result is stale, incomplete or outside this execution window")
    expected = {"role": "gateway" if role == "edge" else role, "operation": "verify-secret",
                "payloadSha256": digest, "privateValueReadVerified": True,
                "verificationRequest": reference, "maintenanceApproved": True}
    if json.loads(view.get("output") or "") != expected:
        raise ValueError("Verifier result differs from the exact request, identity role or preserved hash")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", required=True)
    parser.add_argument("--quiesce", action="store_true")
    args = parser.parse_args()
    guest(args.request, args.quiesce)
