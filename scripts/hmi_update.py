"""Owner-approved original-generation HMI image replacement, without full finalization."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import environment
import hmi_vpn_access
import hmi_command_history
import lifecycle
import runner
from post_deploy import checked_site


def approval():
    environment.authorize_github()
    sha = os.environ["GITHUB_WORKFLOW_SHA"]
    if os.environ.get("TARGET_HMI_UPDATE_APPROVAL") != f"REPLACE vm-tgt-hmi WEB UI {sha}":
        raise ValueError("Exact source-bound HMI interruption and pinned-image rollback approval required")
    for key in ("TARGET_FINALIZE_PROVISION_REFERENCE", "TARGET_RESUME_FOUNDATION_REFERENCE"):
        if not re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*", os.environ.get(key, "")):
            raise ValueError("HMI update requires both explicit original provision and foundation references")
    return sha


def test_image(image="target-runtime:build"):
    # Isolated fixture account only; no Target credentials, listeners or PLC connection.
    code = """
import hashlib, json, os
os.environ.update(HMI_SESSION_KEY='isolated-image-test-not-a-deployment-secret',
 HMI_USERS='{"fixture": "not-a-real-password-hash"}', HMI_AUDIT_DB='/tmp/image-audit.db')
from pathlib import Path
from target.hmi import app
client=app.test_client()
assert client.get('/', base_url='http://fixture.local').status_code == 403
page=client.get('/', base_url='https://fixture.local')
assert page.status_code == 200 and 'id="tank-level-signal"' in page.get_data(as_text=True)
assert client.get('/values', base_url='https://fixture.local').status_code == 401
assert client.get('/audit', base_url='https://fixture.local').status_code == 403
print(json.dumps({name:hashlib.sha256(Path('/app/target/'+name).read_bytes()).hexdigest()
 for name in ('hmi.py','templates/hmi.html')}))
"""
    output = lifecycle.run(["docker", "run", "--rm", "--network", "none", "--read-only",
                            "--tmpfs", "/tmp:rw,noexec,nosuid", "--cap-drop", "ALL",
                            "--security-opt", "no-new-privileges", "--entrypoint", "python",
                            image, "-c", code])
    observed = json.loads(output)
    expected = {name: hashlib.sha256((lifecycle.ROOT / "site" / "target" / name).read_bytes()).hexdigest()
                for name in ("hmi.py", "templates/hmi.html")}
    if observed != expected:
        raise ValueError("Archive HMI application/template differs from the reviewed tested source")
    return expected


def original_config():
    properties = lifecycle.az("deployment", "sub", "show", "--name", "smwtarget-phase1")["properties"]
    encoded = properties["parameters"]["linuxCustomData"]["value"]["hmi"]
    document = json.loads(base64.b64decode(encoded, validate=True).decode().split("\n", 1)[1])
    values = [item["content"] for item in document["write_files"] if item["path"] == "/opt/target/config.json"]
    if len(values) != 1:
        raise ValueError("Original HMI declarative configuration is missing")
    return json.loads(values[0])


def snapshot():
    return {
        "vms": {vm["name"]: hmi_vpn_access.normalized(vm)
                for vm in lifecycle.az("vm", "list", "--resource-group", lifecycle.GROUPS[0])},
        "network": hmi_vpn_access.snapshot(),
    }


def guest_readback(name):
    result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                          "--vm-name", "vm-tgt-hmi", "--name", name, "--expand", "instanceView")
    view = result.get("instanceView") or {}
    report = json.loads(view.get("output", "null"))
    if not isinstance(report, dict):
        raise ValueError("HMI command did not return a structured guest receipt")
    allowed = ("status", "changed", "targetImage", "previousImage", "verifiedHttps", "settingsPreserved",
               "auditContainerPreserved", "rollbackImageRetained", "bootHookInstalled",
               "humanLoginVerified", "humanControlVerified", "rollbackVerified", "originalServiceNotReplaced")
    return view, {key: report[key] for key in allowed if key in report}


def update(manifest_path, archive, archive_sha):
    source_sha = approval()
    environment.github_inputs("update-hmi", manifest_path, Path(".local/hmi-update-context.json"))
    effective = checked_site(lifecycle.load_manifest(manifest_path))
    config = original_config()
    if config.get("role") != "hmi" or config["runtimeImage"] != effective["runtimeImage"]:
        raise ValueError("HMI update cannot adopt a different original role/image")
    before = snapshot()
    hmi = before["vms"]["vm-tgt-hmi"]
    receipt_path = Path(".local/hmi-update-receipt.json")
    receipt = {"operation": "update-hmi", "sourceSha": source_sha, "status": "Preparing",
               "vmId": hmi["vmId"], "principalId": hmi["identity"]["principalId"],
               "previousImage": config["runtimeImage"], "humanLoginVerified": False,
               "humanControlVerified": False}
    environment.write_json(receipt_path, receipt)
    command_name = None
    try:
        runner.archive_hash(archive, archive_sha)
        lifecycle.run(["docker", "image", "load", "--input", str(archive)], capture=False)
        code = test_image()
        receipt["commandHistory"] = hmi_command_history.reserve(hmi)
        environment.write_json(receipt_path, receipt)
        from images import publish_hmi_runtime
        target = publish_hmi_runtime(config["registry"], source_sha)
        helper = (lifecycle.ROOT / "scripts" / "hmi_update_guest.py").read_text().encode()
        foundation = lifecycle.outputs()["foundation"]
        spec = {"expectedConfig": config, "vmId": hmi["vmId"], "vmResourceId": hmi["id"],
                "targetScope": {key: lifecycle.CONFIG[key] for key in ("tenantId", "subscriptionId", "resourceGroups")},
                "previousImage": config["runtimeImage"], "targetImage": target,
                "sourceSha": source_sha, "runReference": runner.reference(),
                "helperSha256": hashlib.sha256(helper).hexdigest(), "templateSha256": code["templates/hmi.html"],
                "registryDataEndpoints": foundation["registryDataEndpoints"]}
        receipt.update(targetImage=target, status="Applying")
        environment.write_json(receipt_path, receipt)
        command_name = f"target-update-hmi-{runner.reference()}"
        runner.deploy_template("hmi-update.bicep", f"hmi-update-{runner.reference()}", {
            "location": effective["location"], "runReference": runner.reference(),
            "specBase64": base64.b64encode(json.dumps(spec).encode()).decode(),
        }, resource_group=lifecycle.GROUPS[0])
        view, report = guest_readback(command_name)
        if (view.get("executionState") != "Succeeded" or view.get("exitCode") != 0
                or not isinstance(report, dict) or report.get("status") != "Succeeded"
                or report.get("targetImage") != target or report.get("previousImage") != config["runtimeImage"]
                or report.get("verifiedHttps") is not True or report.get("rollbackImageRetained") is not True
                or report.get("settingsPreserved") is not True or report.get("auditContainerPreserved") is not True
                or report.get("bootHookInstalled") is not True):
            raise RuntimeError("HMI replacement did not return complete verified evidence")
        receipt.update(status="Succeeded", guest=report)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        receipt.update(status="Failed", failureType=type(error).__name__,
                       rollbackAcceptance="Unverified")
        if command_name is not None:
            try:
                view, report = guest_readback(command_name)
                receipt["guest"] = report
                if (view.get("executionState") == "Failed" and view.get("exitCode") not in (None, 0)
                        and report.get("status") == "Failed"
                        and report.get("targetImage") == receipt["targetImage"]
                        and report.get("previousImage") == receipt["previousImage"]):
                    if report.get("rollbackVerified") is True:
                        receipt["rollbackAcceptance"] = "Previous pinned service restored and HTTPS verified"
                    elif report.get("originalServiceNotReplaced") is True:
                        receipt["rollbackAcceptance"] = "Guest verified original service was not replaced"
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as readback_error:
                receipt["rollbackReadbackFailureType"] = type(readback_error).__name__
        raise
    finally:
        try:
            after = snapshot()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as snapshot_error:
            receipt.update(status="Failed", originalVmsAndNetworkUnchanged=None,
                           scopeReadbackFailureType=type(snapshot_error).__name__)
            environment.write_json(receipt_path, receipt)
            raise
        unchanged = after == before
        receipt["originalVmsAndNetworkUnchanged"] = unchanged
        if not unchanged:
            receipt.update(status="Failed", failureReason="Original VM generation/identity or network drift")
        environment.write_json(receipt_path, receipt)
        if not unchanged:
            raise RuntimeError("Original VM generation/identity or network changed during the bounded HMI update")
    print(json.dumps(receipt))
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--test-image", action="store_true")
    parser.add_argument("--image", default="target-runtime:build")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--archive-sha256")
    args = parser.parse_args()
    if args.check:
        approval()
    elif args.test_image:
        test_image(args.image)
    elif args.manifest and args.archive and args.archive_sha256:
        update(args.manifest, args.archive, args.archive_sha256)
    else:
        parser.error("Explicit check, isolated image test, or immutable approved archive inputs required")
