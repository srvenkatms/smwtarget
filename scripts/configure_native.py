"""Declare active protection for already-licensed owned Linux Defender endpoints."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import time

POLICY = Path("/etc/opt/microsoft/mdatp/managed/mdatp_managed.json")
CONTENT = b'{"antivirusEngine":{"enforcementLevel":"real_time"}}\n'


def native_health():
    result = subprocess.run(["mdatp", "health", "--output", "json"],
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError("Existing Defender health could not be read; output withheld")
    return json.loads(result.stdout)


def apply(config, normalizer):
    if config["role"] not in ("plant", "hmi", "gateway"):
        raise ValueError("Active Linux protection is limited to the three owned utility hosts")
    os_release = platform.freedesktop_os_release()
    if os_release.get("ID") != "ubuntu" or os_release.get("VERSION_ID") != "24.04":
        raise ValueError("Unexpected Linux OS; no policy written")
    current = native_health()
    if (current.get("healthy") is not True or current.get("licensed") is not True
            or current.get("realTimeProtectionAvailable", current.get("real_time_protection_available")) is not True
            or current.get("conflictingApplications", current.get("conflicting_applications")) != []):
        raise ValueError("Existing licensing, native health, real-time support or absence of conflicting protection not proven")
    if POLICY.is_symlink() or POLICY.parent.is_symlink():
        raise ValueError("Unexpected managed-policy link; preserving it unchanged")
    if POLICY.exists() and json.loads(POLICY.read_text()) != json.loads(CONTENT):
        raise ValueError("An existing different managed Defender policy must not be overwritten")
    changed = not POLICY.exists()
    POLICY.parent.mkdir(parents=True, exist_ok=True)
    if changed:
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=POLICY.parent, prefix=".smwtarget-mdatp-", delete=False) as file:
                temporary = Path(file.name)
                file.write(CONTENT)
                file.flush()
                os.fsync(file.fileno())
            temporary.chmod(0o644)
            os.link(temporary, POLICY)
        finally:
            if temporary is not None:
                temporary.unlink()
    for attempt in range(49):
        health = normalizer(config)
        if health["healthy"] is True:
            return {**health, "operation": "configure-native", "changed": changed,
                    "declaredPolicySha256": hashlib.sha256(CONTENT).hexdigest(),
                    "policySha256": hashlib.sha256(POLICY.read_bytes()).hexdigest(),
                    "policyConfiguration": json.loads(POLICY.read_bytes())}
        if attempt < 48:
            time.sleep(5)
    raise RuntimeError("Declared Defender policy was preserved, but actual active protection was not verified within four minutes")


def inspect(manifest):
    import environment
    import lifecycle
    import runner
    import site_activation
    lifecycle.gates(manifest)
    lifecycle.context()
    reference = runner.reference()
    reports = {}
    for role in ("plant", "hmi", "edge"):
        reports[role] = {"operation": "configure-native", "verificationCompleted": False}
        environment.write_json(Path(".local/native-policy-receipt.json"), reports)
        site_activation.intended_vm(manifest, role)
        name = site_activation.VM_NAMES[role]
        runner.deploy_template("site-command.bicep", f"native-policy-{role}-{reference}", {
            "location": manifest["location"], "vmName": name, "operation": "configure-native",
            "runReference": reference,
        }, resource_group=lifecycle.GROUPS[0])
        result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
            "--vm-name", name, "--name", f"target-configure-native-{reference}", "--expand", "instanceView")
        view = result.get("instanceView") or {}
        if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
            raise RuntimeError(f"Actual {role} active Defender protection was not verified")
        report = json.loads(view.get("output", "null"))
        if (not isinstance(report, dict) or report.get("role") != ("gateway" if role == "edge" else role)
                or report.get("operation") != "configure-native" or report.get("healthy") is not True
                or report.get("declaredPolicySha256") != hashlib.sha256(CONTENT).hexdigest()
                or not re.fullmatch(r"[0-9a-f]{64}", str(report.get("policySha256", "")))
                or report.get("policyConfiguration") != json.loads(CONTENT)
                or report.get("nativeSecurityEventIngestionVerified") is not False):
            raise ValueError("Unexpected active-protection result")
        reports[role] = {**report, "verificationCompleted": True}
        environment.write_json(Path(".local/native-policy-receipt.json"), reports)
        print(json.dumps({"actualNativeProtection": {role: report}}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--health-source")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--github-inputs", action="store_true")
    args = parser.parse_args()
    if args.health_source:
        namespace = {"__name__": "declared_native_health"}
        source = base64.b64decode(args.health_source, validate=True)
        exec(compile(source, "declared-native-health", "exec"), namespace)
        config = json.loads(Path("/opt/target/config.json").read_text())
        print(json.dumps(apply(config, namespace["guest"])))
    elif args.manifest:
        import environment
        import lifecycle
        from post_deploy import checked_site
        if args.github_inputs:
            environment.github_inputs("finalize", args.manifest, Path(".local/native-policy-context.json"))
        inspect(checked_site(lifecycle.load_manifest(args.manifest)))
    else:
        parser.error("--health-source or --manifest required")
