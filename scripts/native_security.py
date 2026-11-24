"""Read existing native endpoint protection; never installs, enables or generates threats."""
import argparse
import json
from pathlib import Path
import subprocess


def guest(config):
    try:
        result = subprocess.run(["mdatp", "health", "--output", "json"],
                                capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return {"role": config["role"], "healthy": False, "failure": "mdatp-not-installed",
                "nativeSecurityEventIngestionVerified": False}
    if result.returncode:
        raise RuntimeError(f"Native MDE health command failed ({result.returncode}); output withheld")
    health = json.loads(result.stdout)
    report = {key: health.get(key) for key in ("healthy", "licensed", "passive_mode_enabled",
                                             "real_time_protection_enabled", "definitions_status", "app_version")}
    report["role"] = config["role"]
    report["healthy"] = (health.get("healthy") is True and health.get("licensed") is True
                         and health.get("real_time_protection_enabled") is True
                         and health.get("passive_mode_enabled") is False)
    report["nativeSecurityEventIngestionVerified"] = False
    return report


def inspect(manifest):
    import environment
    import lifecycle
    import runner
    import site_activation
    lifecycle.gates(manifest)
    lifecycle.context()
    reports = {}
    reference = runner.reference()
    for role in ("plant", "hmi", "operator", "edge"):
        site_activation.intended_vm(manifest, role)
        name = site_activation.VM_NAMES[role]
        runner.deploy_template("site-command.bicep", f"native-health-{role}-{reference}", {
            "location": manifest["location"], "vmName": name,
            "operation": "native-health", "runReference": reference,
        }, resource_group=lifecycle.GROUPS[0])
        command = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                              "--vm-name", name, "--name", f"target-native-health-{reference}", "--expand", "instanceView")
        view = command.get("instanceView") or {}
        if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
            reports[role] = {"healthy": False, "failure": "guest-native-health-command-failed"}
        else:
            report = json.loads(view.get("output", "null"))
            if (not isinstance(report, dict) or report.get("role") != ("gateway" if role == "edge" else role)
                    or type(report.get("healthy")) is not bool
                    or report.get("nativeSecurityEventIngestionVerified") is not False):
                raise ValueError("Unexpected native-health output or unsupported ingestion claim")
            reports[role] = report
        print(json.dumps({"actualNativeEndpointHealth": {role: reports[role]}}), flush=True)
    environment.write_json(Path(".local/native-health-receipt.json"), reports)
    if any(report["healthy"] is not True for report in reports.values()):
        raise RuntimeError("One or more actual native endpoint health/protection checks failed; see nonsecret receipt")
    return reports


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest", action="store_true")
    parser.add_argument("--manifest")
    args = parser.parse_args()
    if args.guest:
        print(json.dumps(guest(json.loads(Path("/opt/target/config.json").read_text()))))
    elif args.manifest:
        import lifecycle
        from post_deploy import checked_site
        inspect(checked_site(lifecycle.load_manifest(args.manifest)))
    else:
        parser.error("--guest or --manifest is required")
