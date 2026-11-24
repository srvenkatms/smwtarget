"""Read existing native endpoint protection; never installs, enables or generates threats."""
import argparse
import json
import hashlib
from pathlib import Path
import re
import shutil
import subprocess


def protection_value(health, legacy, current):
    values = []
    if legacy in health:
        values.append(health[legacy])
    if current in health:
        field = health[current]
        if not isinstance(field, dict) or "value" not in field:
            raise ValueError("Unsupported native protection field structure; value withheld")
        values.append(field["value"])
    if not values or any(type(value) is not bool for value in values) or len(set(values)) != 1:
        raise ValueError("Native protection field missing, nonboolean or contradictory; values withheld")
    return values[0]


def guest(config, *, schema_only=False):
    try:
        result = subprocess.run(["mdatp", "health", "--output", "json"],
                                capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return {"role": config["role"], "healthy": False, "failure": "mdatp-not-installed",
                "nativeSecurityEventIngestionVerified": False}
    if result.returncode:
        raise RuntimeError(f"Native MDE health command failed ({result.returncode}); output withheld")
    health = json.loads(result.stdout)
    if schema_only:
        executable = shutil.which("mdatp")
        if executable is None:
            raise RuntimeError("Native health executable disappeared during the diagnostic")
        path = Path(executable).resolve()
        return {"role": config["role"], "executable": str(path),
                "executableSha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "reportedHealthy": health.get("healthy") is True, "reportedLicensed": health.get("licensed") is True,
                "fieldTypes": {key: type(value).__name__ for key, value in health.items()
                               if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key)},
                "protectionFields": {key: {
                    "fieldTypes": {name: type(value).__name__ for name, value in health[key].items()
                                   if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name)},
                    "booleanValues": {name: value for name, value in health[key].items() if type(value) is bool},
                    "recognizedStatus": health[key].get("value") if health[key].get("value") in
                        ("up_to_date", "out_of_date", "updating", "disabled", "unknown") else None}
                    for key in ("realTimeProtectionEnabled", "passiveModeEnabled", "definitionsStatus")
                    if isinstance(health.get(key), dict)},
                "nativeSecurityEventIngestionVerified": False}
    passive = protection_value(health, "passive_mode_enabled", "passiveModeEnabled")
    realtime = protection_value(health, "real_time_protection_enabled", "realTimeProtectionEnabled")
    definitions = health.get("definitions_status")
    if definitions is None and isinstance(health.get("definitionsStatus"), dict):
        definitions = health["definitionsStatus"].get("value")
    report = {"licensed": health.get("licensed"), "passive_mode_enabled": passive,
              "real_time_protection_enabled": realtime,
              "definitions_status": definitions if definitions in ("up_to_date", "out_of_date", "updating", "disabled") else None,
              "app_version": health.get("app_version", health.get("appVersion")),
              "sensorHealthy": health.get("healthy") is True and health.get("licensed") is True}
    report["role"] = config["role"]
    report["healthy"] = (health.get("healthy") is True and health.get("licensed") is True
                         and realtime is True and passive is False)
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
    parser.add_argument("--schema-only", action="store_true")
    parser.add_argument("--manifest")
    args = parser.parse_args()
    if args.guest:
        print(json.dumps(guest(json.loads(Path("/opt/target/config.json").read_text()), schema_only=args.schema_only)))
    elif args.manifest:
        import lifecycle
        from post_deploy import checked_site
        inspect(checked_site(lifecycle.load_manifest(args.manifest)))
    else:
        parser.error("--guest or --manifest is required")
