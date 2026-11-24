"""Bounded simulator and PLC loss, with independent restoration and no PLC writes."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import time

PROBE = """
import json
from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException
available = False
try:
    with ModbusTcpClient("127.0.0.1", port=502, timeout=3, retries=0) as client:
        if client.connect():
            response = client.read_holding_registers(0, count=22, slave=1)
            available = not response.isError() and len(response.registers) == 22
except (OSError, ModbusException):
    available = False
print(json.dumps({"available": available}))
"""


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"Fixed plant fault command failed: {args[0]} (exit {result.returncode}); output withheld")
    return result.stdout.strip()


def available():
    return json.loads(command("docker", "exec", "--user", "10001:10001", "target-boundary",
                              "python", "-c", PROBE))["available"] is True


def restore(name, unit):
    command("docker", "start", name)
    state = json.loads(command("docker", "inspect", "--format", "{{json .State.Running}}", name))
    if state is not True:
        raise RuntimeError("Plant component is not running; independent recovery timer remains armed")
    for _ in range(60):
        if available():
            command("systemctl", "stop", unit + ".timer")
            return
        time.sleep(2)
    raise RuntimeError("Actual boundary reads did not recover; independent recovery timer remains armed")


def guest(config, reference):
    if (config["role"] != "plant" or not isinstance(reference, str)
            or not re.fullmatch(r"[1-9][0-9]{0,17}-[1-9][0-9]{0,17}", reference)):
        raise ValueError("Only the exact owned plant and immutable run reference may perform this check")
    for name in ("target-plant", "target-openplc", "target-boundary"):
        state = json.loads(command("docker", "inspect", "--format",
            '{"image":{{json .Config.Image}},"running":{{json .State.Running}}}', name))
        expected = config["openplcImage"] if name == "target-openplc" else config["runtimeImage"]
        if state["image"] != expected or state["running"] is not True:
            raise ValueError("Plant fault acceptance requires the running, pinned original components")
    if not available():
        raise RuntimeError("Real FC3 reads must work before injecting a fault")
    reports = {}
    for kind, name in (("sensor", "target-plant"), ("plc", "target-openplc")):
        unit = f"target-restore-{kind}-{reference}"
        command("systemd-run", "--quiet", "--collect", f"--unit={unit}", "--on-active=3m",
                "--timer-property=AccuracySec=1s", "/usr/bin/docker", "start", name)
        try:
            command("docker", "stop", "--time", "10", name)
            started = time.monotonic()
            time.sleep(8)
            elapsed = time.monotonic() - started
            if elapsed < 8:
                raise RuntimeError("Actual component-loss observation ended early")
            if kind == "sensor" and time.time() - Path("/var/lib/target/sensors/inputs.bin").stat().st_mtime <= 5:
                raise RuntimeError("Sensor frame did not become genuinely stale")
            if available():
                raise RuntimeError("Unavailable/stale equipment was exposed as a healthy FC3 snapshot")
            reports[kind] = {"unavailableSnapshotRejected": True, "actualStoppedSeconds": elapsed}
        finally:
            restore(name, unit)
        for _ in range(60):
            if available():
                reports[kind]["actualReadRecovered"] = True
                break
            time.sleep(2)
        else:
            raise RuntimeError("Plant component restarted but actual boundary reads did not recover")
    return {"role": "plant", "operation": "accept-plant-loss", "components": reports,
            "plcWritesSent": False, "humanControlVerified": False}


def inspect(manifest):
    import environment
    import lifecycle
    import runner
    import site_activation
    lifecycle.gates(manifest)
    lifecycle.context()
    site_activation.intended_vm(manifest, "plant")
    site_activation.intended_vm(manifest, "hmi")
    reference = runner.reference()
    runner.deploy_template("site-command.bicep", f"operator-idle-{reference}", {
        "location": manifest["location"], "vmName": "vm-tgt-hmi",
        "operation": "ensure-operator-idle", "runReference": reference,
    }, resource_group=lifecycle.GROUPS[0])
    idle = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
        "--vm-name", "vm-tgt-hmi", "--name", f"target-ensure-operator-idle-{reference}", "--expand", "instanceView")
    idle_view = idle.get("instanceView") or {}
    if (idle_view.get("executionState") != "Succeeded" or idle_view.get("exitCode") != 0
            or json.loads(idle_view.get("output", "null")) != {
                "role": "hmi", "noRecentOperatorLogin": True, "humanControlVerified": False}):
        raise RuntimeError("Operator idle state not proven; no plant fault injected")
    runner.deploy_template("site-command.bicep", f"plant-faults-{reference}", {
        "location": manifest["location"], "vmName": "vm-tgt-plant",
        "operation": "accept-plant-loss", "runReference": reference,
    }, resource_group=lifecycle.GROUPS[0])
    command_result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
        "--vm-name", "vm-tgt-plant", "--name", f"target-accept-plant-loss-{reference}", "--expand", "instanceView")
    view = command_result.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError("Actual simulator/PLC fault acceptance failed; inspect the fixed command and recovery timers")
    report = json.loads(view.get("output", "null"))
    if (not isinstance(report, dict) or report.get("role") != "plant"
            or report.get("operation") != "accept-plant-loss" or report.get("plcWritesSent") is not False
            or report.get("humanControlVerified") is not False
            or set(report.get("components", {})) != {"sensor", "plc"}
            or any(item.get("actualStoppedSeconds", 0) < 8
                   or item.get("unavailableSnapshotRejected") is not True
                   or item.get("actualReadRecovered") is not True for item in report["components"].values())):
        raise ValueError("Guest did not prove both actual plant faults and recovery")
    environment.write_json(Path(".local/plant-fault-receipt.json"), report)
    print(json.dumps({"actualPlantFaultAcceptance": report}), flush=True)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest", action="store_true")
    parser.add_argument("--reference")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--github-inputs", action="store_true")
    args = parser.parse_args()
    if args.guest:
        print(json.dumps(guest(json.loads(Path("/opt/target/config.json").read_text()), args.reference)))
    elif args.manifest:
        import environment
        import lifecycle
        from post_deploy import checked_site
        if args.github_inputs:
            environment.github_inputs("finalize", args.manifest, Path(".local/plant-fault-context.json"))
        inspect(checked_site(lifecycle.load_manifest(args.manifest)))
    else:
        parser.error("--guest or --manifest is required")
