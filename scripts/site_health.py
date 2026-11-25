"""Read-only guest service probes; never starts software or sends PLC writes."""
import argparse
import base64
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import ssl
import subprocess
from urllib.request import urlopen

ROOT = Path("/opt/target")
DATA = Path("/var/lib/target")
CONTAINERS = {
    "plant": ("target-plant", "target-openplc", "target-boundary"),
    "hmi": ("target-hmi", "target-audit"),
    "gateway": ("target-collector", "target-relay"),
}
MODBUS_PROBE = """
import json
from pymodbus.client import ModbusTcpClient
from target.registers import READ_START, READ_COUNT, from_block
with ModbusTcpClient("127.0.0.1", port=502, timeout=5) as client:
    response = client.read_holding_registers(READ_START, count=READ_COUNT, slave=1)
    if response.isError():
        raise RuntimeError("Read-only plant boundary returned a fault")
    print(json.dumps(from_block(response.registers)))
"""
LISTENER_PROBE = """
import json
from pathlib import Path
status = dict(line.split(":", 1) for line in Path("/proc/1/status").read_text().splitlines() if ":" in line)
if (any(status[key].split() != ["10001"] * 4 for key in ("Uid", "Gid"))
        or any(int(status[key].strip(), 16) != 1024
               for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
        or status["NoNewPrivs"].strip() != "1"):
    raise RuntimeError("Actual listener identity or capability confinement differs")
print(json.dumps({"uid": 10001, "gid": 10001, "onlyCapability": "NET_BIND_SERVICE", "noNewPrivileges": True}))
"""


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"Read-only health probe failed: {' '.join(args[:5])} (exit {result.returncode})")
    return result.stdout.strip()


def bootstrap_diagnostics():
    properties = command("systemctl", "show",
                         "--property=SubState,MainPID,NRestarts,ExecMainStatus,ExecMainStartTimestamp,ActiveEnterTimestamp",
                         "--no-pager", "target-bootstrap")
    journal = command("journalctl", "--unit=target-bootstrap", "--lines=60", "--no-pager", "--output=cat")
    # Never emit journal text: extract only fixed error classifications and code locations.
    frames = [{"line": int(line), "function": function} for line, function in re.findall(
        r'File "/opt/target/bootstrap\.py", line ([0-9]+), in ([a-z_]+)', journal)]
    failure_types = sorted(set(re.findall(
        r"(?m)^(RuntimeError|TimeoutError|ConnectionError|urllib\.error\.HTTPError|urllib\.error\.URLError|"
        r"ssl\.SSLError|json\.decoder\.JSONDecodeError):", journal)))
    categories = [phrase for phrase in ("unauthorized", "denied", "timeout", "timed out",
                                        "certificate", "no such file", "address already in use",
                                        "connection refused", "no route to host", "network is unreachable",
                                        "protocol wrong type for socket", "logging driver")
                  if phrase in journal.lower()]
    return {"service": dict(line.split("=", 1) for line in properties.splitlines() if "=" in line),
            "bootstrapCompleteMarker": (ROOT / "bootstrap-complete").exists(),
            "recentCodeLocations": frames, "failureTypes": failure_types, "errorCategories": categories,
            "httpErrorCodes": sorted(set(re.findall(r"HTTP Error ([1-5][0-9]{2})", journal))),
            "dockerExitCodes": sorted(set(re.findall(r"docker exited ([0-9]+)", journal)))}


def container_diagnostics(name, state):
    logs = subprocess.run(["docker", "logs", "--tail", "40", name],
                          capture_output=True, text=True, timeout=30)
    text = logs.stdout + "\n" + logs.stderr
    return {"state": {key: state.get(key) for key in ("Status", "Running", "Restarting", "ExitCode", "OOMKilled")},
            "logReadExitCode": logs.returncode,
            "failureTypes": sorted(set(re.findall(
                r"(?m)^(PermissionError|OSError|ConnectionRefusedError|FileNotFoundError|ModuleNotFoundError|"
                r"ImportError|ValueError|RuntimeError|ssl\.SSLError|sqlite3\.OperationalError):", text))),
            "errnoCodes": sorted(set(re.findall(r"\[Errno ([0-9]+)\]", text))),
            "errorCategories": [phrase for phrase in ("permission denied", "address already in use",
                                                      "connection refused", "certificate verify failed",
                                                      "read-only file system", "no such file")
                                if phrase in text.lower()],
            "unprivilegedPortStart": command("sysctl", "-n", "net.ipv4.ip_unprivileged_port_start")}


def guest_health(config, hmi_image=None):
    role = config["role"]
    if role not in CONTAINERS:
        raise ValueError("Unsupported site health role")
    if hmi_image is None and (ROOT / "hmi-ui-state.json").exists():
        raise ValueError("HMI image override requires the declared maintenance source for verification")
    services = {service: command("systemctl", "show", "--property=ActiveState", "--value", service)
                for service in ("target-bootstrap", "docker", "rsyslog", "azuremonitoragent")}
    if any(state != "active" for state in services.values()):
        diagnostic = {"services": services, "bootstrap": bootstrap_diagnostics()}
        if services["docker"] == "active":
            diagnostic["namedContainerStates"] = command(
                "docker", "ps", "-a", "--filter", "name=target-", "--format", "{{.Names}}\t{{.Status}}\t{{.Image}}")
        raise RuntimeError("Required Linux services are not active: " + json.dumps(diagnostic, sort_keys=True))
    actual = set(command("docker", "ps", "-a", "--filter", "name=target-", "--format", "{{.Names}}").splitlines())
    if actual != set(CONTAINERS[role]):
        raise RuntimeError("Named Target containers differ from the declared role")
    report = {"role": role, "healthy": True, "services": services, "containers": {}}
    for name in CONTAINERS[role]:
        inspected = json.loads(command(
            "docker", "inspect", "--format", '{"image":{{json .Config.Image}},"state":{{json .State}}}', name))
        state = inspected["state"]
        expected = config["openplcImage"] if name == "target-openplc" else config["runtimeImage"]
        if name == "target-hmi" and hmi_image is not None:
            expected = hmi_image
        if (inspected["image"] != expected or state.get("Running") is not True
                or state.get("Restarting") is not False
                or name == "target-openplc" and state.get("Health", {}).get("Status") != "healthy"):
            raise RuntimeError(f"Declared container is not healthy on its pinned image: {name}; "
                               + json.dumps(container_diagnostics(name, state), sort_keys=True))
        report["containers"][name] = {"image": expected, "running": True}
        if name in ("target-boundary", "target-hmi"):
            report["containers"][name]["listenerIdentity"] = json.loads(command(
                "docker", "exec", "--user", "10001:10001", name, "python", "-c", LISTENER_PROBE))
    if role == "plant":
        report["readOnlyModbus"] = json.loads(command(
            "docker", "exec", "target-boundary", "python", "-c", MODBUS_PROBE))
    elif role == "hmi":
        context = ssl.create_default_context(cafile=str(ROOT / "secrets" / "ca.pem"))
        with urlopen("https://10.50.2.4/", context=context, timeout=10) as response:
            if response.status != 200:
                raise RuntimeError("HMI HTTPS page did not return success")
        report["verifiedHttps"] = True
    else:
        with closing(sqlite3.connect((DATA / "outbox.db").as_uri() + "?mode=ro", uri=True)) as database:
            report["pendingOutbox"] = database.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        report["ingestionAcceptance"] = "Requires independent cloud record verification"
    return report


def inspect_site(manifest):
    import lifecycle
    import runner
    import site_activation
    lifecycle.gates(manifest)
    lifecycle.context()
    reference = runner.reference()
    reports = {}
    for role in ("plant", "hmi", "edge"):
        site_activation.intended_vm(manifest, role)
        name = site_activation.VM_NAMES[role]
        runner.deploy_template("site-command.bicep", f"site-inspect-{role}-{reference}", {
            "location": manifest["location"], "vmName": name,
            "operation": "inspect", "runReference": reference,
        }, resource_group=lifecycle.GROUPS[0])
        result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                              "--vm-name", name, "--name", f"target-inspect-{reference}", "--expand", "instanceView")
        view = result.get("instanceView") or {}
        if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
            raise RuntimeError(f"Actual {role} service health inspection failed")
        report = json.loads(view.get("output", "null"))
        if (not isinstance(report, dict) or report.get("healthy") is not True
                or report.get("role") != ("gateway" if role == "edge" else role)):
            raise ValueError("Guest did not return the expected role's actual health report")
        reports[role] = report
        print(json.dumps({"actualServiceHealth": {role: report}}), flush=True)
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest", action="store_true")
    parser.add_argument("--hmi-update-source")
    parser.add_argument("--manifest")
    args = parser.parse_args()
    if args.guest:
        config = json.loads((ROOT / "config.json").read_text())
        hmi_image = None
        if args.hmi_update_source:
            source = base64.b64decode(args.hmi_update_source, validate=True).replace(b"\r\n", b"\n")
            namespace = {"__name__": "declared_hmi_update"}
            exec(compile(source, "declared-hmi-update", "exec"), namespace)
            hmi_image = namespace["active_image"](config, source)
        print(json.dumps(guest_health(config, hmi_image)))
    elif args.manifest:
        import lifecycle
        inspect_site(lifecycle.load_manifest(args.manifest))
    else:
        parser.error("--manifest or --guest is required")


if __name__ == "__main__":
    main()
