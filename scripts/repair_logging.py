"""Hash-bound repairs for the observed original syslog and listener startup faults."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess

LEGACY_SHA256 = "83706306953bfef1bfb62c26deee3887146501a897a80dc2fac0098af39a8ec7"
LOGGING_SHA256 = "4f1e318e373c7ad08d1bb0f32af88356dce6f9f22bce2f374d5e18aa58ce5fa7"
BINDING_SHA256 = "5be132bf14ab33bb987b2f5a2ff8da6a8b0a88fd191d4676a3c975422c5351fe"
LEGACY = b"syslog-address=unix:///dev/log"
CORRECTED = b"syslog-address=unixgram:///dev/log"
ROOT = Path("/opt/target")


def logging_source(corrected):
    digest = hashlib.sha256(corrected).hexdigest()
    if digest == LOGGING_SHA256:
        return corrected
    if digest != BINDING_SHA256:
        raise ValueError("Startup repair requires an exact reviewed bootstrap revision")
    start = corrected.index(b"\ndef bind_listener(")
    end = corrected.index(b"\ndef container(", start)
    previous = (corrected[:start] + corrected[end:]).replace(
        b'    run(*(bind_listener(command) if "NET_BIND_SERVICE" in args else command))',
        b"    run(*command)")
    if hashlib.sha256(previous).hexdigest() != LOGGING_SHA256:
        raise ValueError("Listener correction does not reconstruct the exact previous bootstrap")
    return previous


def checked_source(corrected):
    corrected = logging_source(corrected)
    legacy = corrected.replace(CORRECTED, LEGACY)
    if (corrected.count(CORRECTED) != 1 or LEGACY in corrected
            or hashlib.sha256(legacy).hexdigest() != LEGACY_SHA256):
        raise ValueError("Logging repair permits only the reviewed one-line original bootstrap correction")
    return legacy


def legacy_custom_data(current):
    source = Path(__file__).with_name("vm_bootstrap.py").read_text().encode()
    legacy = checked_source(source)
    before, after = base64.b64encode(source).decode(), base64.b64encode(legacy).decode()
    result = {}
    for role, encoded in current.items():
        document = base64.b64decode(encoded, validate=True).decode()
        if document.count(before) != 1:
            raise ValueError("Logging compatibility requires exactly one original bootstrap in each role")
        result[role] = base64.b64encode(document.replace(before, after).encode()).decode()
    return result


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=600)
    if result.returncode:
        raise RuntimeError(f"Declared logging repair failed: {args[0]} (exit {result.returncode}); output withheld")
    return result.stdout.strip()


def repair(corrected):
    corrected = logging_source(corrected)
    legacy = checked_source(corrected)
    path = ROOT / "bootstrap.py"
    original = path.read_bytes()
    if original not in (legacy, corrected):
        raise ValueError("Guest bootstrap differs from both exact reviewed versions; nothing changed")
    config = json.loads((ROOT / "config.json").read_text())
    if config["role"] not in ("plant", "hmi", "gateway"):
        raise ValueError("Logging repair supports only the three Linux utility roles")
    changed = original == legacy
    if changed:
        journal = command("journalctl", "--unit=target-bootstrap", "--lines=80", "--no-pager", "--output=cat")
        if "protocol wrong type for socket" not in journal.lower() or "/dev/log" not in journal:
            raise ValueError("Original syslog transport failure was not observed; refusing speculative repair")
        install(legacy, corrected, "syslog")
    return completed(config, corrected, "repair-logging", changed)


def install(previous, corrected, kind):
    backup = ROOT / f"bootstrap.before-{kind}-repair.py"
    temporary = ROOT / f".bootstrap-{kind}-repair.tmp"
    if temporary.exists() or backup.exists() and backup.read_bytes() != previous:
        raise ValueError("Unexpected repair artifact; preserving it without changes")
    command("systemctl", "stop", "target-bootstrap")
    if not backup.exists():
        with backup.open("xb") as file:
            file.write(previous)
        backup.chmod(0o700)
    with temporary.open("xb") as file:
        file.write(corrected)
        file.flush()
        os.fsync(file.fileno())
    temporary.chmod(0o700)
    temporary.replace(ROOT / "bootstrap.py")
    command("systemctl", "start", "target-bootstrap")


def completed(config, corrected, operation, changed):
    state = command("systemctl", "show", "--property=ActiveState", "--value", "target-bootstrap")
    marker = ROOT / "bootstrap-complete"
    if state != "active" or not marker.is_file() or marker.read_text() != config["runtimeImage"]:
        raise RuntimeError("Corrected bootstrap is installed but not complete; inspect without claiming acceptance")
    return {"role": config["role"], "operation": operation, "changed": changed,
            "legacySha256": LEGACY_SHA256, "installedSha256": hashlib.sha256(corrected).hexdigest(),
            "bootstrapCompleted": True, "liveAcceptance": "Requires separate guest and cloud-record verification"}


def repair_binding(corrected):
    previous = logging_source(corrected)
    if hashlib.sha256(corrected).hexdigest() != BINDING_SHA256:
        raise ValueError("Binding repair requires the exact reviewed capability correction")
    original = (ROOT / "bootstrap.py").read_bytes()
    if original not in (previous, corrected):
        raise ValueError("Guest bootstrap is not the exact logging-fixed or listener-fixed revision")
    config = json.loads((ROOT / "config.json").read_text())
    if config["role"] not in ("plant", "hmi"):
        raise ValueError("Only the plant boundary and HMI need listener capabilities")
    changed = original == previous
    if changed:
        name = "target-boundary" if config["role"] == "plant" else "target-hmi"
        result = subprocess.run(["docker", "logs", "--tail", "60", name],
                                capture_output=True, text=True, timeout=30)
        if (result.returncode or "permission denied" not in (result.stdout + result.stderr).lower()
                or command("docker", "inspect", "--format", "{{.State.Restarting}}", name) != "true"
                or command("sysctl", "-n", "net.ipv4.ip_unprivileged_port_start") != "1024"):
            raise ValueError("Exact observed restarting listener permission fault is absent; nothing changed")
        install(previous, corrected, "binding")
    return completed(config, corrected, "repair-binding", changed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-bootstrap", required=True)
    parser.add_argument("--operation", choices=("repair-logging", "repair-binding"), default="repair-logging")
    args = parser.parse_args()
    source = base64.b64decode(args.guest_bootstrap, validate=True).replace(b"\r\n", b"\n")
    handler = repair_binding if args.operation == "repair-binding" else repair
    print(json.dumps(handler(source)))


if __name__ == "__main__":
    main()
