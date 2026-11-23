"""Narrow, hash-bound repair for the original bootstrap's Unix syslog transport."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess

LEGACY_SHA256 = "83706306953bfef1bfb62c26deee3887146501a897a80dc2fac0098af39a8ec7"
LEGACY = b"syslog-address=unix:///dev/log"
CORRECTED = b"syslog-address=unixgram:///dev/log"
ROOT = Path("/opt/target")


def checked_source(corrected):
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
        backup = ROOT / "bootstrap.before-syslog-repair.py"
        temporary = ROOT / ".bootstrap-syslog-repair.tmp"
        if temporary.exists() or backup.exists() and backup.read_bytes() != legacy:
            raise ValueError("Unexpected repair artifact; preserving it without changes")
        command("systemctl", "stop", "target-bootstrap")
        if not backup.exists():
            with backup.open("xb") as file:
                file.write(legacy)
            backup.chmod(0o700)
        with temporary.open("xb") as file:
            file.write(corrected)
            file.flush()
            os.fsync(file.fileno())
        temporary.chmod(0o700)
        temporary.replace(path)
        command("systemctl", "start", "target-bootstrap")
    state = command("systemctl", "show", "--property=ActiveState", "--value", "target-bootstrap")
    marker = ROOT / "bootstrap-complete"
    if state != "active" or not marker.is_file() or marker.read_text() != config["runtimeImage"]:
        raise RuntimeError("Corrected bootstrap is installed but not complete; inspect without claiming acceptance")
    return {"role": config["role"], "operation": "repair-logging", "changed": changed,
            "legacySha256": LEGACY_SHA256, "installedSha256": hashlib.sha256(corrected).hexdigest(),
            "bootstrapCompleted": True, "liveAcceptance": "Requires separate guest and cloud-record verification"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-bootstrap", required=True)
    args = parser.parse_args()
    source = base64.b64decode(args.guest_bootstrap, validate=True).replace(b"\r\n", b"\n")
    print(json.dumps(repair(source)))


if __name__ == "__main__":
    main()
