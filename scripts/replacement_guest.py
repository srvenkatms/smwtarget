"""Reusable replacement maintenance; outputs only bounded, nonsecret receipts."""
import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path("/opt/target")


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=600, check=False)
    if result.returncode:
        raise RuntimeError(f"Replacement guest {args[0]} failed; inspect privately")
    return result.stdout.strip()


def vm_id():
    request = urllib.request.Request(
        "http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01",
        headers={"Metadata": "true"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as response:
        return json.load(response)["vmId"]


def run(operation, request, expected_vm, expected_hash):
    if (operation not in ("verify-secret", "activate", "health")
            or not re.fullmatch(r"[a-f0-9]{32}", request)
            or not re.fullmatch(r"[a-f0-9-]{36}", expected_vm)
            or not re.fullmatch(r"[a-f0-9]{64}", expected_hash)):
        raise ValueError("Exact maintenance operation, fresh request and fingerprints required")
    if vm_id() != expected_vm:
        raise ValueError("Unexpected replacement VM generation")
    config = json.loads((ROOT / "config.json").read_text())
    role = config.get("role")
    if role not in ("hmi", "gateway"):
        raise ValueError("Only replacement HMI/gateway guests are supported")
    binding = {
        "vmId": expected_vm, "role": role, "payloadSha256": expected_hash,
        "secretUri": config["secretUri"], "runtimeImage": config["runtimeImage"],
        "bootstrapSha256": hashlib.sha256((ROOT / "bootstrap.py").read_bytes()).hexdigest(),
    }
    receipt = ROOT / "replacement-verification.json"
    sys.path.insert(0, str(ROOT))
    import site_command
    os.environ["TARGET_SECRET_URI"] = config["secretUri"]
    os.environ["TARGET_PAYLOAD_SHA256"] = expected_hash
    if operation == "verify-secret":
        actual = site_command.verify_secret(config, config["secretUri"], expected_hash)
        if actual != expected_hash:
            raise RuntimeError("Private verification output differs from the exact expected contract")
        temporary = ROOT / ".replacement-verification.tmp"
        with temporary.open("x", encoding="utf-8") as stream:
            os.chmod(temporary, 0o600)
            json.dump(binding, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(receipt)
    else:
        if json.loads(receipt.read_text()) != binding:
            raise ValueError("This VM's verified private recovery binding is absent or changed")
        if operation == "activate" and command(
                "systemctl", "show", "--property=ActiveState", "--value",
                "target-bootstrap") != "active":
            with contextlib.redirect_stdout(io.StringIO()):
                site_command.main("activate")
        expected_containers = {
            "hmi": {"target-hmi", "target-audit"},
            "gateway": {"target-collector", "target-relay"},
        }[role]
        running = set(command("docker", "ps", "--format", "{{.Names}}").splitlines())
        if running != expected_containers:
            raise RuntimeError("Replacement containers are missing or unexpected workloads are running")
        if command("systemctl", "is-active", "target-bootstrap") != "active":
            raise RuntimeError("Replacement bootstrap has not completed")
        if (ROOT / "bootstrap-complete").read_text() != config["runtimeImage"]:
            raise RuntimeError("Replacement image differs from the pinned runtime")
        for name in sorted(running):
            details = json.loads(command("docker", "inspect", name))[0]
            if (details["Config"]["Image"] != config["runtimeImage"]
                    or not details["State"]["Running"] or details["State"].get("Restarting")
                    or details["HostConfig"]["NetworkMode"] != "host"
                    or not details["HostConfig"]["ReadonlyRootfs"]):
                raise RuntimeError("Replacement container identity, state or confinement differs")
        for service in ("docker", "rsyslog", "azuremonitoragent"):
            if command("systemctl", "is-active", service) != "active":
                raise RuntimeError("Required replacement host service is not active: " + service)
        context = ssl.create_default_context(cafile=str(ROOT / "secrets" / "ca.pem"))
        url = "https://10.50.2.4/"
        if role == "gateway":
            context.load_cert_chain(str(ROOT / "secrets" / "client.pem"),
                                    str(ROOT / "secrets" / "client.key"))
            url = "https://10.50.2.4:8443/audit?after=0"
        for attempt in range(6):
            try:
                with urllib.request.urlopen(url, context=context, timeout=15) as response:
                    if response.status != 200:
                        raise RuntimeError("Private HMI HTTPS or gateway mTLS audit probe failed")
                    if role == "gateway":
                        audit = json.load(response)
                        if not isinstance(audit.get("events"), list) or type(audit.get("cursor")) is not int:
                            raise ValueError("Authenticated audit endpoint returned an unexpected contract")
                break
            except urllib.error.HTTPError:
                raise
            except urllib.error.URLError as error:
                if attempt == 5 or isinstance(error.reason, ssl.SSLError):
                    raise
                time.sleep(2)
    return {
        **binding, "requestId": request, "operation": operation,
        "privateValueReadVerified": True,
        "servicesHealthy": operation != "verify-secret",
        "observedAt": datetime.now(timezone.utc).isoformat(),
        "endToEndTelemetryVerified": False,
    }


if __name__ == "__main__":
    print(json.dumps(run(
        os.environ["TARGET_REPLACEMENT_OPERATION"], os.environ["TARGET_REPLACEMENT_REQUEST"],
        os.environ["TARGET_REPLACEMENT_VM_ID"], os.environ["TARGET_PAYLOAD_SHA256"])))
