"""Guest-side private runtime verification and explicitly gated software activation."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from urllib.parse import urlsplit

sys.path.insert(0, "/opt/target")
import bootstrap


def verify_secret(config, uri, expected):
    parsed = urlsplit(uri)
    if (config.get("secretUri") != uri
            or config.get("role") not in ("hmi", "gateway")
            or not re.fullmatch(r"https://[a-z0-9-]+\.vault\.azure\.net/secrets/[a-zA-Z0-9-]+/[a-f0-9]{32}", uri)
            or not re.fullmatch(r"[a-f0-9]{64}", expected)):
        raise ValueError("Exact role, versioned secret URI and recovery fingerprint required")
    addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)}
    if not addresses or any(ipaddress.ip_address(address) not in ipaddress.ip_network("10.60.2.0/24")
                            for address in addresses):
        raise RuntimeError("Runtime vault must resolve only into the approved private endpoint subnet")
    bearer = bootstrap.token("https://vault.azure.net")
    payload = json.loads(bootstrap.request(uri + "?api-version=7.4",
                                          headers={"Authorization": "Bearer " + bearer})["value"])
    actual = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise ValueError("Intended VM identity retrieved runtime data different from the preserved recovery source")
    return actual


def main(operation):
    config = json.loads(Path("/opt/target/config.json").read_text())
    role = config["role"]
    if operation not in ("verify-secret", "activate"):
        raise ValueError("Unsupported site command")
    result = subprocess.run(["systemctl", "show", "--property=LoadState,ActiveState",
                             "--no-pager", "target-bootstrap"], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError("Cannot establish the installed utility service's stopped state")
    state = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if state.get("ActiveState") == "active":
        raise ValueError("Utility software must remain stopped until this generation's verification completes")
    if state != {"LoadState": "loaded", "ActiveState": "inactive"}:
        raise RuntimeError("Cannot establish the installed utility service's stopped state")
    digest = None
    if role in ("hmi", "gateway"):
        digest = verify_secret(config, os.environ.get("TARGET_SECRET_URI", ""),
                               os.environ.get("TARGET_PAYLOAD_SHA256", ""))
    elif role != "plant" or operation != "activate":
        raise ValueError("Secret verification is only available to the intended HMI and edge hosts")
    if operation == "activate":
        result = subprocess.run(["systemctl", "enable", "--now", "target-bootstrap"],
                                capture_output=True)
        if result.returncode:
            raise RuntimeError("Verified utility bootstrap failed; inspect the guest journal securely")
    print(json.dumps({"role": role, "operation": operation, "payloadSha256": digest,
                      "privateValueReadVerified": digest is not None}))


if __name__ == "__main__":
    main(sys.argv[1])
