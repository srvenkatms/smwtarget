"""Render nonsecret cloud-init; VM identities retrieve narrowly scoped secrets."""
import base64
import json
import re
from pathlib import Path

BASE = Path(__file__).resolve().parent


def render(manifest, foundation):
    registry = foundation["registry"]
    for key in ("runtimeImage", "openplcImage"):
        if not re.fullmatch(re.escape(registry) + r"/[a-z0-9/_-]+@sha256:[a-f0-9]{64}", manifest[key]):
            raise ValueError(f"{key} requires a digest in the managed private registry")
    for name in ("hmi", "edge"):
        uri = manifest[f"{name}SecretUri"]
        resource_id = manifest[f"{name}SecretResourceId"]
        match = re.fullmatch(r"https://([a-z0-9-]+)\.vault\.azure\.net/secrets/([a-zA-Z0-9-]+)/([a-f0-9]{32})", uri)
        if not match or not resource_id.endswith(f"/vaults/{match[1]}/secrets/{match[2]}"):
            raise ValueError("Versioned external Key Vault URI must match its exact RBAC secret resource")
        allowed_prefix = re.escape(f"/subscriptions/{manifest['subscriptionId']}/resourceGroups/")
        if not re.fullmatch(allowed_prefix + r"[^/]+/providers/Microsoft.KeyVault/vaults/[^/]+/secrets/[^/]+", resource_id):
            raise ValueError("Runtime secret role assignments must remain in the explicitly allowed subscription")
    source = (BASE / "vm_bootstrap.py").read_text()
    results = {}
    for role in ("plant", "hmi", "gateway"):
        config = {
            "role": role, "registry": registry,
            "runtimeImage": manifest["runtimeImage"], "openplcImage": manifest["openplcImage"],
            "dceEndpoint": foundation["dceEndpoint"], "dcrImmutableId": foundation["dcrImmutableId"],
            "secretUri": manifest["hmiSecretUri"] if role == "hmi" else manifest["edgeSecretUri"] if role == "gateway" else None,
        }
        files = [
            {"path": "/opt/target/bootstrap.py", "permissions": "0700",
             "encoding": "b64", "content": base64.b64encode(source.encode()).decode()},
            {"path": "/opt/target/config.json", "permissions": "0600", "content": json.dumps(config)},
            {"path": "/etc/docker/daemon.json", "permissions": "0644",
             "content": json.dumps({"ip-forward": False, "iptables": False, "ip6tables": False, "bridge": "none"})},
        ]
        if "fullDeployment" in manifest:
            files.append({"path": "/opt/target/site_command.py", "permissions": "0700",
                          "content": (BASE / "site_command.py").read_text()})
        unit = """[Unit]
Description=Target immutable site bootstrap
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/target/bootstrap.py
RemainAfterExit=yes
Restart=on-failure
RestartSec=30
[Install]
WantedBy=multi-user.target
"""
        files.append({"path": "/etc/systemd/system/target-bootstrap.service", "permissions": "0644", "content": unit})
        staged = "fullDeployment" in manifest
        document = "#cloud-config\n" + json.dumps({
            "package_update": True, "packages": ["docker.io", "python3", "rsyslog"],
            "write_files": files,
            "runcmd": [["systemctl", "enable", "docker"], ["systemctl", "restart", "docker"],
                       ["systemctl", "daemon-reload"],
                       ["systemctl", "disable", "target-bootstrap"] if staged
                       else ["systemctl", "enable", "--now", "target-bootstrap"]],
        })
        if len(document.encode()) > 65535:
            raise ValueError("Cloud-init exceeds Azure customData limit")
        results[role] = base64.b64encode(document.encode()).decode()
    return results
