"""Runs as root on the VM. Never put secret values in stdout, args or customData."""
import json
import logging
import os
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path("/opt/target")


def request(url, data=None, headers=None):
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers or {}), timeout=30) as response:
        return json.load(response)


def token(resource):
    # Bypass any configured HTTP proxy for link-local managed identity.
    url = "http://169.254.169.254/metadata/identity/oauth2/token?" + urllib.parse.urlencode(
        {"api-version": "2018-02-01", "resource": resource})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urllib.request.Request(url, headers={"Metadata": "true"}), timeout=10) as response:
        return json.load(response)["access_token"]


def run(*args, stdin=None):
    result = subprocess.run(args, input=stdin, text=True, capture_output=True)
    if result.returncode:
        # Docker failures may contain operational details, but no secret command arguments.
        logging.error("%s failed: %s", args[0], result.stderr)
        raise RuntimeError(f"{args[0]} exited {result.returncode}")


def save(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def bind_listener(command):
    command = list(command)
    command[command.index("--user") + 1] = "0:0"
    image, module = command[-2:]
    return [*command[:-2], "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "SETPCAP",
            "--entrypoint", "/usr/bin/setpriv", image,
            "--reuid=10001", "--regid=10001", "--clear-groups",
            "--bounding-set=-all,+net_bind_service", "--inh-caps=-all,+net_bind_service",
            "--ambient-caps=-all,+net_bind_service", "python", "-m", module]


def container(name, image, module, *args, env=None, user="10001:10001"):
    # Idempotently reconcile only our named containers, not other host workloads.
    existing = subprocess.run(["docker", "container", "inspect", name], capture_output=True)
    if existing.returncode == 0:
        run("docker", "rm", "-f", name)
    command = ["docker", "run", "-d", "--name", name, "--restart", "unless-stopped",
               "--network", "host", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", user,
               "--log-driver", "syslog", "--log-opt", "syslog-address=unixgram:///dev/log"]
    if env:
        command += ["--env-file", str(env)]
    command += list(args)
    command += [image]
    if module:
        command += [module]
    run(*(bind_listener(command) if "NET_BIND_SERVICE" in args else command))


def main():
    logging.basicConfig(level=logging.INFO)
    config = json.loads((ROOT / "config.json").read_text())
    run("sysctl", "-w", "net.ipv4.ip_forward=0")
    run("sysctl", "-w", "net.ipv6.conf.all.forwarding=0")
    save(Path("/etc/sysctl.d/90-target-no-forwarding.conf"),
         "net.ipv4.ip_forward=0\nnet.ipv6.conf.all.forwarding=0\n", 0o644)
    role, registry = config["role"], config["registry"]
    aad = token("https://management.azure.com/")
    exchange = urllib.parse.urlencode({
        "grant_type": "access_token", "service": registry, "access_token": aad,
    }).encode()
    refresh = request(f"https://{registry}/oauth2/exchange", exchange,
                      {"Content-Type": "application/x-www-form-urlencoded"})["refresh_token"]
    run("docker", "login", registry, "--username", "00000000-0000-0000-0000-000000000000",
        "--password-stdin", stdin=refresh)
    try:
        run("docker", "pull", config["runtimeImage"])
        if role == "plant":
            run("docker", "pull", config["openplcImage"])
    finally:
        run("docker", "logout", registry)
    data = Path("/var/lib/target")
    data.mkdir(exist_ok=True)
    os.chown(data, 10001, 10001)
    data.chmod(0o770)
    mount = ("-v", f"{data}:/data")
    secrets = ROOT / "secrets"
    secret_values = {}
    if config["secretUri"]:
        bearer = token("https://vault.azure.net")
        secret_values = json.loads(request(config["secretUri"] + "?api-version=7.4",
                                           headers={"Authorization": "Bearer " + bearer})["value"])
        secrets.mkdir(exist_ok=True)
        for name in ("ca.pem", "server.pem", "server.key", "client.pem", "client.key"):
            if name in secret_values:
                save(secrets / name, secret_values[name], 0o400)
                os.chown(secrets / name, 10001, 10001)
    env = ROOT / "runtime.env"
    values = {"PLC_HOST": "10.50.1.4", "DCE_ENDPOINT": config["dceEndpoint"],
              "DCR_IMMUTABLE_ID": config["dcrImmutableId"], "HMI_AUDIT_URL": "https://10.50.2.4:8443/audit"}
    values.update({key: value for key, value in secret_values.items() if key in ("HMI_SESSION_KEY", "HMI_USERS")})
    if any("\n" in value or "\r" in value for value in values.values()):
        raise ValueError("Environment values cannot contain line breaks")
    save(env, "".join(f"{key}={value}\n" for key, value in values.items()))
    if role == "plant":
        sensors = data / "sensors"
        sensors.mkdir(exist_ok=True)
        os.chown(sensors, 10001, 10001)
        profile = ROOT / "profile.json"
        save(profile, json.dumps({"plant": {"pumpLowSetpoint": 40, "pumpHighSetpoint": 90, "clDoseSetpoint": 1.2}}), 0o444)
        container("target-plant", config["runtimeImage"], "target.plant",
                  "-v", f"{sensors}:/sensors", "-e", "SWU_SENSOR_FILE=/sensors/inputs.bin")
        # OpenPLC's admin/control listeners remain loopback-only in this host namespace.
        container("target-openplc", config["openplcImage"], None,
                  "-v", f"{sensors}:/sensors:ro", "-v", f"{profile}:/config/profile.json:ro", user="0:0")
        container("target-boundary", config["runtimeImage"], "target.modbus_proxy",
                  "-e", "SWU_MODBUS_WRITERS=10.50.2.4", "-e", "SWU_SENSOR_FILE=/sensors/inputs.bin",
                  "-v", f"{sensors}:/sensors:ro", "--cap-add", "NET_BIND_SERVICE", user="10001:10001")
    elif role == "hmi":
        cert_mount = ("-v", f"{secrets}:/secrets:ro")
        container("target-hmi", config["runtimeImage"], "target.hmi_server", *mount, *cert_mount,
                  "--cap-add", "NET_BIND_SERVICE", env=env)
        container("target-audit", config["runtimeImage"], "target.audit_server", *mount, *cert_mount, env=env)
    elif role == "gateway":
        cert_mount = ("-v", f"{secrets}:/secrets:ro")
        container("target-collector", config["runtimeImage"], "target.collector", *mount, *cert_mount, env=env)
        container("target-relay", config["runtimeImage"], "target.relay", *mount, env=env, user="10002:10001")
    else:
        raise ValueError("Unsupported site role")
    save(ROOT / "bootstrap-complete", config["runtimeImage"], 0o644)


if __name__ == "__main__":
    main()
