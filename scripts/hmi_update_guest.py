"""Replace only the original HMI web container; retain its exact settings and rollback image."""
import argparse
import base64
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
import uuid
from urllib.parse import quote, urlencode
from urllib.request import ProxyHandler, Request, build_opener, urlopen

ROOT = Path("/opt/target")
STATE = ROOT / "hmi-ui-state.json"
HELPER = ROOT / "hmi_update_guest.py"
HOOK = Path("/etc/systemd/system/target-bootstrap.service.d/hmi-ui.conf")
HOOK_BYTES = b"[Unit]\nWants=target-hmi-ui.service\n"
UNIT = Path("/etc/systemd/system/target-hmi-ui.service")
UNIT_BYTES = (b"[Unit]\nDescription=Reviewed HMI web image\nAfter=target-bootstrap.service\n"
              b"[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /opt/target/hmi_update_guest.py --boot\n"
              b"RemainAfterExit=yes\nRestart=no\n")
FAILED = ROOT / "hmi-ui-failed"


def sha(value):
    return hashlib.sha256(value).hexdigest()


class Docker:
    def call(self, method, path, body=None, allow_missing=False):
        connection = http.client.HTTPConnection("localhost", timeout=30)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.settimeout(30)
        connection.sock.connect("/var/run/docker.sock")
        try:
            encoded = json.dumps(body).encode() if body is not None else None
            connection.request(method, "/v1.45/" + path, encoded, {"Content-Type": "application/json"})
            response = connection.getresponse()
            content = response.read()
            if allow_missing and method == "GET" and response.status == 404:
                return None
            if response.status == 304 and method == "POST" and ("/start" in path or "/stop" in path):
                return None
            if not 200 <= response.status < 300:
                raise RuntimeError(f"Scoped Docker operation failed (HTTP {response.status}); details withheld")
            return json.loads(content) if content else None
        finally:
            connection.close()

    def inspect(self, name):
        return self.call("GET", "containers/" + quote(name, safe="") + "/json")

    def maybe_inspect(self, name):
        return self.call("GET", "containers/" + quote(name, safe="") + "/json", allow_missing=True)


def command(*args, stdin=None, env=None, timeout=120):
    result = subprocess.run(args, input=stdin, env=env, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"HMI update command failed: {args[0]}; output withheld")
    return result.stdout.strip()


def checked_spec(spec, config):
    scope = spec.get("targetScope")
    if (not isinstance(scope, dict) or set(scope) != {"tenantId", "subscriptionId", "resourceGroups"}
            or any(not isinstance(scope[key], str) or str(uuid.UUID(scope[key])) != scope[key]
                   for key in ("tenantId", "subscriptionId"))
            or scope["resourceGroups"] != ["rg-swutgt-u001-site", "rg-swutgt-u001-data", "rg-swutgt-platform"]):
        raise ValueError("HMI update requires the reviewed dispatch target scope")
    expected_id = (f"/subscriptions/{scope['subscriptionId']}/resourceGroups/{scope['resourceGroups'][0]}/"
                   "providers/Microsoft.Compute/virtualMachines/vm-tgt-hmi")
    if (config != spec.get("expectedConfig") or config.get("role") != "hmi"
            or spec.get("previousImage") != config.get("runtimeImage")
            or spec.get("targetImage") == spec.get("previousImage")
            or not re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*", spec.get("runReference", ""))
            or not re.fullmatch(r"[a-f0-9]{40}", spec.get("sourceSha", ""))
            or not re.fullmatch(r"[a-fA-F0-9-]{36}", spec.get("vmId", ""))
            or spec.get("vmResourceId", "").casefold() != expected_id.casefold()
            or any(not re.fullmatch(r"[a-f0-9]{64}", spec.get(key, ""))
                   for key in ("helperSha256", "templateSha256"))):
        raise ValueError("HMI update requires the exact original role/configuration and reviewed source")
    registry = re.escape(config.get("registry", ""))
    for key in ("previousImage", "targetImage"):
        if not re.fullmatch(registry + r"/target-runtime@sha256:[a-f0-9]{64}", spec.get(key, "")):
            raise ValueError("Only immutable images in the original private runtime repository are allowed")
    opener = build_opener(ProxyHandler({}))
    with opener.open(Request(
            "http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01",
            headers={"Metadata": "true"}), timeout=10) as response:
        identity = json.load(response)
    if identity.get("vmId") != spec.get("vmId") or identity.get("resourceId", "").casefold() != spec.get("vmResourceId", "").casefold():
        raise ValueError("HMI guest is not the original approved VM generation")


def settings():
    if ROOT.is_symlink() or (ROOT / "secrets").is_symlink():
        raise ValueError("Unexpected HMI configuration directory link")
    paths = [ROOT / "config.json", ROOT / "runtime.env", ROOT / "bootstrap.py"]
    paths += [path for path in (ROOT / "secrets").iterdir() if path.is_file()]
    if any(path.is_symlink() for path in paths):
        raise ValueError("Unexpected HMI settings link")
    return {str(path): (sha(path.read_bytes()), path.stat().st_mode & 0o777,
                       path.stat().st_uid, path.stat().st_gid) for path in paths}


def audit_watermark():
    with sqlite3.connect("file:/var/lib/target/audit.db?mode=ro", uri=True) as database:
        count, last = database.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM audit").fetchone()
    return count, last


def probe(image, template_digest=None):
    context = ssl.create_default_context(cafile=str(ROOT / "secrets" / "ca.pem"))
    for attempt in range(13):
        try:
            with urlopen("https://10.50.2.4/", context=context, timeout=5) as response:
                html = response.read(512000).decode()
                if response.status != 200 or "<title>Target local HMI</title>" not in html:
                    raise RuntimeError("HMI HTTPS readback is not the expected page")
                if template_digest is not None and any(f'id="{name}"' not in html
                        for name in ("plant-diagram", "tank-level-signal", "sensor-plc-signal")):
                    raise RuntimeError("Graphical HMI readback is incomplete")
            if template_digest is not None:
                actual = command("docker", "exec", "target-hmi", "sha256sum",
                                 "/app/target/templates/hmi.html").split()
                if not actual or actual[0] != template_digest:
                    raise RuntimeError("Actual HMI template differs from the tested image")
            return
        except (OSError, ValueError, RuntimeError):
            if attempt == 12:
                raise
            time.sleep(5)


def pull(spec):
    import ipaddress
    registry = spec["expectedConfig"]["registry"]
    hosts = [registry, *spec["registryDataEndpoints"]]
    if not hosts or any(not host.endswith((".azurecr.io", ".data.azurecr.io")) for host in hosts):
        raise ValueError("Unexpected private registry endpoint")
    for host in hosts:
        addresses = {item[4][0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        if not addresses or any(ipaddress.ip_address(address) not in ipaddress.ip_network("10.60.2.0/24")
                                for address in addresses):
            raise RuntimeError("HMI registry must resolve only to the approved private endpoint subnet")
    opener = build_opener(ProxyHandler({}))
    uri = "http://169.254.169.254/metadata/identity/oauth2/token?" + urlencode({
        "api-version": "2018-02-01", "resource": "https://management.azure.com/"})
    with opener.open(Request(uri, headers={"Metadata": "true"}), timeout=10) as response:
        bearer = json.load(response)["access_token"]
    with urlopen(Request(f"https://{registry}/oauth2/exchange", urlencode({
            "grant_type": "access_token", "service": registry, "access_token": bearer}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"}), timeout=30) as response:
        refresh = json.load(response)["refresh_token"]
    with tempfile.TemporaryDirectory(prefix="target-hmi-acr-") as directory:
        env = {**os.environ, "DOCKER_CONFIG": directory}
        command("docker", "login", registry, "--username", "00000000-0000-0000-0000-000000000000",
                "--password-stdin", stdin=refresh, env=env)
        command("docker", "pull", spec["targetImage"], env=env, timeout=900)


def save(path, content, mode):
    if path.parent.is_symlink() or path.is_symlink() or path.exists() and path.read_bytes() != content:
        raise ValueError("Unexpected existing HMI update artifact; not overwritten")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with path.open("xb") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
    path.chmod(mode)


def active_image(config, declared_helper):
    if not STATE.exists():
        return config["runtimeImage"]
    if FAILED.exists():
        raise RuntimeError("HMI UI replacement previously failed; rollback is not graphical UI acceptance")
    record = json.loads(STATE.read_text())
    if (config.get("role") != "hmi" or record.get("expectedConfig") != config
            or record.get("previousImage") != config["runtimeImage"]
            or record.get("helperSha256") != sha(declared_helper)
            or any(path.is_symlink() or not path.exists() or path.read_bytes() != expected
                   for path, expected in ((HELPER, declared_helper), (HOOK, HOOK_BYTES), (UNIT, UNIT_BYTES)))
            or not re.fullmatch(re.escape(config["registry"]) + r"/target-runtime@sha256:[a-f0-9]{64}",
                                record.get("targetImage", ""))):
        raise ValueError("HMI-specific image state does not match the declared maintenance source")
    return record["targetImage"]


def same_audit(before, after):
    return (all(before.get(key) == after.get(key) for key in ("Id", "Config", "HostConfig", "RestartCount"))
            and after["State"]["Running"] is True
            and all(before["State"].get(key) == after["State"].get(key) for key in ("Pid", "StartedAt")))


def inspect_original(spec, helper, engine=None):
    engine = engine or Docker()
    config = json.loads((ROOT / "config.json").read_text())
    checked_spec(spec, config)
    if sha(helper) != spec["helperSha256"]:
        raise ValueError("HMI inspection helper differs from reviewed source")
    observed = {}
    for name in ("target-hmi", "target-audit"):
        current = engine.inspect(name)
        if current["Name"] != "/" + name or current["Config"]["Image"] != spec["previousImage"]:
            raise ValueError("Read-only inspection requires the original named pinned services")
        observed[name] = {
            "name": current["Name"], "running": current["State"]["Running"],
            "config": {key: current["Config"].get(key) for key in ("Image", "User", "Entrypoint", "Cmd")},
            "host": {key: current["HostConfig"].get(key) for key in
                     ("NetworkMode", "ReadonlyRootfs", "Privileged", "AutoRemove",
                      "CapDrop", "CapAdd", "SecurityOpt", "Binds")}}
    return {"operation": "inspect-original-hmi", "readOnly": True, "observed": observed}


def replace(spec, helper, engine=None):
    engine = engine or Docker()
    config = json.loads((ROOT / "config.json").read_text())
    checked_spec(spec, config)
    if sha(helper) != spec["helperSha256"]:
        raise ValueError("HMI boot helper is not the exact reviewed source")
    state_bytes = (json.dumps(spec, sort_keys=True) + "\n").encode()
    for path, content in ((STATE, state_bytes), (HELPER, helper), (HOOK, HOOK_BYTES), (UNIT, UNIT_BYTES)):
        if path.parent.is_symlink() or path.is_symlink() or path.exists() and path.read_bytes() != content:
            raise ValueError("Foreign or different HMI maintenance state is not adopted")
    if FAILED.exists():
        raise ValueError("A prior HMI update failed; explicit reviewed recovery is required")
    original = engine.inspect("target-hmi")
    audit = engine.inspect("target-audit")
    conf, host = original["Config"], original["HostConfig"]
    if (original["Name"] != "/target-hmi" or original["State"]["Running"] is not True
            or audit["Name"] != "/target-audit" or audit["State"]["Running"] is not True
            or audit["Config"]["Image"] != spec["previousImage"]
            or conf["Image"] not in (spec["previousImage"], spec["targetImage"])
            or host["NetworkMode"] != "host" or host["ReadonlyRootfs"] is not True
            or host["Privileged"] is not False or host["AutoRemove"] is not False
            or host["CapDrop"] != ["ALL"] or "no-new-privileges" not in host["SecurityOpt"]
            or not isinstance(host.get("CapAdd"), list)
            or any(not isinstance(cap, str) for cap in host["CapAdd"])
            or {cap.removeprefix("CAP_") for cap in host["CapAdd"]}
               != {"NET_BIND_SERVICE", "SETUID", "SETGID", "SETPCAP"}
            or set(host["Binds"]) != {"/var/lib/target:/data", "/opt/target/secrets:/secrets:ro"}
            or conf["User"] != "0:0" or conf["Entrypoint"] != ["/usr/bin/setpriv"]
            or conf["Cmd"] != ["--reuid=10001", "--regid=10001", "--clear-groups",
                              "--bounding-set=-all,+net_bind_service", "--inh-caps=-all,+net_bind_service",
                              "--ambient-caps=-all,+net_bind_service", "python", "-m", "target.hmi_server"]):
        raise ValueError("Original HMI/audit image, service or confinement differs")
    baseline, watermark = settings(), audit_watermark()
    engine.call("GET", "images/" + quote(spec["previousImage"], safe="") + "/json")
    if conf["Image"] == spec["targetImage"]:
        if not all(path.exists() for path in (STATE, HELPER, HOOK, UNIT)):
            raise ValueError("An unrecorded replacement image must not be adopted")
        probe(spec["targetImage"], spec["templateSha256"])
        return {"status": "Succeeded", "changed": False, "targetImage": spec["targetImage"],
                "previousImage": spec["previousImage"], "verifiedHttps": True,
                "settingsPreserved": True, "auditContainerPreserved": True,
                "rollbackImageRetained": True, "bootHookInstalled": True,
                "humanLoginVerified": False, "humanControlVerified": False}
    probe(spec["previousImage"])
    pull(spec)
    engine.call("GET", "images/" + quote(spec["targetImage"], safe="") + "/json")
    candidate = "target-hmi-candidate-" + spec["runReference"]
    if engine.maybe_inspect(candidate) is not None:
        raise ValueError("HMI candidate already exists; it is not overwritten")
    prior = original["Id"]
    original_stopped = False
    new_id = None
    installed = []
    try:
        body = {**copy.deepcopy(conf), "Image": spec["targetImage"], "HostConfig": copy.deepcopy(host)}
        new_id = engine.call("POST", "containers/create?name=" + candidate, body)["Id"]
        original_stopped = True
        engine.call("POST", f"containers/{prior}/stop?t=10")
        engine.call("POST", f"containers/{prior}/rename?name=target-hmi-rollback-" + spec["runReference"])
        engine.call("POST", f"containers/{new_id}/rename?name=target-hmi")
        engine.call("POST", f"containers/{new_id}/start")
        probe(spec["targetImage"], spec["templateSha256"])
        current = engine.inspect("target-hmi")
        expected_conf = {**conf, "Image": spec["targetImage"]}
        if (current["Config"] != expected_conf or current["HostConfig"] != host
                or not same_audit(audit, engine.inspect("target-audit"))
                or settings() != baseline or any(now < before for now, before in zip(audit_watermark(), watermark))):
            raise RuntimeError("HMI settings, audit service or retained audit evidence changed")
        for path, content, mode in ((HELPER, helper, 0o700), (STATE, state_bytes, 0o600),
                                   (UNIT, UNIT_BYTES, 0o644), (HOOK, HOOK_BYTES, 0o644)):
            if not path.exists():
                installed.append(path)
            save(path, content, mode)
        command("systemctl", "daemon-reload")
        engine.call("DELETE", f"containers/{prior}")
        return {"status": "Succeeded", "changed": True, "targetImage": spec["targetImage"],
                "previousImage": spec["previousImage"], "verifiedHttps": True,
                "settingsPreserved": True, "auditContainerPreserved": True,
                "rollbackImageRetained": True, "bootHookInstalled": True,
                "humanLoginVerified": False, "humanControlVerified": False}
    except (OSError, ValueError, RuntimeError, sqlite3.Error, http.client.HTTPException, subprocess.SubprocessError):
        new = engine.maybe_inspect(new_id if new_id is not None else candidate)
        if new is not None:
            if (new["Config"] != {**conf, "Image": spec["targetImage"]}
                    or new["HostConfig"] != host or new["Name"] not in ("/" + candidate, "/target-hmi")):
                raise RuntimeError("HMI candidate ownership cannot be verified; no unrelated container deleted")
            engine.call("DELETE", f"containers/{new['Id']}?force=true")
        if original_stopped:
            old = engine.maybe_inspect(prior)
            if old is None:
                prior = engine.call("POST", "containers/create?name=target-hmi",
                                    {**copy.deepcopy(conf), "HostConfig": copy.deepcopy(host)})["Id"]
            elif old["Name"] != "/target-hmi":
                engine.call("POST", f"containers/{prior}/rename?name=target-hmi")
            engine.call("POST", f"containers/{prior}/start")
            probe(spec["previousImage"])
            restored, audit_after = engine.inspect("target-hmi"), engine.inspect("target-audit")
            if (settings() != baseline or not same_audit(audit, audit_after)
                    or restored["Config"] != conf or restored["HostConfig"] != host
                    or restored["State"]["Running"] is not True
                    or any(now < before for now, before in zip(audit_watermark(), watermark))):
                raise RuntimeError("HMI rollback did not preserve original settings/audit service")
        for path in reversed(installed):
            path.unlink()
        if installed:
            command("systemctl", "daemon-reload")
        if STATE.exists():
            save(FAILED, sha(state_bytes).encode(), 0o600)
        print(json.dumps({"status": "Failed", "previousImage": spec["previousImage"],
                          "targetImage": spec["targetImage"], "rollbackVerified": original_stopped,
                          "originalServiceNotReplaced": not original_stopped}), flush=True)
        raise RuntimeError("HMI update failed; original pinned service restored and HTTPS verified"
                           if original_stopped else "HMI preparation failed; original service was not replaced") from None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec")
    parser.add_argument("--self-source")
    parser.add_argument("--inspect-only", action="store_true")
    parser.add_argument("--boot", action="store_true")
    args = parser.parse_args()
    if args.boot:
        spec, source = json.loads(STATE.read_text()), HELPER.read_bytes()
    elif args.spec and args.self_source:
        spec = json.loads(base64.b64decode(args.spec, validate=True))
        source = base64.b64decode(args.self_source, validate=True).replace(b"\r\n", b"\n")
    else:
        parser.error("Exact spec/helper or --boot required")
    print(json.dumps(inspect_original(spec, source) if args.inspect_only else replace(spec, source)))
