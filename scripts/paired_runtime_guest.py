"""Root-local, generation-bound replacement migration; never accepts a web-only overlay."""
import base64
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.request import ProxyHandler, Request, build_opener

import hmi_update_guest as shared
import paired_runtime as contract
import replacement_guest as maintenance

ROOT = Path("/opt/target")
UNIT = Path("/etc/systemd/system/target-bootstrap.service")
SERVICES = {"hmi": ("target-hmi", "target-audit"),
            "gateway": ("target-collector", "target-relay")}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, content):
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("Migration cannot replace linked configuration")
    previous = path.stat() if path.exists() else None
    descriptor, temporary = tempfile.mkstemp(prefix=".paired-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), previous.st_mode & 0o777 if previous else 0o600)
            if previous:
                os.fchown(stream.fileno(), previous.st_uid, previous.st_gid)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def metadata():
    opener = build_opener(ProxyHandler({}))
    with opener.open(Request(
            "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
            headers={"Metadata": "true"}), timeout=10) as response:
        return json.load(response)


def guest_binding(spec, role):
    observed = metadata()
    compute = observed["compute"]
    addresses = {address["privateIpAddress"] for nic in observed["network"]["interface"]
                 for address in nic["ipv4"]["ipAddress"]}
    binding = spec["bindings"][role]
    if (compute.get("vmId") != binding["vmId"]
            or compute.get("resourceId", "").casefold() != binding["id"].casefold()
            or compute.get("subscriptionId") != spec["scope"]["subscriptionId"]
            or addresses != {binding["privateIP"]}):
        raise ValueError("Actual guest generation, resource or private network differs")
    return binding


def file_identity(role):
    result = {}
    for path in (Path("/var/lib/target"),
                 Path("/var/lib/target") / ("audit.db" if role == "hmi" else "outbox.db")):
        if path.is_symlink():
            raise ValueError("Persistent evidence must not use a linked path")
        stat = path.stat()
        result[str(path)] = [stat.st_dev, stat.st_ino]
    return result


def settings():
    if UNIT.is_symlink():
        raise ValueError("Unexpected linked bootstrap service")
    stat = UNIT.stat()
    return {path: list(value) for path, value in shared.settings().items()
            if path != str(ROOT / "config.json")} | {
                str(UNIT): [digest(UNIT), stat.st_mode & 0o777, stat.st_uid, stat.st_gid]}


def container_digest(value):
    return contract.fingerprint({key: value[key] for key in ("Config", "HostConfig")})


def originals(engine, role, image):
    result = {}
    for name in SERVICES[role]:
        value = engine.inspect(name)
        host = value["HostConfig"]
        conf = value["Config"]
        module = {"target-hmi": "target.hmi_server", "target-audit": "target.audit_server",
                  "target-collector": "target.collector", "target-relay": "target.relay"}[name]
        if name == "target-hmi":
            expected_entry = ["/usr/bin/setpriv"]
            expected_command = ["--reuid=10001", "--regid=10001", "--clear-groups",
                                "--bounding-set=-all,+net_bind_service", "--inh-caps=-all,+net_bind_service",
                                "--ambient-caps=-all,+net_bind_service", "python", "-m", module]
            expected_user = "0:0"
        else:
            expected_entry, expected_command = ["python", "-m"], [module]
            expected_user = "10002:10001" if name == "target-relay" else "10001:10001"
        mounts = {"/var/lib/target:/data"}
        if name != "target-relay":
            mounts.add("/opt/target/secrets:/secrets:ro")
        expected_caps = {"NET_BIND_SERVICE", "SETUID", "SETGID", "SETPCAP"} if name == "target-hmi" else set()
        if (value["Name"] != "/" + name or value["Config"]["Image"] != image
                or value["State"]["Running"] is not True
                or value["State"].get("Restarting")
                or host["NetworkMode"] != "host" or host["ReadonlyRootfs"] is not True
                or host["Privileged"] is not False or host["AutoRemove"] is not False
                or host["RestartPolicy"]["Name"] != "unless-stopped"
                or set(host["Binds"]) != mounts
                or host["CapDrop"] != ["ALL"] or "no-new-privileges" not in host["SecurityOpt"]
                or {cap.removeprefix("CAP_") for cap in host.get("CapAdd") or []} != expected_caps
                or conf["Entrypoint"] != expected_entry or conf["Cmd"] != expected_command
                or conf["User"] != expected_user):
            raise ValueError("The exact running shared-image services and durable mounts are required")
        result[name] = {"id": value["Id"], "digest": container_digest(value),
                        "candidate": name + "-candidate", "replacementId": None}
    return result


def preserve(state, role):
    stat = (ROOT / "config.json").stat()
    if (settings() != state["settings"] or file_identity(role) != state["evidenceFiles"]
            or [stat.st_mode & 0o777, stat.st_uid, stat.st_gid] != state["configMetadata"]):
        raise RuntimeError("Retained settings or durable evidence file identity changed")


def health(spec, role, request):
    result = maintenance.run("health", request, spec["bindings"][role]["vmId"],
                             spec["bindings"][role]["payloadSha256"])
    if result["servicesHealthy"] is not True:
        raise RuntimeError("Replacement health did not verify both services")


def image_source(spec):
    program = ("import hashlib,json;from pathlib import Path;"
               f"names={json.dumps(list(spec['runtimeFiles']))};"
               "print(json.dumps({name:hashlib.sha256((Path('/app/target')/name).read_bytes()).hexdigest()"
               " for name in names}))")
    observed = shared.command(
        "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--user", "10001:10001",
        "--entrypoint", "python", spec["targetImage"], "-c", program, timeout=60)
    if json.loads(observed) != spec["runtimeFiles"]:
        raise ValueError("The pulled immutable image does not contain the exact reviewed runtime source")


def run(spec, scope, role, action, request, *, engine=None,
        clock=lambda: datetime.now(timezone.utc)):
    if role not in SERVICES or action not in contract.ACTIONS or not re.fullmatch(r"[a-f0-9]{32}", request):
        raise ValueError("An exact role, operation and fresh request are required")
    contract.checked(spec, scope, clock(), rollback=action == "rollback")
    binding = guest_binding(spec, role)
    contract.checked(spec, scope, clock(), rollback=action == "rollback")
    engine = engine or shared.Docker()
    directory = ROOT / "paired-runtime"
    if ROOT.is_symlink() or directory.is_symlink():
        raise ValueError("Unexpected linked migration state")
    directory.mkdir(mode=0o700, exist_ok=True)
    def change(method, uri, body=None):
        contract.checked(spec, scope, clock(), rollback=action == "rollback")
        return engine.call(method, uri, body)

    def control_write(path, content):
        contract.checked(spec, scope, clock(), rollback=action == "rollback")
        write(path, content)

    def control_save(path, value):
        control_write(path, (json.dumps(value, sort_keys=True) + "\n").encode())
    # A guest lock also excludes late overlapping commands after a provider timeout.
    import fcntl
    with (directory / "operation.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        contract.checked(spec, scope, clock(), rollback=action == "rollback")
        path = directory / (spec["transactionId"] + ".json")
        if path.is_symlink():
            raise ValueError("Linked migration state is not adopted")
        state = json.loads(path.read_text()) if path.exists() else None
        if state is not None and (state["specSha256"] != contract.fingerprint(spec)
                                  or state["role"] != role):
            raise ValueError("A different transaction/generation cannot adopt saved migration state")
        config_path = ROOT / "config.json"
        verification_path = ROOT / "replacement-verification.json"
        marker_path = ROOT / "bootstrap-complete"
        config_bytes = config_path.read_bytes()
        config = json.loads(config_bytes)
        if (config.get("role") != role or digest(ROOT / "bootstrap.py") != binding["bootstrapSha256"]
                or digest(UNIT) != binding["bootUnitSha256"]
                or config.get("runtimeImage") not in (spec["previousImage"], spec["targetImage"])):
            raise ValueError("Guest role, bootstrap or shared image differs")
        if action == "stage":
            if state is not None or digest(config_path) != binding["configSha256"]:
                raise ValueError("Staging requires the exact unmodified configuration and unused transaction")
            for other in directory.glob("*.json"):
                if other.is_symlink():
                    raise ValueError("Linked prior migration state is not adopted")
                prior = json.loads(other.read_text())
                if (prior.get("role") != role
                        or prior.get("phase") not in ("applied", "rolled-back")
                        or prior["phase"] == "applied"
                        and clock() < contract.instant(prior["rollbackUntil"])):
                    raise ValueError("Another unresolved or unexpired guest migration requires reconciliation")
            verification = json.loads(verification_path.read_text())
            expected_verification = {
                "vmId": binding["vmId"], "role": role, "payloadSha256": binding["payloadSha256"],
                "secretUri": config["secretUri"], "runtimeImage": spec["previousImage"],
                "bootstrapSha256": binding["bootstrapSha256"]}
            if (verification != expected_verification
                    or marker_path.read_text() != spec["previousImage"]
                    or any((ROOT / name).exists() for name in ("hmi-ui-state.json", "hmi-ui-failed"))
                    or shared.HOOK.exists() or shared.UNIT.exists()):
                raise ValueError("Private recovery/boot binding differs or an unsupported overlay exists")
            containers = originals(engine, role, spec["previousImage"])
            for name, value in containers.items():
                value["candidate"] += "-" + spec["transactionId"]
                if (engine.maybe_inspect(value["candidate"]) is not None
                        or engine.maybe_inspect(name + "-rollback-" + spec["transactionId"]) is not None):
                    raise ValueError("Foreign or stale migration container is not overwritten")
            baseline, evidence = settings(), file_identity(role)
            stat = config_path.stat()
            state = {"specSha256": contract.fingerprint(spec), "role": role, "phase": "preparing",
                     "rollbackUntil": spec["rollbackUntil"],
                     "config": base64.b64encode(config_bytes).decode(),
                     "verification": base64.b64encode(verification_path.read_bytes()).decode(),
                     "marker": base64.b64encode(marker_path.read_bytes()).decode(),
                     "containers": containers, "settings": baseline, "evidenceFiles": evidence,
                     "configMetadata": [stat.st_mode & 0o777, stat.st_uid, stat.st_gid]}
            control_save(path, state)
            contract.checked(spec, scope, clock())
            shared.pull({"expectedConfig": config, "targetImage": spec["targetImage"],
                         "registryDataEndpoints": spec["registryDataEndpoints"]})
            contract.checked(spec, scope, clock())
            image_source(spec)
            contract.checked(spec, scope, clock())
            for name, value in containers.items():
                current = engine.inspect(name)
                if (current["Id"] != value["id"] or container_digest(current) != value["digest"]
                        or current["State"]["Running"] is not True):
                    raise RuntimeError("Services changed during private image preparation")
            if settings() != baseline or file_identity(role) != evidence:
                raise RuntimeError("Settings/evidence changed during private image preparation")
            if (config_path.read_bytes() != config_bytes
                    or json.loads(verification_path.read_text()) != expected_verification
                    or marker_path.read_text() != spec["previousImage"]):
                raise ValueError("Boot/private recovery configuration changed during preparation")
            state["phase"] = "staged"
            control_save(path, state)
        elif action == "rollback" and state is None:
            if digest(config_path) != binding["configSha256"]:
                raise ValueError("Unrecorded configuration cannot be called unchanged rollback")
            originals(engine, role, spec["previousImage"])
            health(spec, role, request)
        else:
            if state is None:
                raise ValueError("An exact previously staged migration is required")
            preserve(state, role)
            if action == "apply":
                if state["phase"] != "staged" or digest(config_path) != binding["configSha256"]:
                    raise ValueError("Only a staged, unchanged previous image may be applied")
                state["phase"] = "applying"
                control_save(path, state)
                for name, value in state["containers"].items():
                    contract.checked(spec, scope, clock())
                    old = engine.inspect(value["id"])
                    if old["Name"] != "/" + name or container_digest(old) != value["digest"]:
                        raise ValueError("The recorded original container changed")
                    body = {**copy.deepcopy(old["Config"]), "Image": spec["targetImage"],
                            "HostConfig": copy.deepcopy(old["HostConfig"])}
                    value["replacementId"] = change(
                        "POST", "containers/create?name=" + value["candidate"], body)["Id"]
                    control_save(path, state)
                    contract.checked(spec, scope, clock())
                    change("POST", f"containers/{value['id']}/stop?t=10")
                    contract.checked(spec, scope, clock())
                    change("POST", f"containers/{value['id']}/rename?name="
                                + name + "-rollback-" + spec["transactionId"])
                    change("POST", f"containers/{value['replacementId']}/rename?name=" + name)
                    contract.checked(spec, scope, clock())
                    change("POST", f"containers/{value['replacementId']}/start")
                contract.checked(spec, scope, clock())
                control_save(config_path, {**config, "runtimeImage": spec["targetImage"]})
                previous = json.loads(base64.b64decode(state["verification"]))
                control_save(verification_path, {**previous, "runtimeImage": spec["targetImage"]})
                control_write(marker_path, spec["targetImage"].encode())
                state["phase"] = "applied"
                control_save(path, state)
            elif action == "verify":
                if state["phase"] != "applied":
                    raise ValueError("Both role containers must be applied before verification")
                health(spec, role, request)
                for name, value in state["containers"].items():
                    old, new = engine.inspect(value["id"]), engine.inspect(name)
                    if (container_digest(old) != value["digest"] or old["State"]["Running"]
                            or old["Name"] != "/" + name + "-rollback-" + spec["transactionId"]
                            or new["Id"] != value["replacementId"]
                            or new["Config"] != {**old["Config"], "Image": spec["targetImage"]}
                            or new["HostConfig"] != old["HostConfig"]):
                        raise RuntimeError("New services do not exactly preserve their original confinement/settings")
                expected_config = {**json.loads(base64.b64decode(state["config"])),
                                   "runtimeImage": spec["targetImage"]}
                if json.loads(config_path.read_text()) != expected_config:
                    raise ValueError("Boot configuration does not accept exactly the new shared image")
            elif action == "rollback":
                for name, value in state["containers"].items():
                    contract.checked(spec, scope, clock(), rollback=True)
                    old = engine.inspect(value["id"])
                    if container_digest(old) != value["digest"]:
                        raise ValueError("Retained rollback container settings changed")
                    new = engine.maybe_inspect(value["replacementId"] or value["candidate"])
                    if new is not None:
                        if (new["Config"] != {**old["Config"], "Image": spec["targetImage"]}
                                or new["HostConfig"] != old["HostConfig"]
                                or new["Name"] not in ("/" + name, "/" + value["candidate"])):
                            raise ValueError("Unrelated container is never removed for rollback")
                        change("DELETE", f"containers/{new['Id']}?force=true")
                    if old["Name"] not in ("/" + name, "/" + name + "-rollback-" + spec["transactionId"]):
                        raise ValueError("Retained rollback container name changed")
                    if old["Name"] != "/" + name:
                        change("POST", f"containers/{value['id']}/rename?name=" + name)
                    if not old["State"]["Running"]:
                        change("POST", f"containers/{value['id']}/start")
                control_write(config_path, base64.b64decode(state["config"]))
                control_write(verification_path, base64.b64decode(state["verification"]))
                control_write(marker_path, base64.b64decode(state["marker"]))
                health(spec, role, request)
                state["phase"] = "rolled-back"
                control_save(path, state)
            preserve(state, role)
        contract.checked(spec, scope, clock(), rollback=action == "rollback")
        return {"transactionId": spec["transactionId"], "specSha256": contract.fingerprint(spec),
                "sourceSha": spec["sourceSha"], "role": role, "operation": action,
                "requestId": request, "vmId": binding["vmId"],
                "runtimeImage": spec["previousImage"] if action in ("stage", "rollback") else spec["targetImage"],
                "verified": True, "settingsPreserved": True, "evidencePreserved": True,
                "servicesHealthy": action in ("verify", "rollback"),
                "observedAt": clock().isoformat()}


if __name__ == "__main__":
    specification = json.loads(base64.b64decode(os.environ["TARGET_MIGRATION_SPEC"], validate=True))
    print(json.dumps(run(specification, json.loads(os.environ["TARGET_MIGRATION_SCOPE"]),
                         os.environ["TARGET_MIGRATION_ROLE"], os.environ["TARGET_MIGRATION_OPERATION"],
                         os.environ["TARGET_MIGRATION_REQUEST"])))
