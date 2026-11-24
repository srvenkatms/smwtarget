"""Exact-source connection-lifetime repair for the already-pinned legacy edge."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess

ROOT = Path("/opt/target")
ORIGINAL = "affbeac76cdaae07af4d82eff65fb8d2a449c2f15bf3d85e9b625c8f93073f01"
CORRECTED = "515ca7616966a90074d722d63041f4733a747672877d2c04fd723ac58cff1313"
BOOTSTRAP = "4f1e318e373c7ad08d1bb0f32af88356dce6f9f22bce2f374d5e18aa58ce5fa7"
LEGACY_IMAGE = ("acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:"
                "6c7eae3ef3500d6348b939f4c18a6ed2b006438853e8969a5b01f2859253b3ca")
MODULE = ROOT / "collector-connection-fixed.py"
HELPER = ROOT / "repair-collector.py"
DROPIN = Path("/etc/systemd/system/target-bootstrap.service.d/collector-connection.conf")
DROPIN_CONTENT = b"[Service]\nExecStartPost=/usr/bin/python3 /opt/target/repair-collector.py --installed\n"


def digest(source):
    return hashlib.sha256(source).hexdigest()


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise RuntimeError(f"Fixed collector repair command failed: {args[0]}; output withheld")
    return result.stdout.strip()


def save_exact(path, source, mode):
    if path.is_symlink() or path.exists() and path.read_bytes() != source:
        raise ValueError("Unexpected existing repair artifact; preserving it unchanged")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with path.open("xb") as file:
            file.write(source)
            file.flush()
            os.fsync(file.fileno())
    path.chmod(mode)


def repair(source, helper):
    if digest(source) != CORRECTED or digest((ROOT / "bootstrap.py").read_bytes()) != BOOTSTRAP:
        raise ValueError("Repair requires the exact reviewed collector and original edge bootstrap")
    config = json.loads((ROOT / "config.json").read_text())
    if config["role"] != "gateway" or config["runtimeImage"] != LEGACY_IMAGE:
        raise ValueError("This repair is only for the exact deployed legacy edge image")
    state = json.loads(command("docker", "inspect", "--format",
        '{"image":{{json .Config.Image}},"user":{{json .Config.User}},'
        '"network":{{json .HostConfig.NetworkMode}},"running":{{json .State.Running}}}', "target-collector"))
    if state != {"image": LEGACY_IMAGE, "user": "10001:10001", "network": "host", "running": True}:
        raise ValueError("Original collector identity, pinned image or running state differs")
    current = command("docker", "exec", "target-collector", "sha256sum", "/app/target/collector.py").split()[0]
    if current not in (ORIGINAL, CORRECTED):
        raise ValueError("Collector differs from both exact source revisions; nothing changed")
    for path, content in ((MODULE, source), (HELPER, helper), (DROPIN, DROPIN_CONTENT)):
        if path.is_symlink() or path.exists() and path.read_bytes() != content:
            raise ValueError("Unexpected repair artifact; nothing changed")
    save_exact(MODULE, source, 0o444)
    save_exact(HELPER, helper, 0o700)
    bootstrap = runpy.run_path(str(ROOT / "bootstrap.py"))
    arguments = ("-v", "/var/lib/target:/data", "-v", "/opt/target/secrets:/secrets:ro")
    def create(*extra):
        bootstrap["container"]("target-collector", LEGACY_IMAGE, "target.collector",
                               *arguments, *extra, env=ROOT / "runtime.env")
    if current == ORIGINAL:
        try:
            create("-v", f"{MODULE}:/app/target/collector.py:ro")
            installed = command("docker", "exec", "target-collector", "sha256sum", "/app/target/collector.py").split()[0]
            if installed != CORRECTED:
                raise RuntimeError("Recreated collector did not load the reviewed correction")
        except RuntimeError:
            create()
            raise
    save_exact(DROPIN, DROPIN_CONTENT, 0o644)
    command("systemctl", "daemon-reload")
    return {"role": "gateway", "operation": "repair-collector", "changed": current == ORIGINAL,
            "runtimeImage": LEGACY_IMAGE, "collectorOverrideSha256": CORRECTED,
            "bootstrapSha256": BOOTSTRAP, "bootHookInstalled": True,
            "cloudReplayVerified": False, "humanControlVerified": False}


def inspect(manifest):
    import environment
    import lifecycle
    import runner
    import site_activation
    lifecycle.gates(manifest)
    lifecycle.context()
    site_activation.intended_vm(manifest, "edge")
    reference = runner.reference()
    runner.deploy_template("site-command.bicep", f"collector-repair-{reference}", {
        "location": manifest["location"], "vmName": "vm-tgt-gateway",
        "operation": "repair-collector", "runReference": reference,
    }, resource_group=lifecycle.GROUPS[0])
    result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
        "--vm-name", "vm-tgt-gateway", "--name", f"target-repair-collector-{reference}", "--expand", "instanceView")
    view = result.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError("Exact collector repair failed; no recovery acceptance claimed")
    report = json.loads(view.get("output", "null"))
    if (not isinstance(report, dict) or report.get("collectorOverrideSha256") != CORRECTED
            or report.get("bootHookInstalled") is not True or report.get("cloudReplayVerified") is not False):
        raise ValueError("Guest did not prove the exact reviewed collector correction")
    environment.write_json(Path(".local/collector-repair-receipt.json"), report)
    print(json.dumps({"actualCollectorRepair": report}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector-source")
    parser.add_argument("--self-source")
    parser.add_argument("--installed", action="store_true")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--github-inputs", action="store_true")
    args = parser.parse_args()
    if args.manifest:
        import environment
        import lifecycle
        from post_deploy import checked_site
        if args.github_inputs:
            environment.github_inputs("finalize", args.manifest, Path(".local/collector-repair-context.json"))
        inspect(checked_site(lifecycle.load_manifest(args.manifest)))
    elif args.installed:
        print(json.dumps(repair(MODULE.read_bytes(), HELPER.read_bytes())))
    elif args.collector_source and args.self_source:
        print(json.dumps(repair(base64.b64decode(args.collector_source, validate=True).replace(b"\r\n", b"\n"),
                                base64.b64decode(args.self_source, validate=True).replace(b"\r\n", b"\n"))))
    else:
        parser.error("Exact source payloads, --installed or --manifest required")
