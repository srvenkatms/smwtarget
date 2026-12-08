"""Compile a synthetic alternate target offline; never activates or contacts Azure."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import bicep_artifacts
from target_profile import ROOT, check, prepare


def verify(compiler):
    current = check()
    with tempfile.TemporaryDirectory(prefix="target-profile-check-") as directory:
        root = Path(directory)
        for name in ("infra", "scripts", "config"):
            shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copytree(ROOT / "site" / "target", root / "site" / "target",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        if (ROOT / "bicepconfig.json").exists():
            shutil.copyfile(ROOT / "bicepconfig.json", root / "bicepconfig.json")
        candidate = root / "candidate"
        alternate = prepare("11111111-1111-4111-8111-111111111111",
                            "22222222-2222-4222-8222-222222222222", candidate)
        shutil.copytree(candidate / "config", root / "config", dirs_exist_ok=True)
        shutil.copyfile(candidate / "infra" / "target-profile.bicep", root / "infra" / "target-profile.bicep")
        shutil.copyfile(candidate / "site" / "target" / "target_scope.json",
                        root / "site" / "target" / "target_scope.json")
        check(root)
        for name in bicep_artifacts.TEMPLATES:
            output = root / f"{name}.json"
            result = subprocess.run([str(compiler), "build", str(root / "infra" / f"{name}.bicep"),
                                     "--outfile", str(output)], capture_output=True, text=True, timeout=120)
            if result.returncode:
                raise RuntimeError(f"Alternate target compilation failed for {name}:\n{result.stderr}")
            template = json.loads(output.read_text())
            parameters = template.get("parameters", {})
            for parameter, key in (("allowedTenantId", "tenantId"), ("allowedSubscriptionId", "subscriptionId")):
                if parameter in parameters:
                    schema = parameters[parameter]
                    if "$ref" in schema:
                        schema = template["definitions"][schema["$ref"].removeprefix("#/definitions/")]
                    if schema.get("allowedValues") != [alternate[key]]:
                        raise ValueError(f"Compiled {name} does not retain its exact target allowlist")
        environment = {**os.environ, "PYTHONPATH": str(root / "site")}
        program = ("import json; from target.evidence import TENANT, SUBSCRIPTION, VM_IDS; "
                   "print(json.dumps({'tenant':TENANT,'subscription':SUBSCRIPTION,'assets':VM_IDS}))")
        result = subprocess.run([sys.executable, "-c", program], cwd=root, env=environment,
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError("Alternate target runtime scope import failed:\n" + result.stderr)
        runtime = json.loads(result.stdout)
        if (runtime["tenant"] != alternate["tenantId"] or runtime["subscription"] != alternate["subscriptionId"]
                or any(not value.startswith(f"/subscriptions/{alternate['subscriptionId']}/")
                       for value in runtime["assets"].values())):
            raise ValueError("Runtime identity/resource bindings were not changed to the alternate target")
    if check() != current:
        raise ValueError("Offline verification changed the active target profile")
    print("Synthetic alternate-target templates and runtime scope verified offline; no target was activated or deployed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bicep", required=True)
    args = parser.parse_args()
    compiler = shutil.which(args.bicep)
    if compiler is None:
        parser.error("Provide the installed, verified Bicep compiler")
    try:
        verify(compiler)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"BLOCKED: {error}\n")


if __name__ == "__main__":
    main()
