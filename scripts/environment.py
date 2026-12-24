"""Provision or completely tear down the disposable lab; never bypass lifecycle gates."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

import lifecycle
from bootstrap import render
from publish_context import validate
from verify import private_endpoint


def authorize_github():
    expected = {
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REPOSITORY": "srvenkatms/smwtarget",
        "GITHUB_REPOSITORY_ID": "1464531534",
        "GITHUB_REPOSITORY_OWNER": "srvenkatms",
        "GITHUB_REPOSITORY_OWNER_ID": "66653353",
        "GITHUB_ACTOR_ID": "66653353",
        "GITHUB_TRIGGERING_ACTOR": "srvenkatms",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": "srvenkatms/smwtarget/.github/workflows/environment.yml@refs/heads/main",
    }
    for key, value in expected.items():
        if os.environ.get(key) != value:
            raise ValueError(f"Owner-triggered deployment authorization failed: {key}")
    sha = os.environ.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or os.environ.get("GITHUB_WORKFLOW_SHA") != sha:
        raise ValueError("Deployment checkout must match the immutable dispatched workflow commit")


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    path.chmod(0o600)


def github_inputs(action, manifest_path, context_path):
    """Materialize owner-authorized repository inputs without logging secrets."""
    authorize_github()
    data = json.loads(os.environ["TARGET_MANIFEST_JSON"])
    if action in ("provision", "finalize", "update-hmi"):
        policy = data.get("fullDeployment")
        if isinstance(policy, dict) and policy.get("workspaceGeneration") == "workflow-run":
            from runner import reference
            policy["workspaceGeneration"] = reference()
        resume = os.environ.get("TARGET_RESUME_FOUNDATION_REFERENCE", "")
        if resume:
            if not isinstance(policy, dict) or not re.fullmatch(r"[1-9][0-9]{0,17}-[1-9][0-9]{0,17}", resume):
                raise ValueError("Foundation recovery requires an exact failed full run reference")
            policy["resumeFoundationReference"] = resume
        finalize = os.environ.get("TARGET_FINALIZE_PROVISION_REFERENCE", "")
        if not finalize and isinstance(policy, dict) and "finalizeProvisionReference" in policy:
            raise ValueError("Finalization must be selected by its explicit workflow input")
        if finalize:
            if not isinstance(policy, dict) or not re.fullmatch(r"[1-9][0-9]{0,17}-[1-9][0-9]{0,17}", finalize):
                raise ValueError("Finalization requires an exact completed provision run reference")
            policy["finalizeProvisionReference"] = finalize
            policy.setdefault("resumeFoundationReference", finalize)
        if (action in ("finalize", "update-hmi")) != bool(finalize):
            raise ValueError("Finalization requires its explicit operation and original provision reference")
        if action == "update-hmi" and not resume:
            raise ValueError("HMI replacement requires the separate original foundation reference")
        ssh_path = manifest_path.with_suffix(".pub")
        ssh_path.parent.mkdir(parents=True, exist_ok=True)
        ssh_path.write_text(os.environ["TARGET_SSH_PUBLIC_KEY"].strip(), encoding="utf-8")
        data["sshPublicKeyPath"] = str(ssh_path.resolve())
        document = validate(json.loads(os.environ["TARGET_CONTEXT_JSON"]), approved=True)
        write_json(context_path, document)
    write_json(manifest_path, data)


def check_provision(manifest_path, context_path):
    manifest = lifecycle.load_manifest(manifest_path)
    lifecycle.preparation_gates(manifest)
    validate(json.loads(context_path.read_text(encoding="utf-8")), approved=True)
    # Fail on missing bootstrap inputs before creating any paid foundations.
    lifecycle.parameters(manifest)
    if "fullDeployment" in manifest:
        lifecycle.preflight(manifest, private_access_pending=True)
    else:
        lifecycle.preflight(manifest)
    if manifest.get("fullDeployment", {}).get("finalizeProvisionReference"):
        from post_deploy import checked_site
        checked_site(manifest)
    elif lifecycle.az("group", "exists", "--name", lifecycle.GROUPS[0]):
        if lifecycle.az("vm", "list", "--resource-group", lifecycle.GROUPS[0]):
            raise ValueError("Provision does not replace running VMs; explicitly tear down the lab first")
    return manifest


def prepare_images(image_archive=None):
    if image_archive is not None and not image_archive.is_file():
        raise ValueError("Reviewed image archive does not exist")
    if image_archive is None:
        lifecycle.run([sys.executable, str(lifecycle.ROOT / "scripts" / "images.py"), "build"], capture=False)
    else:
        lifecycle.run(["docker", "image", "load", "--input", str(image_archive)], capture=False)
    for kind in ("runtime", "openplc"):
        lifecycle.run(["docker", "tag", f"target-{kind}:build", f"target-{kind}:test"])
    test_env = {**os.environ, "TARGET_RUNTIME_TEST_IMAGE": "target-runtime:test",
                "TARGET_OPENPLC_TEST_IMAGE": "target-openplc:test"}
    lifecycle.run([sys.executable, "-m", "pytest", "-m", "openplc"], capture=False, env=test_env)


def provision(manifest_path, context_path, image_archive=None):
    manifest = check_provision(manifest_path, context_path)
    if manifest.get("fullDeployment", {}).get("finalizeProvisionReference"):
        raise ValueError("Use explicit finalization; provision cannot redeploy an existing activated site")
    prepare_images(image_archive)
    lifecycle.deploy(manifest, "foundation")
    foundation = lifecycle.outputs()["foundation"]
    # The runner must regain its independently managed private connectivity after
    # foundation creation. Never open a public endpoint to make CI pass.
    for name in ("registry", "storageUrl", "cosmosUrl", "searchUrl", "dceEndpoint", "runtimeVaultUrl"):
        private_endpoint(foundation[name])
    lifecycle.run([sys.executable, str(lifecycle.ROOT / "scripts" / "images.py"), "publish",
                   "--manifest", str(manifest_path)], capture=False)
    digests = json.loads((lifecycle.ROOT / ".local" / "images.json").read_text(encoding="utf-8"))
    if set(digests) != {"runtimeImage", "openplcImage"}:
        raise ValueError("Image publication did not return both runtime digests")
    for name, digest in digests.items():
        if manifest.get(name) and manifest[name] != digest:
            raise ValueError(f"{name} differs from the reviewed digest; review new bits, do not overwrite the pin")
    effective = {**manifest, **digests}
    render(effective, foundation)
    effective_path = manifest_path.with_name(manifest_path.stem + ".provisioned.json")
    write_json(effective_path, effective)
    if "fullDeployment" in effective:
        import site_activation
        lifecycle.deploy(effective, "stage")
        receipt = site_activation.verify_runtime_secrets(effective)
        environment_receipt = effective_path.with_name(effective_path.stem + ".runtime-verification.json")
        write_json(environment_receipt, receipt)
        effective = {**effective, "prerequisites": {
            **effective["prerequisites"], "externalSecretBackupVerified": True}}
        write_json(effective_path, effective)
        lifecycle.gates(effective)
        site_activation.activate(effective, receipt)
        receipt["utilitySoftwareActivated"] = True
        write_json(environment_receipt, receipt)
    else:
        lifecycle.deploy(effective, "deploy")
    finish_configuration(effective_path, context_path)
    print("Provisioned from IaC, initialized reviewed seed/index and checked inventory/private DNS and TLS.")
    print("This is not full live acceptance; complete environment-specific checks. Preserve the manifest for teardown.")


def finish_configuration(effective_path, context_path):
    for script, args in (
        ("initialize_search.py", ["--manifest", str(effective_path)]),
        ("publish_context.py", [str(context_path), "--publish", "--manifest", str(effective_path)]),
        ("verify.py", ["--manifest", str(effective_path), "--private-network"]),
        ("site_health.py", ["--manifest", str(effective_path)]),
        ("verify_ingestion.py", ["--manifest", str(effective_path)]),
    ):
        lifecycle.run([sys.executable, str(lifecycle.ROOT / "scripts" / script), *args], capture=False)
    if "fullDeployment" in lifecycle.load_manifest(effective_path):
        lifecycle.run([sys.executable, str(lifecycle.ROOT / "scripts" / "operator_access.py"),
                       "--manifest", str(effective_path)], capture=False)


def finalize(manifest_path, context_path):
    from post_deploy import checked_site
    manifest = lifecycle.load_manifest(manifest_path)
    validate(json.loads(context_path.read_text(encoding="utf-8")), approved=True)
    effective = checked_site(manifest)
    effective_path = manifest_path.with_name(manifest_path.stem + ".finalized.json")
    write_json(effective_path, effective)
    finish_configuration(effective_path, context_path)
    print("Completed data configuration and private inventory checks without redeploying or restarting site VMs.")
    print("This is not full live acceptance; complete environment-specific checks.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["provision", "finalize", "teardown"])
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--context-file", type=Path)
    parser.add_argument("--image-archive", type=Path, help="Independent docker-save archive with both :build tags")
    parser.add_argument("--confirm")
    parser.add_argument("--github-inputs", "--github-environment", dest="github_inputs",
                        action="store_true", help="Read owner-authorized GitHub repository inputs")
    args = parser.parse_args()
    try:
        if args.action in ("provision", "finalize") and args.context_file is None:
            raise ValueError("Provision requires a reviewed --context-file")
        if args.github_inputs:
            github_inputs(args.action, args.manifest, args.context_file)
        if args.action == "teardown":
            lifecycle.destroy(lifecycle.load_manifest(args.manifest), args.confirm)
        elif args.action == "finalize":
            finalize(args.manifest, args.context_file)
        else:
            provision(args.manifest, args.context_file, args.image_archive)
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        print("No automatic rollback was attempted. Partial foundations can still bill; inspect and explicitly tear down.",
              file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
