"""Non-disruptive post-resume service, native protection and private ingestion checks."""
import argparse
import os
from pathlib import Path

import environment
import lifecycle
import native_security
from post_deploy import checked_site
import runner
import site_activation
import site_health
import verify_ingestion


def identities(manifest):
    return {role: site_activation.intended_vm(manifest, role)
            for role in site_activation.VM_NAMES}


def check(manifest):
    manifest = checked_site(manifest)
    before = identities(manifest)
    report = {
        "workflowSha": os.environ["GITHUB_WORKFLOW_SHA"],
        "runReference": runner.reference(),
        "originalProvisionReference": manifest["fullDeployment"]["finalizeProvisionReference"],
        "identityPrincipals": before,
        "humanControlVerified": False,
        "nativeSecurityEventIngestionVerified": False,
        "recoveryVerified": False,
    }
    path = Path(".local/recovery-receipt.json")
    environment.write_json(path, report)
    report["services"] = site_health.inspect_site(manifest)
    environment.write_json(path, report)
    report["nativeProtection"] = native_security.inspect(manifest)
    environment.write_json(path, report)
    report["privateIngestion"] = verify_ingestion.check(manifest)
    environment.write_json(path, report)
    if identities(manifest) != before:
        raise RuntimeError("VM identities changed during recovery verification; no acceptance")
    report["recoveryVerified"] = True
    environment.write_json(path, report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--github-inputs", action="store_true")
    args = parser.parse_args()
    if args.github_inputs:
        environment.github_inputs("finalize", args.manifest, Path(".local/recovery-context.json"))
    check(lifecycle.load_manifest(args.manifest))
