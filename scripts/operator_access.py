"""Trust only the reviewed public HMI CA on the owned Windows operations desktop."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import environment
import lifecycle
import runner
import site_activation
from restore_runtime_secrets import checked_record


def public_certificate():
    record, _ = checked_record()
    certificate = x509.load_pem_x509_certificate(record["hmi"]["ca.pem"].encode())
    der = certificate.public_bytes(serialization.Encoding.DER)
    return base64.b64encode(der).decode(), hashlib.sha256(der).hexdigest()


def configure(manifest):
    lifecycle.gates(manifest)
    lifecycle.context()
    site_activation.intended_vm(manifest, "operator")
    certificate, digest = public_certificate()
    reference = runner.reference()
    runner.deploy_template("site-command.bicep", f"operator-trust-{reference}", {
        "location": manifest["location"], "vmName": "vm-tgt-operator",
        "operation": "trust-hmi-ca", "runReference": reference,
        "publicCertificateBase64": certificate, "publicCertificateSha256": digest,
    }, resource_group=lifecycle.GROUPS[0])
    command = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                           "--vm-name", "vm-tgt-operator", "--name", f"target-trust-hmi-ca-{reference}",
                           "--expand", "instanceView")
    view = command.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError("Operations desktop public-CA trust/HTTPS verification failed")
    result = json.loads(view.get("output", "null"))
    if (not isinstance(result, dict) or result.get("role") != "operator"
            or result.get("operation") != "trust-hmi-ca" or result.get("publicCaSha256") != digest
            or result.get("trusted") is not True or result.get("verifiedHttps") is not True
            or result.get("humanSignInVerified") is not False):
        raise ValueError("Windows did not prove the exact reviewed public CA and private HTTPS connection")
    print(json.dumps({"operatorHttpsTrust": result}), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--github-inputs", action="store_true")
    args = parser.parse_args()
    if args.github_inputs:
        from post_deploy import checked_site
        environment.github_inputs("finalize", args.manifest, Path(".local/operator-context.json"))
        manifest = checked_site(lifecycle.load_manifest(args.manifest))
    else:
        manifest = lifecycle.load_manifest(args.manifest)
    result = configure(manifest)
    if args.github_inputs:
        environment.write_json(Path(".local/operator-https-receipt.json"), {
            "workflowSha": os.environ["GITHUB_WORKFLOW_SHA"],
            "runReference": runner.reference(),
            "originalProvisionReference": manifest["fullDeployment"]["finalizeProvisionReference"],
            "verification": result,
        })


if __name__ == "__main__":
    main()
