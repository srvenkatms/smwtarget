"""Read the owned Windows VM's actual Entra device-authentication and RDP state."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import uuid

import environment
import lifecycle
from post_deploy import checked_site
import runner
import site_activation


def validate(report):
    fields = {"role", "operation", "computerName", "azureAdJoined", "tenantId",
              "deviceIdSha256", "deviceAuthStatus", "termServiceRunning",
              "remoteDesktopEnabled", "nlaRequired", "humanSignInVerified",
              "deviceKeySignTest", "deviceCertificateValidNow", "deviceCertificateValidThrough"}
    if (not isinstance(report, dict) or set(report) != fields
            or report["role"] != "operator" or report["operation"] != "diagnose-operator-login"
            or report["computerName"] != "vm-tgt-operator"
            or any(type(report[key]) is not bool for key in (
                "azureAdJoined", "termServiceRunning", "remoteDesktopEnabled", "nlaRequired"))
            or report["humanSignInVerified"] is not False
            or report["deviceAuthStatus"] not in ("SUCCESS", "FAILED", "NOT_REPORTED")
            or report["deviceKeySignTest"] not in ("PASSED", "FAILED", "NOT_REPORTED")):
        raise ValueError("Unsupported operator diagnostic shape; output withheld")
    if report["azureAdJoined"]:
        if (not isinstance(report["tenantId"], str)
                or str(uuid.UUID(report["tenantId"])) != report["tenantId"]
                or not isinstance(report["deviceIdSha256"], str)
                or not re.fullmatch("[a-f0-9]{64}", report["deviceIdSha256"])):
            raise ValueError("Invalid joined-device diagnostic; output withheld")
    elif report["tenantId"] is not None or report["deviceIdSha256"] is not None:
        raise ValueError("Unjoined device cannot claim a tenant/device binding")
    if report["deviceCertificateValidNow"] is None:
        if report["deviceCertificateValidThrough"] is not None:
            raise ValueError("Unreported certificate validity cannot claim an expiration")
    elif (type(report["deviceCertificateValidNow"]) is not bool
          or not isinstance(report["deviceCertificateValidThrough"], str)
          or datetime.fromisoformat(report["deviceCertificateValidThrough"]).tzinfo is None):
        raise ValueError("Invalid device-certificate diagnostic")
    return report


def inspect(manifest):
    manifest = checked_site(manifest)
    principal = site_activation.intended_vm(manifest, "operator")
    reference = runner.reference()
    runner.deploy_template("site-command.bicep", f"operator-login-diagnostic-{reference}", {
        "location": manifest["location"], "vmName": "vm-tgt-operator",
        "operation": "diagnose-operator-login", "runReference": reference,
    }, resource_group=lifecycle.GROUPS[0])
    result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                          "--vm-name", "vm-tgt-operator",
                          "--name", f"target-diagnose-operator-login-{reference}", "--expand", "instanceView")
    view = result.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError("Read-only Windows device-authentication diagnostic failed; no repair attempted")
    report = validate(json.loads(view.get("output", "null")))
    if site_activation.intended_vm(manifest, "operator") != principal:
        raise RuntimeError("Operator identity changed during diagnostic; output withheld")
    receipt = {"workflowSha": os.environ["GITHUB_WORKFLOW_SHA"], "runReference": reference,
               "originalProvisionReference": manifest["fullDeployment"]["finalizeProvisionReference"],
               "identityPrincipal": principal, "diagnostic": report,
               "expectedTenantMatched": report["tenantId"] == lifecycle.TENANT,
               "humanSignInVerified": False}
    environment.write_json(Path(".local/operator-login-diagnostic.json"), receipt)
    print(json.dumps(receipt))
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--github-inputs", action="store_true")
    args = parser.parse_args()
    if args.github_inputs:
        environment.github_inputs("finalize", args.manifest, Path(".local/operator-login-context.json"))
    inspect(lifecycle.load_manifest(args.manifest))
