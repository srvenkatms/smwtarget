"""Explicitly approved foundation-only trial; never sets full-lab acceptance flags."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

import environment
import lifecycle
import runner

CONFIRMATION = "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE"


def deployment_name(manifest):
    approval = manifest["foundationTrial"]["approvalReference"]
    return "smwtarget-trial-" + hashlib.sha256(approval.encode()).hexdigest()[:16]


def assert_fresh(manifest):
    if any(item["name"] == deployment_name(manifest)
           for item in lifecycle.az("deployment", "sub", "list")):
        raise ValueError("This single-use trial approval already has a deployment attempt; no repeat spending")
    for group in lifecycle.GROUPS:
        if lifecycle.az("group", "exists", "--name", group):
            raise ValueError("Foundation trial requires absent lab groups; never reuse an existing environment")


def gates(manifest, *, cleanup=False):
    if (manifest.get("tenantId") != lifecycle.TENANT
            or manifest.get("subscriptionId") != lifecycle.SUBSCRIPTION
            or manifest.get("resourceGroups") != lifecycle.GROUPS
            or manifest.get("location") != "westus3"):
        raise ValueError("Foundation trial must use the exact approved Target context")
    trial = manifest.get("foundationTrial", {})
    if (trial.get("scope") != "foundation-only" or trial.get("plannedHours") != 8
            or trial.get("planningAllowanceUsd") != 75 or trial.get("hardCap") is not False
            or trial.get("lossConfirmation") != CONFIRMATION
            or not trial.get("approvalReference")):
        raise ValueError("Explicit foundation-only eight-hour/$75/loss approval required")
    if manifest.get("enableSentinel") is not False:
        raise ValueError("Foundation trial cannot enable Sentinel")
    if not cleanup:
        deadline = datetime.fromisoformat(trial["startBefore"].replace("Z", "+00:00"))
        if not deadline.tzinfo or datetime.now(timezone.utc) >= deadline:
            raise ValueError("Foundation trial spending approval has expired")
    if (manifest.get("budgetAmount") != 1500 or manifest.get("budgetPeriod") != "Monthly"
            or not manifest.get("budgetPeriodConfirmation") or not manifest.get("approvalReference")):
        raise ValueError("Confirmed monthly budget and approval references required")
    emails = manifest.get("budgetContactEmails")
    if not isinstance(emails, list) or not emails or any(
            not isinstance(email, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
            for email in emails):
        raise ValueError("Approved trial notification recipients required")
    start = datetime.fromisoformat(manifest["budgetStartDate"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(manifest["budgetEndDate"].replace("Z", "+00:00"))
    if not start.tzinfo or not end.tzinfo or start.day != 1 or end <= start:
        raise ValueError("Valid timezone-qualified budget period required")
    if not cleanup and not start <= datetime.now(timezone.utc) < end:
        raise ValueError("Trial must start during the approved budget reporting period")
    for key in ("operatorGroupObjectId", "administratorGroupObjectId", "publisherObjectId"):
        if not re.fullmatch(r"[a-fA-F0-9-]{36}", manifest.get(key, "")):
            raise ValueError(f"Existing reviewed group required: {key}")
    lifecycle.runtime_vault(manifest)
    return manifest


def materialize(path):
    environment.authorize_github()
    manifest = json.loads(os.environ["TARGET_FOUNDATION_TRIAL_JSON"])
    gates(manifest)
    key = path.with_suffix(".pub")
    key.parent.mkdir(parents=True, exist_ok=True)
    key.write_text(os.environ["TARGET_SSH_PUBLIC_KEY"].strip(), encoding="utf-8")
    manifest["sshPublicKeyPath"] = str(key.resolve())
    environment.write_json(path, manifest)
    return manifest


def prepare(path):
    environment.authorize_github()
    runner.reference()
    manifest = materialize(path)
    lifecycle.preflight(manifest, foundation_trial=True)
    runner.check_quota(manifest)
    if any(item["name"] == "swutgt-phase1" for item in lifecycle.az("consumption", "budget", "list")):
        raise ValueError("Existing same-name budget requires separate ownership review")
    lifecycle.parameters(manifest)
    return manifest


def admit(path):
    prepare(path)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write(f"admitted={runner.reference()}\n")


def create(path):
    manifest = prepare(path)
    lifecycle.deploy(manifest, "foundation", foundation_trial=True)
    foundation = lifecycle.outputs(deployment_name(manifest))["foundation"]
    runner.deploy_template("runner.bicep", f"runner-{runner.reference()}", {
        "location": manifest["location"], "runReference": runner.reference(),
        "linuxImageVersion": manifest["linuxImageVersion"],
        "sshPublicKey": Path(manifest["sshPublicKeyPath"]).read_text().strip(),
        "customData": runner.cloud_init(foundation, foundation_trial=True),
        "approvalReference": manifest["approvalReference"],
    })
    runner.command_deployment(manifest, "ready")
    gateways = lifecycle.az("network", "vnet-gateway", "list",
                           "--resource-group", lifecycle.GROUPS[2])
    if len(gateways) != 1 or gateways[0].get("vpnClientConfiguration"):
        raise RuntimeError("Human VPN must remain disabled throughout the foundation trial")
    deadline = time.monotonic() + 900
    while True:
        connections = [connection for group in (lifecycle.GROUPS[0], lifecycle.GROUPS[2])
                       for connection in lifecycle.az("network", "vpn-connection", "list",
                                                       "--resource-group", group)]
        if len(connections) == 2 and all(c.get("connectionStatus") == "Connected" for c in connections):
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("Both foundation tunnel directions did not connect within 15 minutes")
        time.sleep(30)
    tokens = {name: lifecycle.az("account", "get-access-token", "--resource", resource)["accessToken"]
              for name, resource in {
                  "blob": "https://storage.azure.com/",
                  "cosmos": "https://cosmos.azure.com",
                  "search": "https://search.azure.com",
              }.items()}
    runner.deploy_template("runner-command.bicep", f"runner-verify-{runner.reference()}", {
        "location": manifest["location"], "vmName": runner.names()["Microsoft.Compute/virtualMachines"],
        "operation": "verify-foundation", "runnerName": runner.runner_name(),
        "verificationTokens": tokens,
    })
    command = lifecycle.az("vm", "run-command", "show", "--resource-group", runner.GROUP,
                           "--vm-name", runner.names()["Microsoft.Compute/virtualMachines"],
                           "--name", "target-verify-foundation", "--expand", "instanceView")
    view = command.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError("Private foundation verification failed; guest output is not echoed")
    runner.verify_management_network()
    environment.write_json(lifecycle.ROOT / ".local" / "foundation-trial-receipt.json", {
        "workflowSha": os.environ["GITHUB_WORKFLOW_SHA"], "runReference": runner.reference(),
        "privateDnsTlsAndPublisherReads": "passed", "humanVpnEnabled": False,
        "utilityVmsDeployed": False, "runtimeSecretValuesRead": False,
        "liveUtilityAcceptance": False, "hardCostCap": False,
    })
    print("Private foundation checks passed; no utility VM or human-VPN acceptance is claimed.")


def manual_cleanup_reference():
    if os.environ.get("TARGET_LOSS_CONFIRMATION") != CONFIRMATION:
        raise ValueError("Manual teardown requires exact evidence-loss confirmation")
    expected = os.environ.get("TARGET_TRIAL_REFERENCE", "")
    if not re.fullmatch(r"[1-9][0-9]{0,17}-[1-9][0-9]{0,17}", expected):
        raise ValueError("Manual teardown requires the original trial run ID-attempt")
    run_id, attempt = expected.split("-")
    original = json.loads(lifecycle.run([
        "gh", "api", f"repos/{runner.REPO}/actions/runs/{run_id}"]))
    if (original.get("id") != int(run_id) or original.get("event") != "workflow_dispatch"
            or original.get("path") != ".github/workflows/environment.yml"
            or original.get("head_branch") != "main" or original.get("status") != "completed"
            or original.get("repository", {}).get("full_name") != runner.REPO
            or original.get("repository", {}).get("private") is not True
            or original.get("actor", {}).get("id") != 66653353
            or type(original.get("run_attempt")) is not int
            or original["run_attempt"] < int(attempt)):
        raise ValueError("Original owner-triggered workflow must be completed before manual teardown")
    return expected


def cleanup(*, manual=False):
    environment.authorize_github()
    current = runner.reference()
    expected = manual_cleanup_reference() if manual else os.environ.get("TARGET_TRIAL_REFERENCE", "")
    if not manual and (not re.fullmatch(re.escape(os.environ["GITHUB_RUN_ID"]) + r"-[1-9][0-9]{0,17}", expected)
            or int(expected.rsplit("-", 1)[1]) > int(os.environ["GITHUB_RUN_ATTEMPT"])):
        raise ValueError("Cleanup requires the admitted attempt from this workflow run")
    manifest = json.loads(os.environ["TARGET_FOUNDATION_TRIAL_JSON"])
    gates(manifest, cleanup=True)
    lifecycle.context()
    for group in lifecycle.GROUPS:
        if lifecycle.az("group", "exists", "--name", group):
            details = lifecycle.az("group", "show", "--name", group)
            lifecycle.assert_owned(details)
            if details.get("tags", {}).get("foundationTrial") != expected:
                raise ValueError("Refusing trial cleanup of another run's resource group")
    lifecycle.destroy(manifest, manifest["foundationTrial"]["lossConfirmation"])
    environment.write_json(lifecycle.ROOT / ".local" / "foundation-trial-cleanup.json", {
        "workflowSha": os.environ["GITHUB_WORKFLOW_SHA"], "runReference": expected,
        "cleanupAttempt": current,
        "manualFallback": manual,
        "managedGroupsAndBudgetVerifiedAbsent": True, "retainedVaultAndAuthenticationDeleted": False,
        "workspacePurgePerformed": False,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["prepare", "admit", "create", "cleanup", "manual-cleanup"])
    parser.add_argument("--manifest", type=Path, default=Path(".local/foundation-trial.json"))
    args = parser.parse_args()
    try:
        if args.operation in ("cleanup", "manual-cleanup"):
            cleanup(manual=args.operation == "manual-cleanup")
        else:
            {"prepare": prepare, "admit": admit, "create": create}[args.operation](args.manifest)
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        print("Failed cleanup can leave billable resources. The $75 allowance is not a hard cap.", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
