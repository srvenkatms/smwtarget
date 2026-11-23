"""Approved workspace staging and foundation-only trials; never fabricates acceptance."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import uuid

import environment
import lifecycle
import runner

CONFIRMATION = "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE"


def deployment_name(manifest):
    if "fullDeployment" in manifest:
        require_workspace_access_approval(manifest)
        approval = manifest["approvalReference"] + "/" + manifest["fullDeployment"]["workspaceGeneration"]
        return "smwtarget-full-" + hashlib.sha256(approval.encode()).hexdigest()[:16]
    approval = manifest["foundationTrial"]["approvalReference"]
    return "smwtarget-trial-" + hashlib.sha256(approval.encode()).hexdigest()[:16]


def workspace_bootstrap_name(manifest):
    return deployment_name(manifest) + "-workspace"


def workspace_name(manifest):
    if "fullDeployment" in manifest:
        naming = manifest
        if manifest["fullDeployment"].get("resumeFoundationReference"):
            naming = original_foundation_manifest(manifest)
        return "law-target-full-" + deployment_name(naming).rsplit("-", 1)[1][:13]
    return "law-target-trial-" + hashlib.sha256(
        manifest["foundationTrial"]["approvalReference"].encode()).hexdigest()[:13]


def original_foundation_manifest(manifest):
    policy = dict(manifest["fullDeployment"])
    policy["workspaceGeneration"] = policy.pop("resumeFoundationReference")
    return {**manifest, "fullDeployment": policy}


def assert_resumable_foundation(manifest):
    environment.authorize_github()
    require_workspace_access_approval(manifest)
    original = original_foundation_manifest(manifest)
    reference = original["fullDeployment"]["workspaceGeneration"]
    completed_failed_run(reference)
    lifecycle.context()
    name = workspace_name(original)
    workspace_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
                    f"/providers/Microsoft.OperationalInsights/workspaces/{name}")
    bootstrap = lifecycle.az("deployment", "sub", "show", "--name", workspace_bootstrap_name(original))
    properties = bootstrap.get("properties", {})
    outputs = properties.get("outputs", {})
    if (properties.get("provisioningState") != "Succeeded"
            or outputs.get("workspaceId", {}).get("value") != workspace_id
            or outputs.get("runReference", {}).get("value") != reference
            or outputs.get("approvalReference", {}).get("value") != manifest["approvalReference"]):
        raise ValueError("Foundation recovery bootstrap does not match the failed generation and approval")
    prior = lifecycle.az("deployment", "sub", "show", "--name", "smwtarget-phase1")["properties"]
    expected = {"deploySite": False, "foundationWorkspaceName": name,
                "approvalReference": manifest["approvalReference"],
                "runtimeVaultResourceId": lifecycle.runtime_vault(manifest),
                "enableSentinel": manifest.get("enableSentinel", False)}
    if (prior.get("provisioningState") not in ("Failed", "Succeeded") or any(
            prior.get("parameters", {}).get(key, {}).get("value") != value for key, value in expected.items())):
        raise ValueError("Foundation recovery requires the original failed run's settled foundation-only ARM deployment")
    for group in lifecycle.GROUPS:
        details = lifecycle.az("group", "show", "--name", group)
        lifecycle.assert_owned(details)
        if details.get("tags", {}).get("approval") != manifest["approvalReference"]:
            raise ValueError("Foundation recovery group has another approval")
        if lifecycle.az("vm", "list", "--resource-group", group):
            raise ValueError("Foundation recovery cannot replace or adopt existing VMs")
    workspaces = lifecycle.az("monitor", "log-analytics", "workspace", "list",
                              "--resource-group", lifecycle.GROUPS[1])
    if len(workspaces) != 1 or workspaces[0].get("id", "").casefold() != workspace_id.casefold():
        raise ValueError("Foundation recovery requires only the original workspace; no purge or replacement")
    if (not workspace_access_ready(workspace_id)
            or (manifest.get("enableSentinel") and not sentinel_access_ready())):
        raise ValueError("Foundation recovery requires the existing exact scoped grants; no automatic expansion")
    return workspace_id


def completed_failed_run(reference):
    environment.authorize_github()
    if not re.fullmatch(r"[1-9][0-9]{0,17}-[1-9][0-9]{0,17}", reference) or reference == runner.reference():
        raise ValueError("Foundation recovery requires a different, completed failed run")
    run_id, attempt = reference.split("-")
    read_token = os.environ.get("TARGET_RUN_READ_TOKEN")
    if not read_token:
        raise ValueError("Foundation recovery requires the workflow's read-only Actions metadata token")
    run = json.loads(lifecycle.run(["gh", "api", f"repos/{runner.REPO}/actions/runs/{run_id}"],
                                   env={**os.environ, "GH_TOKEN": read_token}))
    if (run.get("event") != "workflow_dispatch" or run.get("head_branch") != "main"
            or run.get("path") != ".github/workflows/environment.yml"
            or run.get("status") != "completed" or run.get("conclusion") != "failure"
            or run.get("run_attempt") != int(attempt) or run.get("actor", {}).get("id") != 66653353
            or run.get("triggering_actor", {}).get("id") != 66653353
            or run.get("repository", {}).get("full_name") != runner.REPO
            or run.get("repository", {}).get("private") is not True):
        raise ValueError("Foundation recovery requires the exact completed failed owner/main/private run")
    return run


def assert_fresh(manifest, *, workspace_bootstrapped=False, expected_reference=None):
    full = "fullDeployment" in manifest
    history = lifecycle.az("deployment", "sub", "list")
    if not full and any(item["name"] == deployment_name(manifest) for item in history):
        raise ValueError("This single-use trial approval already has a deployment attempt; no repeat spending")
    bootstrap_exists = any(item["name"] == workspace_bootstrap_name(manifest) for item in history)
    if not workspace_bootstrapped and bootstrap_exists:
        raise ValueError("This single-use trial approval already has a workspace bootstrap; no repeat spending")
    workspace_id = None
    if workspace_bootstrapped:
        expected_reference = expected_reference or runner.reference()
    if workspace_bootstrapped:
        if not bootstrap_exists:
            raise ValueError("Completed workspace bootstrap required before continuing this trial")
        bootstrap = lifecycle.az("deployment", "sub", "show", "--name", workspace_bootstrap_name(manifest))
        properties = bootstrap.get("properties", {})
        outputs = properties.get("outputs", {})
        workspace_id = outputs.get("workspaceId", {}).get("value", "")
        prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/providers/Microsoft.OperationalInsights/workspaces/"
        if (properties.get("provisioningState") != "Succeeded"
                or outputs.get("runReference", {}).get("value") != expected_reference
                or outputs.get("approvalReference", {}).get("value") != manifest["approvalReference"]
                or workspace_id != prefix + workspace_name(manifest)):
            raise ValueError("Workspace bootstrap must belong to this exact admitted trial and approval")
    for group in lifecycle.GROUPS:
        if lifecycle.az("group", "exists", "--name", group):
            if not workspace_bootstrapped or group != lifecycle.GROUPS[1]:
                raise ValueError("Foundation trial requires absent lab groups; never reuse an existing environment")
            details = lifecycle.az("group", "show", "--name", group)
            lifecycle.assert_owned(details)
            if (details.get("tags", {}).get("targetRun" if full else "foundationTrial") != expected_reference
                    or details.get("tags", {}).get("approval") != manifest["approvalReference"]):
                raise ValueError("Workspace group belongs to another trial or approval")
            resources = lifecycle.az("resource", "list", "--resource-group", group)
            if len(resources) != 1 or resources[0].get("id", "").casefold() != workspace_id.casefold():
                raise ValueError("Only this trial's single workspace may exist before foundation continuation")
        elif workspace_bootstrapped and group == lifecycle.GROUPS[1]:
            raise ValueError("Bootstrapped workspace group is missing")
    return workspace_id


def workspace_role_id():
    subscription = f"/subscriptions/{lifecycle.SUBSCRIPTION}"
    role = uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
                     subscription + "-smwtarget-workspace-link-authorization-v1")
    return f"{subscription}/providers/Microsoft.Authorization/roleDefinitions/{role}"


def workspace_access_ready(workspace_id, *, effective=False):
    return scoped_access_ready(workspace_id, workspace_role_id(),
                               "Microsoft.OperationalInsights/workspaces/sharedKeys/action",
                               effective=effective)


def sentinel_role_id():
    subscription = f"/subscriptions/{lifecycle.SUBSCRIPTION}"
    role = uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
                     subscription + "-smwtarget-sentinel-solution-authorization-v1")
    return f"{subscription}/providers/Microsoft.Authorization/roleDefinitions/{role}"


def sentinel_access_ready(*, effective=False):
    scope = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
    return scoped_access_ready(scope, sentinel_role_id(), "Microsoft.OperationsManagement/solutions/write",
                               effective=effective)


def scoped_access_ready(scope, role_id, action, *, effective=False):
    principal = "6892a1c3-916a-4ea4-8b2c-8950f8980bac"
    grants = lifecycle.az("role", "assignment", "list", "--scope", scope,
                          "--fill-principal-name", "false", "--fill-role-definition-name", "false")
    found = [grant for grant in grants
             if grant.get("scope", "").casefold() == scope.casefold()
             and grant.get("principalId") == principal
             and grant.get("roleDefinitionId", "").casefold() == role_id.casefold()]
    if not found:
        return False
    definitions = lifecycle.az("role", "definition", "list", "--name", role_id.rsplit("/", 1)[1])
    expected = [{"actions": [action],
                 "notActions": [], "dataActions": [], "notDataActions": []}]
    permissions = definitions[0].get("permissions") if len(definitions) == 1 else None
    if isinstance(permissions, list) and all(isinstance(item, dict) for item in permissions):
        permissions = [{key: value for key, value in permission.items()
                        if key not in ("condition", "conditionVersion") or value is not None}
                       for permission in permissions]
    if permissions != expected:
        raise ValueError("Scoped authorization role must contain only the approved single action")
    if effective:
        permissions = lifecycle.az(
            "rest", "--method", "get", "--url",
            f"https://management.azure.com{scope}/providers/Microsoft.Authorization/permissions?api-version=2015-07-01")
        return any(action in item.get("actions", []) and not item.get("notActions")
                   for item in permissions.get("value", []))
    return True


def bootstrap_workspace(manifest):
    require_workspace_access_approval(manifest)
    full = "fullDeployment" in manifest
    if full and manifest["fullDeployment"].get("resumeFoundationReference"):
        lifecycle.preparation_gates(manifest)
        assert_resumable_foundation(manifest)
        print("Verified original failed foundation; preserving its workspace and existing scoped grants.",
              flush=True)
        return
    if full:
        lifecycle.preparation_gates(manifest)
        lifecycle.context()
        assert_fresh(manifest)
    values = {
        "allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
        "location": manifest["location"], "approvalReference": manifest["approvalReference"],
        "foundationTrialReference": "" if full else runner.reference(),
        "workspaceName": workspace_name(manifest),
    }
    if full:
        values["fullDeploymentReference"] = runner.reference()
    with tempfile.TemporaryDirectory(prefix="target-workspace-") as directory:
        path = Path(directory) / "parameters.json"
        environment.write_json(path, {"parameters": {key: {"value": value} for key, value in values.items()}})
        lifecycle.az("deployment", "sub", "create", "--name", workspace_bootstrap_name(manifest),
                     "--location", manifest["location"],
                     "--template-file", str(lifecycle.bicep_template("workspace-bootstrap")),
                     "--parameters", f"@{path}")
    workspace_id = assert_fresh(manifest, workspace_bootstrapped=True)
    print("Workspace bootstrapped; waiting up to 20 minutes for approved scoped administrator grants.",
          flush=True)
    deadline = time.monotonic() + 1200
    while (not workspace_access_ready(workspace_id, effective=True)
           or (manifest.get("enableSentinel") and not sentinel_access_ready(effective=True))):
        lifecycle.preparation_gates(manifest) if full else gates(manifest)
        if time.monotonic() >= deadline:
            raise RuntimeError("Approved scoped administrator grants not effective; no foundation continuation")
        time.sleep(15)


def grant_workspace_access(manifest, run_reference):
    lifecycle.gates(manifest, private_access_pending=True) if "fullDeployment" in manifest else gates(manifest)
    require_workspace_access_approval(manifest)
    if not re.fullmatch(r"[1-9][0-9]{0,17}-[1-9][0-9]{0,17}", run_reference or ""):
        raise ValueError("Exact admitted trial run ID-attempt required")
    run_id, attempt = run_reference.split("-")
    run = json.loads(lifecycle.run(["gh", "api", f"repos/{runner.REPO}/actions/runs/{run_id}"]))
    if (run.get("event") != "workflow_dispatch" or run.get("head_branch") != "main"
            or run.get("path") != ".github/workflows/environment.yml"
            or run.get("status") != "in_progress" or run.get("run_attempt") != int(attempt)
            or run.get("actor", {}).get("id") != 66653353
            or run.get("repository", {}).get("full_name") != runner.REPO
            or run.get("repository", {}).get("private") is not True):
        raise ValueError("Administrator grant requires the active owner/main/private trial")
    account = lifecycle.context()
    if account["user"]["type"] != "user":
        raise ValueError("Workspace-only grant requires the approved administrator's existing Azure context")
    workspace_id = assert_fresh(manifest, workspace_bootstrapped=True, expected_reference=run_reference)
    lifecycle.az("deployment", "sub", "create", "--name", "smwtarget-workspace-access",
                 "--location", manifest["location"],
                 "--template-file", str(lifecycle.bicep_template("workspace-access")),
                 "--parameters", f"allowedTenantId={lifecycle.TENANT}",
                 f"allowedSubscriptionId={lifecycle.SUBSCRIPTION}", "grantAccess=true",
                 f"enableSentinel={str(manifest.get('enableSentinel', False)).lower()}",
                 f"workspaceName={workspace_name(manifest)}")
    deadline = time.monotonic() + 180
    while (not workspace_access_ready(workspace_id)
           or (manifest.get("enableSentinel") and not sentinel_access_ready())):
        if time.monotonic() >= deadline:
            raise RuntimeError("Scoped assignments were not independently observed after administrator Bicep")
        time.sleep(10)
    print("Approved single-action grants verified at their exact scopes; no workspace keys retrieved.")


def require_workspace_access_approval(manifest):
    full = "fullDeployment" in manifest
    if full and "foundationTrial" in manifest:
        raise ValueError("Full deployment and foundation-only trial admissions cannot be combined")
    policy = manifest.get("fullDeployment" if full else "foundationTrial", {})
    if not isinstance(policy, dict):
        raise ValueError("Workspace staging approval policy must be an object")
    reference = policy.get("workspaceAccessApprovalReference")
    if not isinstance(reference, str) or not reference.strip():
        raise ValueError("Explicit workspace-only DCR key-action approval reference required")
    naming = policy.get("workspaceNamingApprovalReference")
    if not isinstance(naming, str) or not naming.strip():
        raise ValueError("Explicit trial-specific workspace naming approval reference required")
    if full and not re.fullmatch(r"[a-zA-Z0-9-]{1,64}", policy.get("workspaceGeneration", "")):
        raise ValueError("Full deployment requires an explicit immutable workspaceGeneration")
    if full and "resumeFoundationReference" in policy and (
            not isinstance(policy["resumeFoundationReference"], str) or not re.fullmatch(
                r"[1-9][0-9]{0,17}-[1-9][0-9]{0,17}", policy["resumeFoundationReference"])):
        raise ValueError("Foundation recovery requires an exact failed full run reference")
    if manifest.get("enableSentinel") and (
            not full or not isinstance(policy.get("sentinelAccessApprovalReference"), str)
            or not policy["sentinelAccessApprovalReference"].strip()):
        raise ValueError("Explicit data-group-only Sentinel solution-write approval reference required")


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
        lifecycle.validate_approval_reference(manifest)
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


def assert_human_vpn_disabled(gateways):
    if len(gateways) != 1:
        raise RuntimeError("Exactly one cloud gateway required for the foundation trial")
    configuration = gateways[0].get("vpnClientConfiguration")
    if configuration is None:
        return
    if not isinstance(configuration, dict):
        raise RuntimeError("Malformed human VPN configuration; cannot verify it is disabled")
    for key, value in configuration.items():
        if value is None or value == [] or value == {}:
            continue
        if (key == "vpnClientProtocols" and isinstance(value, list)
                and all(protocol in ("OpenVPN", "IkeV2") for protocol in value)):
            continue
        raise RuntimeError("Human VPN must remain disabled throughout the foundation trial")


def create(path):
    manifest = prepare(path)
    bootstrap_workspace(manifest)
    lifecycle.deploy(manifest, "foundation", foundation_trial=True, workspace_bootstrapped=True)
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
    assert_human_vpn_disabled(gateways)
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
    parser.add_argument("operation", choices=["prepare", "admit", "create", "cleanup", "manual-cleanup",
                                             "grant-workspace-access"])
    parser.add_argument("--manifest", type=Path, default=Path(".local/foundation-trial.json"))
    parser.add_argument("--run-reference")
    args = parser.parse_args()
    try:
        if args.operation == "grant-workspace-access":
            grant_workspace_access(json.loads(args.manifest.read_text()), args.run_reference)
        elif args.operation in ("cleanup", "manual-cleanup"):
            cleanup(manual=args.operation == "manual-cleanup")
        else:
            {"prepare": prepare, "admit": admit, "create": create}[args.operation](args.manifest)
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        print("Failed cleanup can leave billable resources. Budget alerts are not a hard cap.", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
