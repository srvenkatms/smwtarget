"""Explicit-context Phase 1 lifecycle. Never logs in or changes shared defaults."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import bicep_artifacts
from target_profile import load_target

ROOT = Path(__file__).resolve().parents[1]
CONFIG = load_target(ROOT / "config" / "environment.json")
SUBSCRIPTION = CONFIG["subscriptionId"]
TENANT = CONFIG["tenantId"]
GROUPS = CONFIG["resourceGroups"]
APPROVALS = (
    "costEstimateReviewed", "regionSkuQuotaValidated", "networkRangesReviewed",
    "vpnAppAssignmentAndMfaVerified", "windowsServerEntraPrerequisitesVerified",
    "externalSecretBackupVerified", "providerRegistrationAndRbacVerified",
    "nativeAgentEgressReviewed",
)


def replacement_binding_path():
    return ROOT / ".local" / "replacement-active.json"


def guard_azure_command(args):
    if Path(args[0]).stem.casefold() != "az":
        return
    command = []
    for argument in args[1:]:
        if argument.startswith("-"):
            break
        command.append(argument)
    if tuple(command) in (("deployment", "sub", "create"), ("deployment", "sub", "what-if"),
                           ("deployment", "group", "create"), ("deployment", "group", "what-if")):
        if [arg for arg in args if arg.startswith("--template-")] != ["--template-file"]:
            raise ValueError("Infrastructure deployment requires a repository Bicep template or verified build artifact")
        index = args.index("--template-file") + 1
        if index >= len(args) or Path(args[index]).resolve() not in {
                bicep_template(name).resolve() for name in bicep_artifacts.TEMPLATES}:
            raise ValueError("Only repository Bicep entry points or their verified Actions build may deploy resources")
        if replacement_binding_path().exists() and Path(args[index]).resolve() in {
                bicep_template(name).resolve() for name in ("main", "site-command", "hmi-update", "evidence-portal")}:
            raise ValueError("Superseded four-VM deployments/commands are blocked by the active replacement binding")
        return
    if command == ["rest"]:
        flags = [arg for arg in args[2:] if arg.startswith("-")]
        if args.count("--method") != 1 or any(flag not in {
                "--method", "--url", "--subscription", "--only-show-errors", "-o", "--output", "--query"
        } for flag in flags) or args.index("--method") + 1 >= len(args):
            raise ValueError("Azure REST requires one explicit read-only --method; mutations belong in Bicep")
        method = args[args.index("--method") + 1].casefold()
        if method not in ("get", "head"):
            raise ValueError("Azure REST mutations must be represented in Bicep, not imperative scripts")
        return
    if tuple(command) in (("acr", "login"), ("role", "assignment", "delete"),
                           ("group", "delete"), ("consumption", "budget", "delete"),
                           ("resource", "delete"), ("account", "get-access-token")):
        return
    if tuple(command) in (("vm", "deallocate"), ("vm", "start"), ("vm", "get-instance-view")):
        if args.count("--ids") != 1:
            raise ValueError("VM power operations require one exact utility VM ID")
        index = args.index("--ids") + 1
        if index >= len(args):
            raise ValueError("VM power operations require one exact utility VM ID")
        identifier = args[index]
        prefix = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUPS[0]}/providers/Microsoft.Compute/virtualMachines/"
        if command == ["vm", "start"] and replacement_binding_path().exists() and (
                identifier.casefold() in {(prefix + "vm-tgt-" + role).casefold() for role in ("hmi", "gateway")}):
            raise ValueError("VM power operations cannot start a superseded retained HMI/gateway generation")
        names = {"vm-tgt-" + role for role in ("plant", "hmi", "operator", "gateway")}
        names.update(f"vm-tgt-{role}-r{generation}"
                     for role in ("hmi", "gateway") for generation in (1, 2, 3))
        if identifier.casefold() not in {(prefix + name).casefold() for name in names}:
            raise ValueError("VM power operations require an exact Target original or replacement VM name")
        return
    if command and command[-1] in {
            "show", "list", "exists", "list-skus", "list-usage", "list-effective-nsg",
            "show-effective-route-table", "version"}:
        return
    raise ValueError("Azure infrastructure/settings mutations must use Bicep; no imperative create/update path")


def run(args, capture=True, env=None):
    guard_azure_command(args)
    executable = shutil.which(args[0])
    if not executable:
        raise RuntimeError(f"Required tool missing: {args[0]}")
    result = subprocess.run([executable, *args[1:]], cwd=ROOT, check=False,
                            capture_output=capture, text=True, env=env)
    if result.returncode:
        # Do not echo deployment arguments or secure parameter values on failure.
        if capture and result.stderr:
            print(result.stderr, file=sys.stderr)
        raise RuntimeError(f"{args[0]} {args[1] if len(args) > 1 else ''} failed ({result.returncode})")
    return result.stdout if capture else ""


def az(*args):
    if "--subscription" in args:
        raise ValueError("Subscription selection is owned by lifecycle, not its callers")
    text = run(["az", *args, "--subscription", SUBSCRIPTION, "--only-show-errors", "-o", "json"])
    return json.loads(text) if text.strip() else None


def context():
    account = az("account", "show")
    if account["id"].lower() != SUBSCRIPTION or account["tenantId"].lower() != TENANT:
        raise RuntimeError("Wrong Azure context: expected configured tenant AND subscription; no fallback allowed")
    if account.get("state") != "Enabled":
        raise RuntimeError("Configured subscription is not enabled")
    return account


def load_manifest(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("tenantId") != TENANT or data.get("subscriptionId") != SUBSCRIPTION:
        raise ValueError("Manifest must exactly match the allowed tenant and subscription")
    if data.get("resourceGroups") != GROUPS:
        raise ValueError("Managed resource group list cannot be expanded or renamed by a manifest")
    return data


def validate_approval_reference(manifest):
    reference = manifest.get("approvalReference")
    if not isinstance(reference, str) or not reference.strip() or len(reference) > 256:
        raise ValueError("deployment approvalReference must be a nonempty Azure tag value of at most 256 characters")


def cost_ceiling_waived(manifest):
    approval = manifest.get("costApproval")
    if approval is None:
        return False
    if (not isinstance(approval, dict)
            or approval.get("mode") != "disposable-without-cost-ceiling"
            or not isinstance(approval.get("approvalReference"), str)
            or not approval["approvalReference"].strip()):
        raise ValueError("Cost-ceiling waiver requires explicit disposable-deployment approval provenance")
    return True


def gates(manifest, *, private_access_pending=False):
    if private_access_pending and "fullDeployment" not in manifest:
        raise ValueError("Private verification staging requires the approved full-deployment policy")
    if not manifest.get("location") or manifest["location"] != "westus3":
        raise ValueError("Only preferred candidate westus3 is configured; another region requires reviewed code/config")
    if manifest.get("budgetAmount") != 1500 or manifest.get("budgetPeriod") not in ("Monthly", "Quarterly", "Annually"):
        raise ValueError("Explicit user-confirmed $1500 budget period is required; no assumed monthly default")
    validate_approval_reference(manifest)
    if not manifest.get("budgetPeriodConfirmation") or not manifest.get("approvalReference"):
        raise ValueError("Budget-period confirmation and deployment approval references are required")
    if not manifest.get("budgetContactEmails") or any(
            not isinstance(email, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
            for email in manifest["budgetContactEmails"]):
        raise ValueError("Approved budget and monitoring notification recipients are required")
    waiver = cost_ceiling_waived(manifest)
    if not waiver:
        if not manifest.get("estimate", {}).get("allRequiredCostsIncluded"):
            raise ValueError("Estimate must include all required service, licensing, retention and network costs")
        estimate = manifest["estimate"]
        if estimate.get("period") != manifest["budgetPeriod"] or estimate.get("currency") != "USD":
            raise ValueError("Estimate period/currency must match the budget")
        total = estimate.get("total")
        if isinstance(total, bool) or not isinstance(total, (int, float)) or not 0 < total <= 1500:
            raise ValueError("Reviewed estimate exceeds budget or is incomplete; no automatic topology downgrade")
    missing = [key for key in APPROVALS
               if not (waiver and key == "costEstimateReviewed")
               and not (private_access_pending and key == "externalSecretBackupVerified")
               and manifest.get("prerequisites", {}).get(key) is not True]
    if missing:
        raise ValueError("Unverified prerequisites: " + ", ".join(missing))
    for key in ("operatorGroupObjectId", "administratorGroupObjectId", "publisherObjectId"):
        if not re.fullmatch(r"[a-fA-F0-9-]{36}", manifest.get(key, "")):
            raise ValueError(f"{key} must name an existing reviewed Entra group")
    for key in ("linuxImageVersion", "windowsImageVersion"):
        if not re.fullmatch(r"\d+\.\d+\.\d+", manifest.get(key, "")):
            raise ValueError(f"{key} must pin an available Marketplace version, never latest")
    if "fullDeployment" in manifest:
        from foundation_trial import require_workspace_access_approval
        require_workspace_access_approval(manifest)
    if manifest.get("enableSentinel") and not manifest.get("sentinelApprovalReference"):
        raise ValueError("Paid Sentinel onboarding requires an explicit approval reference")
    runtime_vault(manifest)
    return manifest


def preparation_gates(manifest):
    if "fullDeployment" not in manifest:
        return gates(manifest)
    gates(manifest, private_access_pending=True)
    from restore_runtime_secrets import checked_record
    checked_record()
    return manifest


def runtime_vault(manifest):
    vaults = []
    for role in ("hmi", "edge"):
        resource = manifest.get(f"{role}SecretResourceId", "")
        match = re.fullmatch(
            rf"(/subscriptions/{SUBSCRIPTION}/resourceGroups/([^/]+)/providers/Microsoft.KeyVault/vaults/([a-z0-9-]+))/secrets/([a-zA-Z0-9-]+)",
            resource)
        if not match or match[2] in GROUPS:
            raise ValueError("Runtime secrets require a retained vault outside disposable resource groups")
        uri = manifest.get(f"{role}SecretUri", "")
        if not re.fullmatch(
                rf"https://{re.escape(match[3])}\.vault\.azure\.net/secrets/{re.escape(match[4])}/[a-f0-9]{{32}}",
                uri):
            raise ValueError("Versioned runtime secret URI must match its exact retained vault resource")
        vaults.append(match[1])
    if vaults[0] != vaults[1]:
        raise ValueError("HMI and edge runtime secrets must use the same reviewed private vault")
    return vaults[0]


def bicep_template(name):
    if name not in bicep_artifacts.TEMPLATES:
        raise ValueError("Unknown Bicep deployment entry point")
    directory = os.environ.get("TARGET_BICEP_DIRECTORY")
    if directory:
        path = ROOT / directory
        bicep_artifacts.verify(path, os.environ.get("GITHUB_WORKFLOW_SHA"),
                               os.environ.get("TARGET_BICEP_MANIFEST_SHA256"))
        return path / f"{name}.json"
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise ValueError("GitHub deployments require the verified Bicep build artifact; no local recompile fallback")
    return ROOT / "infra" / f"{name}.bicep"


def compile_bicep():
    template = bicep_template("main")
    if template.suffix == ".json":
        return json.loads(template.read_text(encoding="utf-8-sig"))
    with tempfile.TemporaryDirectory(prefix="smwtarget-") as directory:
        output = Path(directory) / "main.json"
        run(["bicep", "build", str(template), "--outfile", str(output)])
        compiled = json.loads(output.read_text(encoding="utf-8-sig"))
        bicep_artifacts.validate_copy_names(compiled)
        bicep_artifacts.validate_workspace_writes(compiled)
        return compiled


def sku_supports_deployment(sku, location, zones=()):
    requested_zones = {str(zone) for zone in zones}
    for restriction in sku.get("restrictions", []):
        kind = restriction.get("type")
        info = restriction.get("restrictionInfo") or {}
        locations = info.get("locations")
        if kind == "Location" and not locations:
            locations = restriction.get("values")
        if locations and location.casefold() not in {value.casefold() for value in locations}:
            continue
        if kind == "Zone":
            if not requested_zones:
                continue
            restricted_zones = info.get("zones")
            if restricted_zones and requested_zones.isdisjoint(str(zone) for zone in restricted_zones):
                continue
        # Applicable Location restrictions and unknown/incomplete restrictions
        # fail closed. Zone restrictions matter only for requested zones.
        return False
    return True


def assert_no_recoverable_workspaces(workspace_name=None):
    # Subscription listing includes workspaces whose resource group was deleted.
    url = (f"https://management.azure.com/subscriptions/{SUBSCRIPTION}"
           "/providers/Microsoft.OperationalInsights/deletedWorkspaces?api-version=2023-09-01")
    try:
        inventory = az("rest", "--method", "get", "--url", url)
    except (RuntimeError, json.JSONDecodeError) as error:
        raise RuntimeError(
            "Cannot verify deleted Log Analytics workspace inventory; check subscription-level "
            "Microsoft.OperationalInsights/deletedWorkspaces/read access and API connectivity "
            "before retrying preflight. No workspace was purged or recovered.") from error
    if (not isinstance(inventory, dict) or not isinstance(inventory.get("value"), list)
            or inventory.get("nextLink")):
        raise RuntimeError("Deleted workspace inventory is incomplete or malformed; fresh rebuild is blocked")
    prefix = (f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUPS[1]}"
              "/providers/Microsoft.OperationalInsights/workspaces/").casefold()
    conflicts = []
    for workspace in inventory["value"]:
        resource_id = workspace.get("id") if isinstance(workspace, dict) else None
        if not isinstance(resource_id, str) or not re.fullmatch(
                r"/subscriptions/[^/]+/resourceGroups/[^/]+/providers/"
                r"Microsoft\.OperationalInsights/workspaces/[^/]+", resource_id, re.IGNORECASE):
            raise RuntimeError("Deleted workspace inventory has an invalid resource ID; fresh rebuild is blocked")
        # The data group is exclusively Target-owned; conservatively block any
        # recoverable workspace there rather than reimplement ARM uniqueString().
        if resource_id.casefold().startswith(prefix) and (
                workspace_name is None or resource_id.casefold() == prefix + workspace_name.casefold()):
            conflicts.append(resource_id)
    if conflicts:
        raise RuntimeError(
            "Fresh rebuild blocked by soft-deleted Log Analytics workspace(s): " + ", ".join(conflicts)
            + ". Same-name ARM creation can recover old evidence. Wait for the 14-day recovery "
            "window to expire and rerun preflight. Earlier purge/recovery or a naming change needs "
            "separate explicit review and approval; no workspace was purged or recovered.")


def preflight(manifest, *, foundation_trial=False, workspace_bootstrapped=False, private_access_pending=False):
    if foundation_trial:
        from foundation_trial import gates as trial_gates
        trial_gates(manifest)
    elif private_access_pending:
        preparation_gates(manifest)
    else:
        gates(manifest)
    context()
    providers = az("provider", "list")
    required = {"Microsoft.Network", "Microsoft.Compute", "Microsoft.Storage", "Microsoft.Insights",
                "Microsoft.OperationalInsights", "Microsoft.DocumentDB", "Microsoft.Search",
                "Microsoft.ContainerRegistry", "Microsoft.Consumption"}
    if manifest.get("enableSentinel"):
        required.update(("Microsoft.SecurityInsights", "Microsoft.OperationsManagement"))
    registered = {p["namespace"].casefold() for p in providers if p["registrationState"] == "Registered"}
    missing = {name for name in required if name.casefold() not in registered}
    if missing:
        raise RuntimeError(f"Providers require authorized registration: {sorted(missing)}")
    if foundation_trial or "fullDeployment" in manifest:
        from foundation_trial import workspace_name
        assert_no_recoverable_workspaces(workspace_name(manifest))
    else:
        assert_no_recoverable_workspaces()
    skus = az("vm", "list-skus", "--location", manifest["location"], "--resource-type", "virtualMachines",
              "--all")
    for name in (manifest["linuxVmSize"], manifest["windowsVmSize"]):
        # compute.bicep declares regional VMs without a zones property.
        matching = [sku for sku in skus if sku["name"] == name
                    and sku_supports_deployment(sku, manifest["location"])]
        if not matching:
            raise RuntimeError(f"VM SKU unavailable/restricted in candidate region: {name}")
    for prefix, version in (
            ("Canonical:ubuntu-24_04-lts:server:", manifest["linuxImageVersion"]),
            ("MicrosoftWindowsServer:WindowsServer:2022-datacenter-azure-edition:", manifest["windowsImageVersion"])):
        az("vm", "image", "show", "--location", manifest["location"], "--urn", prefix + version)
    # Service/private-link availability, quota, route overlap, CA and licensing evidence is
    # reviewed explicitly in the manifest; provider and VM SKU checks alone cannot prove it.
    for group in GROUPS:
        exists = az("group", "exists", "--name", group)
        if exists:
            assert_owned(az("group", "show", "--name", group))
    if foundation_trial:
        from foundation_trial import assert_fresh
        assert_fresh(manifest, workspace_bootstrapped=workspace_bootstrapped)


def assert_owned(group):
    if group["name"] not in GROUPS or group.get("tags", {}).get("managedBy") != "smwtarget" or (
            group.get("tags", {}).get("environment") != CONFIG["environment"]):
        raise ValueError("Refusing to modify/delete a resource group without exact Target ownership")


def parameters(manifest, deploy_site=False, foundation=None):
    names = (
        "location", "adminUsername", "operatorGroupObjectId", "administratorGroupObjectId",
        "publisherObjectId", "linuxVmSize", "windowsVmSize", "budgetAmount", "budgetPeriod",
        "linuxImageVersion", "windowsImageVersion",
        "budgetStartDate", "budgetEndDate", "budgetContactEmails", "approvalReference",
    )
    values = {name: manifest[name] for name in names}
    if "vpnAudience" in manifest:
        values["vpnAudience"] = manifest["vpnAudience"]
    if "fullDeployment" in manifest:
        from foundation_trial import workspace_name
        values["foundationWorkspaceName"] = workspace_name(manifest)
    values.update(allowedTenantId=TENANT, allowedSubscriptionId=SUBSCRIPTION,
                  runtimeVaultResourceId=runtime_vault(manifest),
                  deploySite=deploy_site, enableSentinel=manifest.get("enableSentinel", False),
                  sshPublicKey=Path(manifest["sshPublicKeyPath"]).read_text().strip(),
                  windowsPassword=os.environ["TARGET_WINDOWS_PASSWORD"],
                  tunnelKey=os.environ["TARGET_TUNNEL_KEY"])
    if len(values["tunnelKey"]) < 32 or len(values["windowsPassword"]) < 16:
        raise ValueError("External tunnel key >=32 and Windows bootstrap password >=16 characters required")
    if deploy_site:
        from bootstrap import render
        values["linuxCustomData"] = render(manifest, foundation)
        values["hmiSecretResourceId"] = manifest["hmiSecretResourceId"]
        values["edgeSecretResourceId"] = manifest["edgeSecretResourceId"]
    else:
        # Bicep evaluates module scope expressions even for conditional secret modules.
        dummy = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUPS[2]}/providers/Microsoft.KeyVault/vaults/not-created/secrets/not-created"
        values["hmiSecretResourceId"] = dummy
        values["edgeSecretResourceId"] = dummy
    return {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
            "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in values.items()}}


def outputs(deployment_name="smwtarget-phase1"):
    deployment = az("deployment", "sub", "show", "--name", deployment_name)
    values = deployment["properties"].get("outputs")
    if not values:
        raise RuntimeError("Deployment outputs unavailable; inspect the failed deployment before continuing")
    return {key: value["value"] for key, value in values.items()}


def external_assignments(manifest, vms):
    roles = []
    for role, name in (("hmi", "vm-tgt-hmi"), ("edge", "vm-tgt-gateway")):
        matching = [vm for vm in vms if vm["name"] == name]
        if not matching:
            continue
        principal = matching[0]["identity"]["principalId"]
        secret_id = manifest.get(f"{role}SecretResourceId", "")
        if not re.fullmatch(
                rf"/subscriptions/{SUBSCRIPTION}/resourceGroups/[^/]+/providers/Microsoft.KeyVault/vaults/[^/]+/secrets/[^/]+",
                secret_id, re.IGNORECASE):
            raise ValueError("Exact managed runtime secret scopes required to remove external assignments")
        # ARM guid() uses this documented RFC4122 v5 namespace and '-' argument separator.
        assignment = str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
                                   "-".join((secret_id, principal, "runtime-secret"))))
        for existing in az("role", "assignment", "list", "--scope", secret_id,
                           "--fill-principal-name", "false", "--fill-role-definition-name", "false"):
            if (existing["name"] == assignment and existing["principalId"] == principal
                    and existing["roleDefinitionId"].endswith("/4633458b-17de-408a-b874-0445c86b69e6")):
                roles.append(existing["id"])
    return roles


def deploy(manifest, action, *, foundation_trial=False, workspace_bootstrapped=False):
    if replacement_binding_path().exists():
        raise ValueError("An active replacement generation blocks the original four-VM deployment; "
                         "use its generation-bound replacement lifecycle, not stale base parameters")
    pending = "fullDeployment" in manifest and action in ("foundation", "stage")
    if action == "stage" and not pending:
        raise ValueError("Stopped utility-VM staging requires the approved full-deployment policy")
    if foundation_trial:
        if action != "foundation":
            raise ValueError("Foundation trial cannot deploy utility VMs or another action")
        if workspace_bootstrapped:
            preflight(manifest, foundation_trial=True, workspace_bootstrapped=True)
        else:
            preflight(manifest, foundation_trial=True)
    elif pending:
        preflight(manifest, private_access_pending=True)
    else:
        preflight(manifest)
    compile_bicep()
    site = action in ("deploy", "stage")
    if action == "foundation" and az("group", "exists", "--name", GROUPS[0]):
        if az("vm", "list", "--resource-group", GROUPS[0]):
            raise ValueError("Foundation cannot overwrite lifecycle outputs after site provisioning; use deploy")
    prior = outputs()["foundation"] if site else None
    values = parameters(manifest, site, prior)
    deployment_name = "smwtarget-phase1"
    if foundation_trial:
        from foundation_trial import deployment_name as trial_deployment_name
        from runner import reference
        deployment_name = trial_deployment_name(manifest)
        values["parameters"].update(enableHumanVpn={"value": False},
                                    foundationTrialReference={"value": reference()})
        if workspace_bootstrapped:
            from foundation_trial import workspace_name
            values["parameters"]["foundationWorkspaceName"] = {"value": workspace_name(manifest)}
    # A private temporary file is necessary for CLI secure parameters. Use the user's
    # protected temp directory; never persist parameter files or secrets in the repository.
    with tempfile.TemporaryDirectory(prefix="smwtarget-") as directory:
        path = Path(directory) / "secure.parameters.json"
        path.write_text(json.dumps(values), encoding="utf-8")
        command = "what-if" if action == "plan" else "create"
        az("deployment", "sub", command, "--name", deployment_name, "--location", manifest["location"],
           "--template-file", str(bicep_template("main")), "--parameters", f"@{path}")
    if action != "plan":
        state = outputs(deployment_name) if foundation_trial else outputs()
        local = ROOT / ".local"
        local.mkdir(exist_ok=True)
        (local / "deployment-outputs.json").write_text(json.dumps(state, indent=2))
        print("ARM deployment completed. This is not live site acceptance; run verify and the acceptance matrix.")


def assert_budget_owned(budget):
    # CLI budget models can omit filter; validate the actual ARM resource.
    resource_id = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Consumption/budgets/swutgt-phase1"
    if budget.get("name") != "swutgt-phase1" or budget.get("id", "").casefold() != resource_id.casefold():
        raise ValueError("Refusing to delete an unexpected budget resource")
    actual = az("rest", "--method", "get", "--url",
                f"https://management.azure.com{resource_id}?api-version=2023-11-01")
    dimensions = actual.get("properties", {}).get("filter", {}).get("dimensions", {})
    if (actual.get("id", "").casefold() != resource_id.casefold()
            or dimensions.get("name") != "ResourceGroupName"
            or dimensions.get("operator") != "In"
            or sorted(dimensions.get("values", [])) != sorted(GROUPS)):
        raise ValueError("Refusing to delete an unexpected budget with the same name")


def destroy(manifest, confirmation):
    context()
    expected = "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE"
    if confirmation != expected:
        raise ValueError("Destroy requires exact --confirm: " + expected)
    if az("group", "exists", "--name", "rg-swutgt-sentinel-runtime"):
        raise ValueError("Remove the on-demand Sentinel runtime with sentinel_lifecycle.py down first; "
                         "the base teardown must not orphan compute or erase its evidence dependencies.")
    print("Deleting only:", ", ".join(GROUPS))
    print("DATA LOSS: VMs/disks, evidence, indexes, logs, context and cases. Soft delete is NOT an RG backup.")
    existing = []
    site_vms = []
    for name in GROUPS:
        if az("group", "exists", "--name", name):
            group = az("group", "show", "--name", name)
            assert_owned(group)
            existing.append(name)
            if name == GROUPS[0]:
                site_vms = az("vm", "list", "--resource-group", name)
            for resource in az("resource", "list", "--resource-group", name):
                print(resource["id"])
    # Compute only our deterministic assignments while the VM identities still exist.
    # This also handles partial ARM failures without requiring successful deployment outputs.
    role_ids = external_assignments(manifest, site_vms)
    budgets = [budget for budget in az("consumption", "budget", "list") if budget["name"] == "swutgt-phase1"]
    for budget in budgets:
        assert_budget_owned(budget)
    for role_id in role_ids:
        az("role", "assignment", "delete", "--ids", role_id)
    # Data endpoints reference cloud subnets; the platform runner NIC references a site subnet.
    for name in (GROUPS[1], GROUPS[2], GROUPS[0]):
        if name not in existing:
            continue
        az("group", "delete", "--name", name, "--yes")
    if budgets:
        az("consumption", "budget", "delete", "--budget-name", "swutgt-phase1")
    remaining = [name for name in GROUPS if az("group", "exists", "--name", name)]
    if remaining:
        raise RuntimeError(f"Teardown incomplete: managed groups still exist: {remaining}")
    if any(budget["name"] == "swutgt-phase1" for budget in az("consumption", "budget", "list")):
        raise RuntimeError("Teardown incomplete: managed budget still exists")
    for role_id in role_ids:
        scope = role_id.rsplit("/providers/Microsoft.Authorization/roleAssignments/", 1)[0]
        if any(role["id"].lower() == role_id.lower() for role in az(
                "role", "assignment", "list", "--scope", scope,
                "--fill-principal-name", "false", "--fill-role-definition-name", "false")):
            raise RuntimeError("Teardown incomplete: managed external secret assignment still exists")
    print("Managed groups, budget and scoped secret assignments verified absent.")
    print("Log Analytics can remain soft-deleted for 14 days; no workspace purge/recovery was performed.")
    print("Fresh rebuild preflight blocks recoverable workspaces in the managed data group.")
    print("External secret values/tenant prerequisites retained by their owners; deployment history is not a running lab.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["validate", "preflight", "plan", "foundation", "stage", "deploy", "destroy", "outputs"])
    parser.add_argument("--manifest")
    parser.add_argument("--confirm")
    args = parser.parse_args()
    try:
        if args.action == "validate":
            compile_bicep()
            print("Bicep template validated offline; no Azure acceptance or deployment claimed.")
            return
        if args.action == "outputs":
            context()
            print(json.dumps(outputs(), indent=2))
            return
        if not args.manifest:
            raise ValueError("--manifest is required")
        manifest = load_manifest(args.manifest)
        if args.action == "destroy":
            destroy(manifest, args.confirm)
        elif args.action == "preflight":
            preflight(manifest)
        else:
            deploy(manifest, args.action)
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
