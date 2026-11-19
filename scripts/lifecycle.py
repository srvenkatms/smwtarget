"""Explicit-context Phase 1 lifecycle. Never logs in or changes shared defaults."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = json.loads((ROOT / "config" / "environment.json").read_text())
SUBSCRIPTION = CONFIG["subscriptionId"]
TENANT = CONFIG["tenantId"]
GROUPS = CONFIG["resourceGroups"]
APPROVALS = (
    "costEstimateReviewed", "regionSkuQuotaValidated", "networkRangesReviewed",
    "vpnAppAssignmentAndMfaVerified", "windowsServerEntraPrerequisitesVerified",
    "externalSecretBackupVerified", "providerRegistrationAndRbacVerified",
    "nativeAgentEgressReviewed",
)


def run(args, capture=True):
    executable = shutil.which(args[0])
    if not executable:
        raise RuntimeError(f"Required tool missing: {args[0]}")
    result = subprocess.run([executable, *args[1:]], cwd=ROOT, check=False,
                            capture_output=capture, text=True)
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


def gates(manifest):
    if not manifest.get("location") or manifest["location"] != "westus3":
        raise ValueError("Only preferred candidate westus3 is configured; another region requires reviewed code/config")
    if manifest.get("budgetAmount") != 1500 or manifest.get("budgetPeriod") not in ("Monthly", "Quarterly", "Annually"):
        raise ValueError("Explicit user-confirmed $1500 budget period is required; no assumed monthly default")
    if not manifest.get("budgetPeriodConfirmation") or not manifest.get("approvalReference"):
        raise ValueError("Budget-period confirmation and deployment approval references are required")
    if not manifest.get("estimate", {}).get("allRequiredCostsIncluded"):
        raise ValueError("Estimate must include all required service, licensing, retention and network costs")
    estimate = manifest["estimate"]
    if estimate.get("period") != manifest["budgetPeriod"] or estimate.get("currency") != "USD":
        raise ValueError("Estimate period/currency must match the budget")
    total = estimate.get("total")
    if isinstance(total, bool) or not isinstance(total, (int, float)) or not 0 < total <= 1500:
        raise ValueError("Reviewed estimate exceeds budget or is incomplete; no automatic topology downgrade")
    missing = [key for key in APPROVALS if manifest.get("prerequisites", {}).get(key) is not True]
    if missing:
        raise ValueError("Unverified prerequisites: " + ", ".join(missing))
    for key in ("operatorGroupObjectId", "administratorGroupObjectId", "publisherObjectId"):
        if not re.fullmatch(r"[a-fA-F0-9-]{36}", manifest.get(key, "")):
            raise ValueError(f"{key} must name an existing reviewed Entra group")
    return manifest


def compile_bicep():
    with tempfile.TemporaryDirectory(prefix="smwtarget-") as directory:
        output = Path(directory) / "main.json"
        run(["bicep", "build", str(ROOT / "infra" / "main.bicep"), "--outfile", str(output)])
        return json.loads(output.read_text(encoding="utf-8-sig"))


def preflight(manifest):
    gates(manifest)
    context()
    providers = az("provider", "list")
    required = {"Microsoft.Network", "Microsoft.Compute", "Microsoft.Storage", "Microsoft.Insights",
                "Microsoft.OperationalInsights", "Microsoft.DocumentDB", "Microsoft.Search",
                "Microsoft.ContainerRegistry", "Microsoft.Consumption"}
    registered = {p["namespace"] for p in providers if p["registrationState"] == "Registered"}
    if required - registered:
        raise RuntimeError(f"Providers require authorized registration: {sorted(required - registered)}")
    skus = az("vm", "list-skus", "--location", manifest["location"], "--resource-type", "virtualMachines",
              "--all")
    for name in (manifest["linuxVmSize"], manifest["windowsVmSize"]):
        matching = [sku for sku in skus if sku["name"] == name and not sku.get("restrictions")]
        if not matching:
            raise RuntimeError(f"VM SKU unavailable/restricted in candidate region: {name}")
    # Service/private-link availability, quota, route overlap, CA and licensing evidence is
    # reviewed explicitly in the manifest; provider and VM SKU checks alone cannot prove it.
    for group in GROUPS:
        exists = az("group", "exists", "--name", group)
        if exists:
            assert_owned(az("group", "show", "--name", group))


def assert_owned(group):
    if group["name"] not in GROUPS or group.get("tags", {}).get("managedBy") != "smwtarget" or (
            group.get("tags", {}).get("environment") != CONFIG["environment"]):
        raise ValueError("Refusing to modify/delete a resource group without exact Target ownership")


def parameters(manifest, deploy_site=False, foundation=None):
    names = (
        "location", "adminUsername", "operatorGroupObjectId", "administratorGroupObjectId",
        "publisherObjectId", "linuxVmSize", "windowsVmSize", "budgetAmount", "budgetPeriod",
        "budgetStartDate", "budgetEndDate", "budgetContactEmails", "approvalReference",
    )
    values = {name: manifest[name] for name in names}
    values.update(allowedTenantId=TENANT, allowedSubscriptionId=SUBSCRIPTION,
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


def outputs():
    deployment = az("deployment", "sub", "show", "--name", "smwtarget-phase1")
    return {key: value["value"] for key, value in deployment["properties"]["outputs"].items()}


def deploy(manifest, action):
    preflight(manifest)
    compile_bicep()
    site = action == "deploy"
    prior = outputs()["foundation"] if site else None
    values = parameters(manifest, site, prior)
    # A private temporary file is necessary for CLI secure parameters. Use the user's
    # protected temp directory; never persist parameter files or secrets in the repository.
    with tempfile.TemporaryDirectory(prefix="smwtarget-") as directory:
        path = Path(directory) / "secure.parameters.json"
        path.write_text(json.dumps(values), encoding="utf-8")
        command = "what-if" if action == "plan" else "create"
        az("deployment", "sub", command, "--name", "smwtarget-phase1", "--location", manifest["location"],
           "--template-file", str(ROOT / "infra" / "main.bicep"), "--parameters", f"@{path}")
    if action != "plan":
        state = outputs()
        local = ROOT / ".local"
        local.mkdir(exist_ok=True)
        (local / "deployment.json").write_text(json.dumps(state, indent=2))
        print("ARM deployment completed. This is not live site acceptance; run verify and the acceptance matrix.")


def destroy(manifest, confirmation):
    context()
    expected = "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE"
    if confirmation != expected:
        raise ValueError("Destroy requires exact --confirm: " + expected)
    print("Deleting only:", ", ".join(GROUPS))
    print("PERMANENT LOSS: VMs/disks, evidence, indexes, logs, context and cases. Soft delete is NOT an RG backup.")
    existing = []
    for name in GROUPS:
        if az("group", "exists", "--name", name):
            group = az("group", "show", "--name", name)
            assert_owned(group)
            existing.append(name)
            for resource in az("resource", "list", "--resource-group", name):
                print(resource["id"])
    # External Key Vault secrets are never deleted; remove only IDs recorded by our template.
    state = outputs()
    for role_id in state.get("externalRoleIds", []):
        if not re.fullmatch(
                rf"/subscriptions/{SUBSCRIPTION}/resourceGroups/[^/]+/providers/Microsoft.KeyVault/vaults/[^/]+/secrets/[^/]+/providers/Microsoft.Authorization/roleAssignments/[a-f0-9-]+",
                role_id, re.IGNORECASE):
            raise ValueError("Unexpected external role assignment scope in deployment outputs")
        az("role", "assignment", "delete", "--ids", role_id)
    for name in existing:
        az("group", "delete", "--name", name, "--yes")
    az("consumption", "budget", "delete", "--budget-name", "swutgt-phase1")
    print("Managed groups and budget deleted. External secret values/tenant prerequisites retained by their owners.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["validate", "preflight", "plan", "foundation", "deploy", "destroy", "outputs"])
    parser.add_argument("--manifest")
    parser.add_argument("--confirm")
    args = parser.parse_args()
    try:
        if args.action == "validate":
            compile_bicep()
            print("Bicep compiled offline; no Azure acceptance or deployment claimed.")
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
