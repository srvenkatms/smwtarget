"""Create only the explicitly approved, owned, credential-free Target applications."""
import argparse
from pathlib import Path
import re
import sys
import uuid

import environment
import evidence_preflight
import lifecycle
import session_lifecycle
import vpn_access

APPLICATIONS = {
    "smwtarget-evidence-api": "smwtarget private read-only evidence API",
    "smwtarget-evidence-portal": "smwtarget private evidence portal",
}
DEPLOYMENT = "smwtarget-owned-evidence-registrations"


def identifier(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value or uuid.UUID(value).int == 0:
        raise ValueError("Actual canonical nonzero directory object IDs required")
    return value


def confirmation():
    return f"CREATE {lifecycle.CONFIG['environment']} TWO OWNED EVIDENCE REGISTRATIONS"


def inspect(approval, owner):
    result = {}
    for name, display_name in APPLICATIONS.items():
        apps = vpn_access.collection(f"/applications?$filter=uniqueName%20eq%20'{name}'")
        if len(apps) > 1:
            raise ValueError("Duplicate Target registration; no changes permitted")
        if not apps:
            continue
        app = apps[0]
        if (app.get("uniqueName") != name or app.get("displayName") != display_name
                or app.get("notes") != f"managedBy=smwtarget; environment=swutgt-authentication; approval={approval}"
                or app.get("signInAudience") != "AzureADMyOrg"
                or app.get("passwordCredentials") or app.get("keyCredentials")
                or app.get("identifierUris") or app.get("appRoles") or app.get("requiredResourceAccess")
                or app.get("api", {}).get("oauth2PermissionScopes")
                or app.get("api", {}).get("preAuthorizedApplications")
                or any(app.get(kind, {}).get("redirectUris") for kind in ("web", "spa", "publicClient"))):
            raise ValueError("Existing registration is foreign, credentialled or already configured; no overwrite permitted")
        object_id, app_id = identifier(app.get("id")), identifier(app.get("appId"))
        owners = vpn_access.collection(f"/applications/{object_id}/owners")
        if len(owners) != 1 or owners[0].get("id") != owner:
            raise ValueError("Registration must be owned only by the approved signed-in creator")
        principals = vpn_access.collection(f"/servicePrincipals?$filter=appId%20eq%20'{app_id}'")
        if principals:
            raise ValueError("Enterprise application already exists; registration-only stage cannot modify its access")
        result[name] = {"objectId": object_id, "appId": app_id, "creatorOwnershipVerified": True}
    return result


def deploy(manifest, approval, supplied_confirmation, receipt_path):
    if (manifest.get("tenantId") != lifecycle.TENANT or manifest.get("subscriptionId") != lifecycle.SUBSCRIPTION
            or manifest.get("resourceGroups") != lifecycle.GROUPS):
        raise ValueError("Registration manifest must match the exact active target")
    if not isinstance(approval, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", approval):
        raise ValueError("Explicit bounded owned-registration approval reference required")
    if supplied_confirmation != confirmation():
        raise ValueError("Exact confirmation for only the two owned registrations required")
    source = session_lifecycle.source()
    if lifecycle.context().get("user", {}).get("type") != "user":
        raise ValueError("Owned registration requires the existing approved human sign-in")
    if not evidence_preflight.registration_authority()[1]:
        raise ValueError("Actual application-registration authority is absent; no changes attempted")
    owner = identifier(vpn_access.get("/me?$select=id").get("id"))
    existing = inspect(approval, owner)
    receipt = {
        "status": "creating", "sourceSha": source, "tenantId": lifecycle.TENANT,
        "subscriptionId": lifecycle.SUBSCRIPTION, "approvalReference": approval,
        "applications": existing, "hostingDeployed": False, "consentGranted": False,
        "readerAssigned": False, "runtimeRolesGranted": False, "tenantPolicyChanged": False,
    }
    environment.write_json(receipt_path, receipt)
    try:
        if len(existing) != len(APPLICATIONS):
            location = manifest.get("location")
            if location != lifecycle.CONFIG["preferredLocation"]:
                raise ValueError("Deployment metadata location must match the reviewed target")
            values = {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
                      "creationApproved": "true", "approvalReference": approval, "ownerObjectId": owner}
            deployed = lifecycle.az(
                "deployment", "sub", "create", "--name", DEPLOYMENT, "--location", location,
                "--template-file", str(lifecycle.bicep_template("evidence-registration")),
                "--parameters", *(f"{key}={value}" for key, value in values.items()))
            properties = deployed.get("properties", {})
            outputs = {key: value["value"] for key, value in properties.get("outputs", {}).items()}
            if (properties.get("provisioningState") != "Succeeded"
                    or outputs.get("expectedTenant") != lifecycle.TENANT
                    or outputs.get("expectedSubscription") != lifecycle.SUBSCRIPTION):
                raise ValueError("Successful registration deployment in the exact target required")
        applications = inspect(approval, owner)
        if len(applications) != len(APPLICATIONS):
            raise ValueError("Both actual owned registrations must be present")
        if len(existing) != len(APPLICATIONS) and (
                outputs.get("apiAppId") != applications["smwtarget-evidence-api"]["appId"]
                or outputs.get("spaAppId") != applications["smwtarget-evidence-portal"]["appId"]):
            raise ValueError("Actual registration IDs must match the IaC deployment outputs")
        receipt.update(status="registrations-verified", applications=applications)
        environment.write_json(receipt_path, receipt)
        return receipt
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        receipt.update(status="registration-failed", error=str(error))
        environment.write_json(receipt_path, receipt)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--approval-reference", required=True)
    parser.add_argument("--confirmation", required=True)
    parser.add_argument("--receipt", type=Path, default=lifecycle.ROOT / ".local" / "evidence-registration-receipt.json")
    args = parser.parse_args()
    try:
        deploy(lifecycle.load_manifest(args.manifest), args.approval_reference, args.confirmation, args.receipt)
        print("Two owned credential-free registrations verified; hosting, consent and access remain undeployed.")
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
