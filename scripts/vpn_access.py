"""Admin-only declarative VPN application setup; no directory-role or CA policy changes."""
import argparse
import json
from pathlib import Path
import re
import sys

import environment
import lifecycle

GRAPH = "https://graph.microsoft.com/v1.0"
ADMIN_ROLES = {
    "158c047a-c907-4556-b7ef-446551a6b5f7",  # Cloud Application Administrator
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",  # Application Administrator
    "62e90394-69f5-4237-9190-012177145e10",  # Global Administrator
}


def get(path):
    return lifecycle.az("rest", "--method", "get", "--url", GRAPH + path)


def collection(path):
    data = get(path)
    if not isinstance(data, dict) or not isinstance(data.get("value"), list) or data.get("@odata.nextLink"):
        raise ValueError("Complete Graph inventory is required; incomplete results cannot prove VPN access")
    return data["value"]


def deploy(manifest):
    lifecycle.validate_approval_reference(manifest)
    approval = manifest.get("vpnApplicationApprovalReference")
    if not isinstance(approval, str) or not approval.strip() or len(approval) > 256:
        raise ValueError("Explicit custom VPN application/group-assignment approval reference required")
    account = lifecycle.context()
    if account.get("user", {}).get("type") != "user":
        raise ValueError("VPN application setup requires an authorized administrator's existing signed-in context")
    roles = collection("/me/transitiveMemberOf/microsoft.graph.directoryRole")
    if not any(role.get("roleTemplateId") in ADMIN_ROLES for role in roles):
        raise ValueError("Entra Cloud Application Administrator or Application Administrator is required. "
                         "Azure Owner/Global Reader and token scopes are insufficient; no changes attempted.")
    values = {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
              "approvalReference": approval}
    for key in ("operatorGroupObjectId", "administratorGroupObjectId"):
        group = manifest.get(key, "")
        if not re.fullmatch(r"[a-fA-F0-9-]{36}", group):
            raise ValueError("Approved existing operator/administrator group IDs are required")
        if get("/groups/" + group).get("securityEnabled") is not True:
            raise ValueError("VPN assignment must use an existing security-enabled approved group")
        values[key] = group
    if values["operatorGroupObjectId"] == values["administratorGroupObjectId"]:
        raise ValueError("Operator and administrator groups must remain distinct")
    existing = collection("/applications?$filter=uniqueName%20eq%20'smwtarget-phase1-human-vpn'")
    if (len(existing) > 1 or any(
            not (app.get("notes") or "").startswith("managedBy=smwtarget; environment=swutgt-authentication;")
            or app.get("passwordCredentials") or app.get("keyCredentials") for app in existing)):
        raise ValueError("Existing application is not the managed credential-free Target VPN app; no changes attempted")
    lifecycle.az("deployment", "sub", "create", "--name", "smwtarget-vpn-application",
                 "--location", manifest["location"],
                 "--template-file", str(lifecycle.bicep_template("tenant-vpn")),
                 "--parameters", *(f"{key}={value}" for key, value in values.items()))
    return verify(manifest)


def verify(manifest):
    lifecycle.context()
    result = lifecycle.az("deployment", "sub", "show", "--name", "smwtarget-vpn-application")
    properties = result.get("properties", {})
    outputs = {key: value["value"] for key, value in properties.get("outputs", {}).items()}
    if (properties.get("provisioningState") != "Succeeded"
            or outputs.get("expectedTenant") != lifecycle.TENANT
            or outputs.get("expectedSubscription") != lifecycle.SUBSCRIPTION):
        raise ValueError("Successful VPN application deployment in the exact tenant/subscription required")
    audience, principal_id = outputs.get("audience", ""), outputs.get("servicePrincipalId", "")
    if any(not re.fullmatch(r"[a-fA-F0-9-]{36}", value) for value in (audience, principal_id)):
        raise ValueError("VPN application outputs must identify exact existing directory objects")
    apps = collection(f"/applications?$filter=appId%20eq%20'{audience}'")
    principal = get("/servicePrincipals/" + principal_id)
    if (len(apps) != 1 or apps[0].get("uniqueName") != "smwtarget-phase1-human-vpn"
            or apps[0].get("signInAudience") != "AzureADMyOrg"
            or apps[0].get("passwordCredentials") or apps[0].get("keyCredentials")
            or principal.get("appId") != audience
            or principal.get("appRoleAssignmentRequired") is not True
            or principal.get("accountEnabled") is not True):
        raise ValueError("VPN requires the managed single-tenant, credential-free, assignment-required app")
    app = apps[0]
    api = app.get("api", {})
    scopes = api.get("oauth2PermissionScopes", [])
    if (app.get("identifierUris") != ["api://" + audience]
            or api.get("requestedAccessTokenVersion") != 1
            or len(scopes) != 1 or scopes[0].get("value") != "VPN.Access"
            or scopes[0].get("type") != "Admin" or scopes[0].get("isEnabled") is not True
            or api.get("preAuthorizedApplications") != [{
                "appId": "c632b3df-fb67-4d84-bdcf-b95ad541b5c8",
                "delegatedPermissionIds": [scopes[0].get("id")]}]):
        raise ValueError("Only the Microsoft-registered VPN client may have the managed VPN scope preauthorized")
    roles = app.get("appRoles", [])
    if (len(roles) != 1 or roles[0].get("value") != "VPN.User"
            or roles[0].get("allowedMemberTypes") != ["User"] or roles[0].get("isEnabled") is not True):
        raise ValueError("Managed VPN human-only application role required")
    assignments = collection("/servicePrincipals/" + principal_id + "/appRoleAssignedTo")
    groups = {manifest["operatorGroupObjectId"], manifest["administratorGroupObjectId"]}
    if (len(assignments) != 2 or {item.get("principalId") for item in assignments} != groups
            or any(item.get("principalType") != "Group" or item.get("resourceId") != principal_id
                   or item.get("appRoleId") != roles[0].get("id") for item in assignments)):
        raise ValueError("VPN must be assigned only to the two approved human groups, never publishers")
    return {"vpnAudience": audience, "servicePrincipalId": principal_id,
            "assignedGroups": sorted(groups), "groupAssignmentVerified": True,
            "liveVpnMfaSignInVerified": False, "tenantPolicyChanged": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["deploy", "verify"])
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, default=Path(".local/vpn-application-receipt.json"))
    args = parser.parse_args()
    try:
        manifest = lifecycle.load_manifest(args.manifest)
        receipt = (deploy if args.operation == "deploy" else verify)(manifest)
        environment.write_json(args.receipt, receipt)
        print("VPN application/group assignment verified. This is not proof of a live MFA VPN sign-in.")
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
