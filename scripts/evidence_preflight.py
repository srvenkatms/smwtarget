"""Read-only portal readiness; never grants access, registers providers or deploys."""
import argparse
import json
import re
import sys
import uuid

import bicep_artifacts
import cost_estimate
import lifecycle
import session_lifecycle
import vpn_access


def mfa_covers_reader(policy, reader_id, role_templates):
    if policy.get("state") != "enabled":
        return False
    conditions = policy.get("conditions", {})
    applications = conditions.get("applications", {})
    users = conditions.get("users", {})
    grants = policy.get("grantControls", {})
    return (
        applications.get("includeApplications") == ["All"]
        and not any(applications.get(key) for key in (
            "excludeApplications", "applicationFilter", "includeUserActions",
            "includeAuthenticationContextClassReferences"))
        and users.get("includeUsers") == ["All"]
        and reader_id not in users.get("excludeUsers", [])
        and not users.get("excludeGroups")
        and not users.get("excludeGuestsOrExternalUsers")
        and not set(users.get("excludeRoles", [])) & role_templates
        and conditions.get("clientAppTypes") == ["all"]
        and not any(value for key, value in conditions.items()
                    if key not in ("applications", "users", "clientAppTypes"))
        and grants.get("builtInControls") == ["mfa"]
        and grants.get("operator") in ("AND", "OR")
        and not any(grants.get(key) for key in (
            "authenticationStrength", "customAuthenticationFactors", "termsOfUse"))
    )


def licensed_reader(reader, skus):
    plans = {
        plan["servicePlanId"]
        for sku in skus if sku.get("capabilityStatus") == "Enabled"
        for plan in sku.get("servicePlans", [])
        if plan.get("servicePlanName") in ("AAD_PREMIUM", "AAD_PREMIUM_P2")
        and plan.get("provisioningStatus") == "Success"
    }
    return any(plan.get("servicePlanId") in plans and plan.get("capabilityStatus") == "Enabled"
               for plan in reader.get("assignedPlans", []))


def registration_authority():
    roles = vpn_access.collection("/me/transitiveMemberOf/microsoft.graph.directoryRole")
    administrator = any(role.get("roleTemplateId") in vpn_access.ADMIN_ROLES for role in roles)
    policy = vpn_access.get("/policies/authorizationPolicy")
    allowed = policy.get("defaultUserRolePermissions", {}).get("allowedToCreateApps")
    if type(allowed) is not bool:
        raise ValueError("Actual tenant default-user app-creation policy is required")
    user = vpn_access.get("/me?$select=userType")
    if user.get("userType") not in ("Member", "Guest"):
        raise ValueError("Current user's actual tenant membership type is required")
    return administrator, administrator or allowed and user["userType"] == "Member"


def cloud_only(manifest):
    value = manifest.get("evidencePortal", {}).get("cloudOnlyDeployment")
    if value is None:
        return False
    if (not isinstance(value, dict) or set(value) != {
            "approvalReference", "keepSiteParked", "credentialChanges", "casePersistence", "perception"}
            or not isinstance(value["approvalReference"], str)
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", value["approvalReference"])
            or value["keepSiteParked"] is not True or value["credentialChanges"] is not False
            or value["casePersistence"] is not False or value["perception"] is not False
            or manifest.get("liveTrial") is not None):
        raise ValueError("Explicit cloud-only, parked-site, no-secret-change admission required")
    return True


def portal_budget(manifest, policy):
    if not cloud_only(manifest):
        return session_lifecycle.check_session_budget(manifest, policy)
    estimate = session_lifecycle.check_financial_budget(manifest, policy)
    missing = [key for key in lifecycle.APPROVALS if key != "externalSecretBackupVerified"
               and manifest.get("prerequisites", {}).get(key) is not True]
    if missing:
        raise ValueError("Unverified cloud-only prerequisites: " + ", ".join(missing))
    return estimate


def cost_ready(manifest, policy):
    if policy is None:
        return None, "Reviewed monthly on-demand cost policy is absent"
    estimate = cost_estimate.on_demand(policy)
    try:
        portal_budget(manifest, policy)
    except ValueError as error:
        return estimate, str(error)
    return estimate, None


def inspect(manifest, policy=None):
    if any(manifest.get(key) != lifecycle.CONFIG[key]
           for key in ("tenantId", "subscriptionId", "resourceGroups")):
        raise ValueError("Portal manifest must match the exact active target profile")
    lifecycle.validate_approval_reference(manifest)
    if manifest.get("location") != "westus3":
        raise ValueError("Only the reviewed candidate West US 3 is supported")
    portal = manifest.get("evidencePortal", {})
    if not isinstance(portal, dict):
        raise ValueError("evidencePortal must be an object")
    reader_id = portal.get("readerObjectId")
    if reader_id is not None:
        if not isinstance(reader_id, str) or str(uuid.UUID(reader_id)) != reader_id:
            raise ValueError("Approved reader must be an explicit canonical Entra user object ID")
    source_sha = session_lifecycle.source()
    account = lifecycle.context()
    if account.get("user", {}).get("type") != "user":
        raise ValueError("Readiness uses existing human access; no deployment-identity permissions inferred")

    blockers = []
    estimate, cost_blocker = cost_ready(manifest, policy)
    if cost_blocker:
        blockers.append(cost_blocker)
    for name in ("approvalReference", "readerApprovalReference",
                 "runtimeAccessApprovalReference", "consentApprovalReference"):
        value = portal.get(name)
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            blockers.append("Explicit evidencePortal." + name + " is absent")

    inventory = {}
    for group in lifecycle.GROUPS:
        actual = lifecycle.az("group", "show", "--name", group)
        lifecycle.assert_owned(actual)
        if (actual.get("location") != manifest["location"]
                or actual.get("tags", {}).get("approval") != manifest["approvalReference"]):
            raise ValueError("Existing group location/approval differs; no adoption or scope expansion")
        for item in lifecycle.az("resource", "list", "--resource-group", group):
            identifier = item["id"]
            prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{group}/providers/"
            if not identifier.casefold().startswith(prefix.casefold()) or identifier.casefold() in inventory:
                raise ValueError("Readiness inventory contains foreign or duplicate resource IDs")
            inventory[identifier.casefold()] = item
    foundations = {}
    required = [("workspace", "Microsoft.OperationalInsights/workspaces"),
                ("registry", "Microsoft.ContainerRegistry/registries")]
    if portal.get("iqContextRead") is not None:
        required.append(("cosmos", "Microsoft.DocumentDB/databaseAccounts"))
    for kind, resource_type in required:
        prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/"
        candidates = [item for item in inventory.values()
                      if item.get("type", "").casefold() == resource_type.casefold()
                      and item["id"].casefold().startswith(prefix.casefold())]
        if len(candidates) != 1:
            raise ValueError("Exactly one owned data-group " + kind + " is required")
        item = candidates[0]
        expected_tags = {"managedBy": "smwtarget", "environment": lifecycle.CONFIG["environment"],
                         "approval": manifest["approvalReference"]}
        if (item.get("location") != manifest["location"]
                or any(item.get("tags", {}).get(key) != value for key, value in expected_tags.items())):
            raise ValueError("Foundation resource ownership/location/approval changed")
        foundations[kind] = {"id": item["id"], "name": item["name"]}
        if kind == "cosmos":
            admitted = portal["iqContextRead"]
            actual = lifecycle.az("cosmosdb", "show", "--name", item["name"],
                                  "--resource-group", lifecycle.GROUPS[1])
            if (not isinstance(admitted, dict) or admitted.get("accountName") != item["name"]
                    or admitted.get("contextVersion") != "1.0.0"
                    or actual.get("publicNetworkAccess") != "Disabled"
                    or actual.get("disableLocalAuth") is not True):
                raise ValueError("Admitted IQ account/version must match the actual owned private Cosmos foundation")

    providers = {}
    for namespace in ("Microsoft.App", "Microsoft.Network", "Microsoft.ManagedIdentity"):
        actual = lifecycle.az("provider", "show", "--namespace", namespace)
        providers[namespace] = actual.get("registrationState") == "Registered"
        if not providers[namespace]:
            blockers.append(namespace + " requires separately authorized registration")
    administrator, registration_allowed = registration_authority()
    if not registration_allowed:
        blockers.append("Current caller lacks admitted application-registration authority")
    if not administrator:
        blockers.append("Owned-app consent/preauthorization and enterprise-application assignment authority remain unverified")

    registrations = {}
    for name in ("smwtarget-evidence-api", "smwtarget-evidence-portal"):
        values = vpn_access.collection("/applications?$filter=uniqueName%20eq%20'" + name + "'")
        if len(values) > 1 or any(
                not (app.get("notes") or "").startswith("managedBy=smwtarget; environment=swutgt-authentication;")
                or app.get("signInAudience") != "AzureADMyOrg"
                or app.get("passwordCredentials") or app.get("keyCredentials") for app in values):
            raise ValueError("Existing portal registration is not managed, single-tenant and credential-free")
        registrations[name] = bool(values)
        if not values:
            blockers.append(name + " registration has not been applied")

    mfa, licensed = False, False
    if reader_id is None:
        blockers.append("Explicit approved human reader selection is absent")
    else:
        reader = vpn_access.get("/users/" + reader_id + "?$select=id,accountEnabled,assignedPlans")
        if reader.get("id") != reader_id or reader.get("accountEnabled") is not True:
            raise ValueError("Approved reader must be an existing enabled human user")
        reader_roles = vpn_access.collection("/users/" + reader_id + "/transitiveMemberOf/microsoft.graph.directoryRole")
        templates = {role["roleTemplateId"] for role in reader_roles}
        policies = vpn_access.collection("/identity/conditionalAccess/policies")
        mfa = any(mfa_covers_reader(item, reader_id, templates) for item in policies)
        licensed = licensed_reader(reader, vpn_access.collection("/subscribedSkus"))
        if not mfa:
            blockers.append("Applicable unconditional application MFA is not proven for the approved reader")
        if not licensed:
            blockers.append("Approved reader's assigned active Entra Premium licensing is not proven")

    digest = portal.get("runtimeDigest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        blockers.append("Approved immutable runtime image digest is absent")
    blockers.extend([
        "Actual published image/source binding and limited-container checks still require verification",
        "Container Apps availability/quota and actual private hosting validation remain required",
    ])
    if "evidence-portal" not in bicep_artifacts.TEMPLATES:
        blockers.append("Portal root is outside admitted lifecycle deployment artifacts")
    return {
        "status": "blocked", "sourceSha": source_sha,
        "scope": {key: lifecycle.CONFIG[key] for key in ("tenantId", "subscriptionId", "resourceGroups")},
        "foundations": foundations, "providersRegistered": providers,
        "applicationAdministratorActive": administrator, "registrationsPresent": registrations,
        "applicationRegistrationAllowed": registration_allowed,
        "approvedReaderSelected": reader_id is not None, "readerMfaVerified": mfa,
        "readerPremiumLicenseVerified": licensed, "costEstimate": estimate, "blockers": blockers,
        "deploymentAuthorized": False, "azureChanged": False, "liveAcceptanceVerified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--cost-policy")
    parser.add_argument("--output")
    args = parser.parse_args()
    try:
        manifest = lifecycle.load_manifest(args.manifest)
        policy = session_lifecycle.read(args.cost_policy) if args.cost_policy else None
        report = inspect(manifest, policy)
        if args.output:
            path = session_lifecycle.safe_path(args.output)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x", encoding="utf-8") as stream:
                json.dump(report, stream, indent=2, allow_nan=False)
        print(json.dumps(report, indent=2, allow_nan=False))
        raise SystemExit(1)
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
