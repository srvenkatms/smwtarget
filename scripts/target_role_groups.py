"""Prepare, apply once and reconcile only the owned Target application role groups."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import uuid

import lifecycle
from evidence_registration import identifier
from replacement_pair import AzureRead, fingerprint
from session_lifecycle import source

GROUPS = (
    ("smwtarget-approvers-publishers", "Target Approvers and Publishers", "Target.ApproverPublisher"),
    ("smwtarget-approvers", "Target Approvers", "Target.Approver"),
)
APPLICATIONS = ("smwtarget-evidence-api", "smwtarget-evidence-portal")
ROLE_FIELDS = ("allowedMemberTypes", "description", "displayName", "id", "isEnabled", "value")
CONFIRMATION = "CREATE TARGET APPLICATION ROLE GROUPS"


def write(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)


def collection(azure, path):
    value = azure.invoke("rest", "--method", "get", "--url", "https://graph.microsoft.com/v1.0" + path)
    if not isinstance(value.get("value"), list) or value.get("@odata.nextLink"):
        raise ValueError("A complete bounded directory read is required; no partial inventory accepted")
    return value["value"]


def applications(azure):
    result = {}
    for name in APPLICATIONS:
        found = collection(azure, f"/applications?$filter=uniqueName%20eq%20'{name}'")
        if (len(found) != 1 or not (found[0].get("notes") or "").startswith("managedBy=smwtarget;")
                or found[0].get("passwordCredentials") or found[0].get("keyCredentials")
                or found[0].get("signInAudience") != "AzureADMyOrg"):
            raise ValueError("The exact existing owned single-tenant credential-free applications are required")
        result[name] = found[0]
    return result


def role_identifier(value):
    return str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
        lifecycle.TENANT + "-" + ("smwtarget-approver-publisher" if value.endswith("Publisher") else "smwtarget-approver")))


def verify_applications(current, before):
    for name in APPLICATIONS:
        old, new = before[name], current[name]
        if name == APPLICATIONS[0]:
            old, new = ({key: value for key, value in item.items() if key != "appRoles"} for item in (old, new))
        if old != new:
            raise ValueError("An unrelated application property changed; inspect, do not overwrite")
    prior = [{key: role[key] for key in ROLE_FIELDS} for role in before[APPLICATIONS[0]]["appRoles"]]
    normalized = [{key: role[key] for key in ROLE_FIELDS} for role in current[APPLICATIONS[0]]["appRoles"]]
    if any(role not in normalized for role in prior) or len(normalized) != len(prior) + 2:
        raise ValueError("Existing application roles must be preserved, with only two added roles")
    for _, _, value in GROUPS:
        found = [role for role in normalized if role["value"] == value]
        if (len(found) != 1 or found[0]["id"] != role_identifier(value)
                or found[0]["allowedMemberTypes"] != ["User"] or found[0]["isEnabled"] is not True):
            raise ValueError("Only the exact enabled native Target user roles may have been added")


def prepare(azure, directory, members, reconcile=None):
    members = sorted(identifier(value) for value in members)
    if not members or len(members) != len(set(members)):
        raise ValueError("An explicit nonduplicate member list is required")
    apps = applications(azure)
    if reconcile is not None:
        if (reconcile.get("tenantId") != lifecycle.TENANT or reconcile.get("subscriptionId") != lifecycle.SUBSCRIPTION
                or reconcile.get("fullMemberObjectIds") != members):
            raise ValueError("Recovery must preserve the original exact scope and membership")
        verify_applications(apps, reconcile["applications"])
    me = azure.invoke("rest", "--method", "get", "--url", "https://graph.microsoft.com/v1.0/me?$select=id")
    owner = identifier(me["id"])
    for app in apps.values():
        if owner not in {item["id"] for item in collection(azure, f"/applications/{app['id']}/owners")}:
            raise ValueError("The existing signed-in administrator must own both Target applications")
    for member in members:
        user = azure.invoke("rest", "--method", "get", "--url",
            f"https://graph.microsoft.com/v1.0/users/{member}?$select=id,accountEnabled,userType")
        licenses = collection(azure, f"/users/{member}/licenseDetails")
        if (user.get("id") != member or user.get("accountEnabled") is not True
                or user.get("userType") != "Member"
                or not any(plan.get("servicePlanName") in ("AAD_PREMIUM", "AAD_PREMIUM_P2")
                           and plan.get("provisioningStatus") == "Success"
                           for license in licenses for plan in license.get("servicePlans", []))):
            raise ValueError("Each enabled member must already have supported group application-assignment licensing")
    for unique, _, _ in GROUPS:
        if collection(azure, f"/groups?$filter=uniqueName%20eq%20'{unique}'"):
            raise ValueError("A matching group exists: reconcile it read-only instead of recreating or adopting it")
    api, spa = (apps[name] for name in APPLICATIONS)
    if reconcile is None and any(role.get("value") in {group[2] for group in GROUPS} for role in api["appRoles"]):
        raise ValueError("Target roles already exist: inspect before attempting any mutation")
    principals = {}
    for app in (api, spa):
        found = collection(azure, f"/servicePrincipals?$filter=appId%20eq%20'{app['appId']}'")
        if len(found) != 1 or not found[0].get("appRoleAssignmentRequired") or not found[0].get("accountEnabled"):
            raise ValueError("Existing enabled, assignment-required enterprise applications are required")
        principals[app["appId"]] = found[0]
    plan = {"sourceSha": source(), "tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION,
            "ownerObjectId": owner, "fullMemberObjectIds": members, "applications": apps,
            "baselineApplications": reconcile["applications"] if reconcile else apps,
            "principals": principals, "groups": GROUPS,
            "createdAt": datetime.now(timezone.utc).isoformat(),
            "consentChanges": False, "azureRolesChanged": False, "defenderAccessChanged": False}
    write(directory / "plan.json", plan)
    return plan


def verify(azure, plan, directory):
    current = applications(azure)
    before = plan["baselineApplications"]
    api = current[APPLICATIONS[0]]
    verify_applications(current, before)
    groups = []
    for unique, display, value in GROUPS:
        found = collection(azure, f"/groups?$filter=uniqueName%20eq%20'{unique}'")
        roles = [role for role in api["appRoles"] if role["value"] == value]
        expected_id = role_identifier(value)
        if (len(found) != 1 or len(roles) != 1 or roles[0]["id"] != expected_id
                or roles[0].get("allowedMemberTypes") != ["User"] or roles[0].get("isEnabled") is not True):
            raise ValueError("Exact native application roles and groups required")
        group = found[0]
        members = sorted(item["id"] for item in collection(azure, f"/groups/{group['id']}/members"))
        owners = sorted(item["id"] for item in collection(azure, f"/groups/{group['id']}/owners"))
        if (group.get("displayName") != display or not group.get("securityEnabled")
                or group.get("mailEnabled") is not False or group.get("isAssignableToRole") is not False
                or not group.get("description", "").startswith("managedBy=smwtarget;")
                or owners != [plan["ownerObjectId"]]
                or members != (plan["fullMemberObjectIds"] if value.endswith("Publisher") else [])):
            raise ValueError("Group properties, ownership or exact requested membership differ")
        assignments = collection(azure, f"/groups/{group['id']}/appRoleAssignments")
        expected = {(plan["principals"][api["appId"]]["id"], expected_id),
                    (plan["principals"][current[APPLICATIONS[1]]["appId"]]["id"],
                     "00000000-0000-0000-0000-000000000000")}
        if value == "Target.ApproverPublisher":
            expected.add((plan["principals"][api["appId"]]["id"],
                str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
                    lifecycle.TENANT + "-smwtarget-evidence-reader"))))
        if {(item["resourceId"], item["appRoleId"]) for item in assignments} != expected:
            raise ValueError("Only the expected Target application assignments may be present")
        groups.append({"id": group["id"], "name": display, "members": members,
                       "applicationRole": value, "assignments": list(sorted(expected))})
    result = {"sourceSha": plan["sourceSha"], "groups": groups, "status": "verified",
              "verifiedAt": datetime.now(timezone.utc).isoformat(), "consentChanged": False,
              "azureOrDefenderRolesChanged": False, "runtimeActivated": False}
    write(directory / ("verified-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f") + ".json"), result)
    return result


def apply(azure, plan, directory, confirmation):
    if (confirmation != CONFIRMATION or plan["sourceSha"] != source()
            or plan["tenantId"] != lifecycle.TENANT or plan["subscriptionId"] != lifecycle.SUBSCRIPTION
            or fingerprint(applications(azure)) != fingerprint(plan["applications"])):
        raise ValueError("Exact confirmation, unchanged owned applications, source and tenant/subscription required")
    if (directory / "submission.json").exists():
        raise ValueError("Submission exists: reconcile read-only, never repeat an uncertain mutation")
    for unique, _, _ in GROUPS:
        if collection(azure, f"/groups?$filter=uniqueName%20eq%20'{unique}'"):
            raise ValueError("Directory changed since preparation")
    api, spa = (plan["applications"][name] for name in APPLICATIONS)
    values = {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
              "creationApproved": True, "apiAppId": api["appId"], "spaAppId": spa["appId"],
              "ownerObjectId": plan["ownerObjectId"], "fullMemberObjectIds": plan["fullMemberObjectIds"],
              "retainedApiRoles": [{key: role[key] for key in ROLE_FIELDS}
                                  for role in plan["baselineApplications"][APPLICATIONS[0]]["appRoles"]]}
    parameters = directory / "parameters.json"
    write(parameters, {"parameters": {key: {"value": value} for key, value in values.items()}})
    name = "target-application-role-groups-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    write(directory / "submission.json", {"name": name, "planSha256": fingerprint(plan),
                                         "submittedAt": datetime.now(timezone.utc).isoformat()})
    result = azure.invoke("deployment", "sub", "create", "--name", name,
        "--location", lifecycle.CONFIG["preferredLocation"],
        "--template-file", str(lifecycle.bicep_template("target-role-groups")),
        "--parameters", "@" + str(parameters), timeout=600)
    write(directory / "deployment.json", result)
    if result.get("properties", {}).get("provisioningState") != "Succeeded":
        raise ValueError("Inspect partial deployment; do not retry")
    return verify(azure, plan, directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "apply", "verify"))
    parser.add_argument("--receipt-directory", type=Path, required=True)
    parser.add_argument("--azure-cli", type=Path, required=True)
    parser.add_argument("--full-member-object-id", action="append", default=[])
    parser.add_argument("--reconcile-plan", type=Path)
    parser.add_argument("--confirmation")
    args = parser.parse_args()
    try:
        azure = AzureRead(args.azure_cli)
        directory = args.receipt_directory.resolve()
        directory.mkdir(parents=True, exist_ok=True)
        if args.phase == "prepare":
            reconcile = json.loads(args.reconcile_plan.read_text()) if args.reconcile_plan else None
            result = prepare(azure, directory, args.full_member_object_id, reconcile)
            print(json.dumps({key: result[key] for key in ("sourceSha", "groups", "fullMemberObjectIds")}))
        else:
            plan = json.loads((directory / "plan.json").read_text())
            result = (apply(azure, plan, directory, args.confirmation) if args.phase == "apply"
                      else verify(azure, plan, directory))
            print(json.dumps(result))
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
