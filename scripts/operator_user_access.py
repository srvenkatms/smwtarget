"""Explicitly approved, VM-only Entra user-login assignment through Bicep."""
import argparse
from pathlib import Path
import sys
from urllib.parse import quote
import uuid

import environment
import lifecycle
import site_power
import vpn_access

ROLE = "fb879df8-f326-4884-b1cf-06f3ad86be52"


def deploy(manifest, username, approval):
    if not isinstance(approval, str) or not approval.strip() or len(approval) > 256:
        raise ValueError("Explicit user-login access approval reference required")
    if not isinstance(username, str) or username.count("@") != 1 or any(c.isspace() for c in username):
        raise ValueError("An existing Entra user principal name is required")
    vms = site_power.inventory(manifest)
    vm = next(item for item in vms if item["id"].endswith("/vm-tgt-operator"))
    user = vpn_access.get("/users/" + quote(username, safe="") +
                          "?$select=id,userPrincipalName,accountEnabled,userType")
    if (user.get("accountEnabled") is not True or user.get("userType") != "Member"
            or user.get("userPrincipalName", "").casefold() != username.casefold()):
        raise ValueError("Login assignment requires an enabled, existing member of the guarded tenant")
    principal = str(uuid.UUID(user["id"]))
    role_id = f"/subscriptions/{lifecycle.SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/{ROLE}"
    lifecycle.az("deployment", "group", "create", "--resource-group", lifecycle.GROUPS[0],
                 "--name", "smwtarget-operator-user-access",
                 "--template-file", str(lifecycle.bicep_template("operator-user-access")),
                 "--parameters", f"principalId={principal}", f"approvalReference={approval}")
    assignments = lifecycle.az(
        "role", "assignment", "list", "--scope", vm["id"],
        "--fill-principal-name", "false", "--fill-role-definition-name", "false")
    matching = [item for item in assignments if item.get("principalId") == principal
                and item.get("scope", "").casefold() == vm["id"].casefold()
                and item.get("roleDefinitionId", "").casefold() == role_id.casefold()
                and item.get("principalType") == "User"]
    if len(matching) != 1:
        raise RuntimeError("Exact VM-scoped user-login assignment not verified; inspect before retrying")
    if site_power.inventory(manifest) != vms:
        raise RuntimeError("VM identities changed during login assignment; no successful access claim")
    return {"assignmentId": matching[0]["id"], "scope": vm["id"],
            "role": "Virtual Machine User Login", "approvalReference": approval,
            "userLoginAssignmentVerified": True, "humanSignInVerified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--approval-reference", required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.receipt.exists():
            raise ValueError("Existing access receipt is preserved; verify it before another deployment")
        report = deploy(lifecycle.load_manifest(args.manifest), args.username, args.approval_reference)
        environment.write_json(args.receipt, report)
        print("Exact VM User Login assignment verified. Actual Entra/MFA sign-in is still required.")
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error
