"""Reviewable target bindings. Never activates a profile, logs in or deploys."""
import argparse
import json
import os
from pathlib import Path
import uuid

ROOT = Path(__file__).resolve().parents[1]
KEYS = {"tenantId", "subscriptionId", "environment", "preferredLocation",
        "budgetAmount", "budgetCurrency", "budgetPeriod", "resourceGroups"}
GROUPS = ["rg-swutgt-u001-site", "rg-swutgt-u001-data", "rg-swutgt-platform"]


def load_target(path):
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != KEYS:
        raise ValueError("Unexpected reviewed target-profile schema")
    for key in ("tenantId", "subscriptionId"):
        if not isinstance(value[key], str) or str(uuid.UUID(value[key])) != value[key]:
            raise ValueError("Target tenant/subscription IDs must be canonical GUIDs")
    if (value["environment"] != "swutgt-phase1" or value["resourceGroups"] != GROUPS
            or value["preferredLocation"] != "westus3"):
        raise ValueError("This sequential-target mode preserves the reviewed Phase 1 names, ranges and candidate region")
    if (type(value["budgetAmount"]) is not int or value["budgetAmount"] <= 0
            or value["budgetCurrency"] != "USD" or value["budgetPeriod"] != "Monthly"):
        raise ValueError("An explicit positive USD monthly planning budget is required")
    return value


def bindings(profile):
    return {key: profile[key] for key in ("tenantId", "subscriptionId", "resourceGroups")}


def type_source(profile):
    return (f"@export()\ntype TargetTenant = '{profile['tenantId']}'\n\n"
            f"@export()\ntype TargetSubscription = '{profile['subscriptionId']}'\n")


def check(root=ROOT):
    profile = load_target(root / "config" / "environment.json")
    if (root / "infra" / "target-profile.bicep").read_text(encoding="utf-8") != type_source(profile):
        raise ValueError("Generated Bicep target types do not match the reviewed target profile")
    if json.loads((root / "site" / "target" / "target_scope.json").read_text()) != bindings(profile):
        raise ValueError("Runtime-image scope snapshot does not match the reviewed target profile")
    return profile


def prepare(tenant, subscription, destination, root=ROOT):
    current = check(root)
    candidate = {**current, "tenantId": tenant, "subscriptionId": subscription}
    # Use the same validator without changing the active source profile.
    for value in (tenant, subscription):
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError("Candidate target IDs must be explicit canonical GUIDs")
    if tenant == current["tenantId"] or subscription == current["subscriptionId"]:
        raise ValueError("This candidate mode requires both a different tenant and subscription")
    destination = Path(destination).absolute()
    if any(item.is_symlink() or getattr(item, "is_junction", lambda: False)()
           for item in (destination, *destination.parents)):
        raise ValueError("Candidate output cannot traverse links or junctions")
    destination.mkdir(mode=0o700, exist_ok=False)
    manifest = json.loads((root / "config" / "deployment.example.json").read_text())
    manifest.update(tenantId=tenant, subscriptionId=subscription,
                    approvalReference="", budgetPeriodConfirmation="Requires new-target review.")
    manifest.pop("costApproval", None)
    for name in ("budgetStartDate", "budgetEndDate", "sshPublicKeyPath", "operatorGroupObjectId",
                 "administratorGroupObjectId", "publisherObjectId", "runtimeImage", "openplcImage",
                 "hmiSecretUri", "edgeSecretUri", "hmiSecretResourceId", "edgeSecretResourceId"):
        manifest[name] = ""
    manifest["budgetContactEmails"] = []
    manifest["estimate"] = {"total": None, "currency": "USD", "period": "Monthly",
                           "allRequiredCostsIncluded": False}
    manifest["prerequisites"] = {name: False for name in manifest["prerequisites"]}
    documents = {
        "config/environment.json": json.dumps(candidate, indent=2) + "\n",
        "config/deployment.example.json": json.dumps(manifest, indent=2) + "\n",
        "infra/target-profile.bicep": type_source(candidate),
        "site/target/target_scope.json": json.dumps(bindings(candidate), indent=2) + "\n",
        "review-status.json": json.dumps({
            "deploymentAuthorized": False, "activeProfileChanged": False,
            "parallelEnvironmentsSupported": False,
            "required": ["Review and commit target bindings together; compile and rebuild target-bound images.",
                         "Reauthorize Azure/GitHub identities and exact-source federation in the new tenant.",
                         "Review region/quota, full costs, MFA/consent, licensing and private networking.",
                         "Create target-specific external secrets/certificates; do not reuse original protected records.",
                         "Restore retained data separately and verify actual private service/evidence acceptance."],
        }, indent=2) + "\n",
    }
    try:
        for name, body in documents.items():
            path = destination.joinpath(*name.split("/"))
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x", encoding="utf-8", newline="\n") as stream:
                os.chmod(path, 0o600)
                stream.write(body)
    except OSError as error:
        raise ValueError("Candidate output is incomplete; inspect it before retrying") from error
    return candidate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("check")
    verify.add_argument("--github-output", type=Path)
    candidate = commands.add_parser("prepare")
    candidate.add_argument("--tenant-id", required=True)
    candidate.add_argument("--subscription-id", required=True)
    candidate.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "check":
            profile = check()
            if args.github_output:
                with args.github_output.open("a", encoding="utf-8") as output:
                    output.write(f"tenant_id={profile['tenantId']}\nsubscription_id={profile['subscriptionId']}\n")
            print("Source profile, Bicep allowlists and runtime scope snapshot agree; not live deployment acceptance.")
        else:
            prepare(args.tenant_id, args.subscription_id, args.destination)
            print("Review-only candidate created. Active source/authentication and Azure remain unchanged.")
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.exit(1, f"BLOCKED: {error}\n")


if __name__ == "__main__":
    main()
