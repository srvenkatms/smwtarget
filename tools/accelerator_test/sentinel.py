"""Prepare the synthetic Sentinel scenario and inspect Azure prerequisites without writes.

This is not a Sentinel incident generator, playbook, worker dispatcher or E2E runner.
Preparing a fixture must never be reported as execution of those integrations.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
import uuid

from .scenarios import sentinel_failed_logins_with_plant, validate_hmi_plant_records

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "site"))

from target.cyber_incident import RULE_RESOURCE_ID, SENTINEL_RESOURCE_ID, SUBSCRIPTION, TENANT

STAGES = (
    ("ingestion", "Verify exact synthetic records in Azure"),
    ("detection", "Observe the actual Sentinel analytics alert and incident"),
    ("notification", "Observe the Sentinel-owned initial test notification"),
    ("dispatch", "Observe authenticated durable dispatch to the private worker"),
    ("context", "Verify native incident, alert, entity and plant-evidence enrichment"),
    ("assessment", "Observe validated utility assessment results"),
    ("update", "Observe the worker-owned final test notification"),
)


class SentinelPreparation:
    """Expose preparation/readiness only; never promote it to an execution receipt."""
    def __init__(self, path, *, root=ROOT):
        self.path = Path(path)
        if (self.path.name != "preparation.json" or self.path.is_symlink()
                or self.path.resolve().parent.parent != (root / ".local").resolve()):
            raise ValueError("Select one named .local Sentinel preparation.json")

    def read(self):
        from .hmi_receipts import load
        if not self.path.exists():
            return None
        result = load(self.path)
        if (result["scenario"] != "sentinel" or result["status"] != "prepared-not-executed"
                or result["runId"] != result["plan"]["runId"]
                or result["steps"] != [{"id": key, "name": name, "status": "not-executed"}
                                       for key, name in STAGES]
                or result["actualHmiRequests"] != 0 or result["equipmentActions"] != 0
                or result["readiness"]["ruleId"] != RULE_RESOURCE_ID
                or result["readiness"]["e2eExecuted"] is not False
                or any(result["readiness"][key] != 0 for key in ("azureWrites", "modelCalls", "emailsSent"))):
            raise ValueError("Sentinel preparation cannot be presented as an executed E2E run")
        parts = batches(result["plan"])
        if result["batches"] != {key: [row["EventId"] for row in rows] for key, rows in parts.items()}:
            raise ValueError("Sentinel staged batch identities differ")
        return {**result, "readOnly": True}


def batches(plan):
    """Partition a validated plan; never upload its future after-window in advance."""
    if plan.get("scenario") != "sentinel" or plan.get("synthetic") is not True:
        raise ValueError("A distinct synthetic Sentinel scenario is required")
    context = validate_hmi_plant_records(plan["records"], plan["runId"], sentinel=True)
    if context != plan["plantContext"]:
        raise ValueError("Sentinel source records and temporal manifest differ")
    end = datetime.fromisoformat(context["activityEnd"])
    return {
        "initial": [row for row in plan["records"] if datetime.fromisoformat(row["ObservedAt"]) <= end],
        "after": [row for row in plan["records"] if datetime.fromisoformat(row["ObservedAt"]) > end],
    }


def due_records(plan, now):
    """Only choose already-observable rows; this does not authorize or perform upload."""
    if now.utcoffset() != timedelta(0):
        raise ValueError("An explicit UTC submission clock is required")
    parts = batches(plan)
    return [row for phase in parts.values() for row in phase
            if datetime.fromisoformat(row["ObservedAt"]) <= now]


def inspect_sentinel(cloud):
    """Read the fixed Target rule and automation inventory, without inferring execution."""
    account = cloud.az("account", "show")
    if account["id"] != SUBSCRIPTION or account["tenantId"] != TENANT:
        raise ValueError("Exact Target tenant/subscription required")
    rule = cloud.az("rest", "--method", "GET", "--url",
                    "https://management.azure.com" + RULE_RESOURCE_ID + "?api-version=2024-03-01")
    if rule["id"].casefold() != RULE_RESOURCE_ID.casefold() or rule["kind"] != "Scheduled":
        raise ValueError("Exact Target scheduled Sentinel rule required")
    properties = rule["properties"]
    expected = (ROOT / "infra" / "detections" / "hmi-login-failures.kql").read_text(encoding="utf-8")
    query_matches = properties["query"].replace("\r\n", "\n").strip() == expected.strip()
    inventory = cloud.az("rest", "--method", "GET", "--url",
                         "https://management.azure.com" + SENTINEL_RESOURCE_ID +
                         "/automationRules?api-version=2024-03-01")
    if inventory.get("nextLink"):
        raise ValueError("Incomplete Sentinel automation inventory; absence cannot be inferred")
    prefix = SENTINEL_RESOURCE_ID.casefold() + "/automationrules/"
    automation = []
    for item in inventory["value"]:
        if not item["id"].casefold().startswith(prefix):
            raise ValueError("Automation rule is outside the Target workspace")
        automation.append({"id": item["id"],
                           "enabled": item["properties"]["triggeringLogic"]["isEnabled"]})
    blockers = []
    if properties["enabled"] is not True:
        blockers.append("The Sentinel HMI analytics rule is disabled.")
    if (not query_matches or properties["queryFrequency"] != "PT5M"
            or properties["queryPeriod"] != "PT5M"):
        blockers.append("The live detection query or five-minute scheduling contract differs.")
    if properties["incidentConfiguration"]["createIncident"] is not True:
        blockers.append("The native rule does not create incidents.")
    if not any(item["enabled"] is True for item in automation):
        blockers.append("No enabled Sentinel automation rule exists for notification/worker integration.")
    return {
        "observedAt": datetime.now(timezone.utc).isoformat(),
        "ruleId": RULE_RESOURCE_ID, "ruleEnabled": properties["enabled"],
        "queryMatchesSource": query_matches, "queryFrequency": properties["queryFrequency"],
        "queryPeriod": properties["queryPeriod"],
        "createsIncidents": properties["incidentConfiguration"]["createIncident"],
        "automationRules": automation, "blockers": blockers,
        "requiresAcceptance": [
            "Exact-rule automation binding and labelled initial notification",
            "Workload authentication, durable deduplication and private worker connectivity",
            "Authoritative linked Sentinel alerts/entities/evidence, not only incident metadata",
            "Native assessment and final-notification receipts without human-approval fabrication",
        ],
        "azureWrites": 0, "modelCalls": 0, "emailsSent": 0, "e2eExecuted": False,
    }


def prepare(cloud, output):
    """Save one exclusive local preparation, using the actual published policy."""
    directory = Path(output)
    boundary = ROOT / ".local"
    if directory.is_symlink() or directory.resolve().parent != boundary.resolve() or directory.exists():
        raise ValueError("Use a new named preparation directory directly inside this worktree's .local")
    readiness = inspect_sentinel(cloud)
    binding = cloud.inspect()
    plan = sentinel_failed_logins_with_plant(
        str(uuid.uuid4()), datetime.now(timezone.utc), binding["policy"])
    parts = batches(plan)
    result = {
        "scenario": "sentinel", "status": "prepared-not-executed", "runId": plan["runId"],
        "readiness": readiness, "plan": plan,
        "configurationVersion": binding["configurationVersion"],
        "configurationSha256": binding["configurationSha256"],
        "batches": {key: [row["EventId"] for row in rows] for key, rows in parts.items()},
        "steps": [{"id": key, "name": name, "status": "not-executed"} for key, name in STAGES],
        "sourceSha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "actualHmiRequests": 0, "equipmentActions": 0,
    }
    directory.mkdir()
    with (directory / "preparation.json").open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, allow_nan=False)
        handle.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--azure-config-dir", required=True, type=Path)
    parser.add_argument("--cli-python", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path,
                        help="New .local directory; preparation only, no uploads or Azure mutations")
    args = parser.parse_args()
    from .cloud import Cloud
    result = prepare(Cloud(args.cli_python, args.azure_config_dir), args.output)
    print(json.dumps({key: value for key, value in result.items() if key != "plan"}, indent=2))


if __name__ == "__main__":
    main()
