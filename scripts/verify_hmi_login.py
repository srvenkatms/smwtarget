"""Verify a bounded human HMI sign-in audit through existing private ingestion."""
import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import re
import uuid

import azure_credentials
import environment
import lifecycle
from post_deploy import checked_site
import runner
from runtime_recovery import operator_username
from verify_recovery import identities
import verify_ingestion

COLUMNS = ("EventId", "ObservedAt", "Actor", "Result", "SourceAddress", "Operation", "RequestId")


def window(start, end, *, now=None):
    values = []
    for value in (start, end):
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
            raise ValueError("HMI login window requires explicit second-resolution UTC timestamps")
        values.append(datetime.fromisoformat(value.replace("Z", "+00:00")))
    now = now or datetime.now(timezone.utc)
    if not (now - timedelta(days=1) <= values[0] < values[1] <= now + timedelta(minutes=1)
            and values[1] - values[0] <= timedelta(hours=1)):
        raise ValueError("HMI login window must be at most one hour within the last day")
    return tuple(values)


def query_text(start, end):
    return f"""
TargetEvidence_CL
| where TimeGenerated > ago(1d)
| where ObservedAt between (datetime({start:%Y-%m-%dT%H:%M:%SZ}) .. datetime({end:%Y-%m-%dT%H:%M:%SZ}))
| where UtilityId == "utility-demo-001" and Source == "hmi" and Kind == "hmi-audit"
| where Simulation == true and SchemaVersion == "1"
| extend p=parse_json(Payload)
| where tostring(p.path) == "/login" and tostring(p.method) == "POST"
| where tostring(p.actor) == "{operator_username()}" and toint(p.result) == 200
| where tostring(p.action.operation) == "sign-in"
| summarize arg_max(TimeGenerated, *) by EventId
| top 20 by ObservedAt desc
| project EventId, ObservedAt, Actor=tostring(p.actor), Result=toint(p.result),
          SourceAddress=tostring(p.source), Operation=tostring(p.action.operation),
          RequestId=tostring(p.requestId)
"""


def verified_records(rows, start, end):
    records = []
    for row in rows:
        if not isinstance(row, list) or len(row) != len(COLUMNS):
            raise ValueError("Unexpected HMI login audit record")
        record = dict(zip(COLUMNS, row))
        observed = datetime.fromisoformat(record["ObservedAt"].replace("Z", "+00:00"))
        uuid.UUID(record["EventId"])
        uuid.UUID(record["RequestId"])
        address = ipaddress.ip_address(record["SourceAddress"])
        if (record["Actor"] != operator_username() or type(record["Result"]) is not int or record["Result"] != 200
                or record["Operation"] != "sign-in" or not start <= observed <= end
                or address not in ipaddress.ip_network("10.250.0.0/24")):
            raise ValueError("HMI login record is outside the approved actor/time/VPN scope")
        records.append(record)
    if not records:
        raise RuntimeError("No matching successful human HMI login audit found; no acceptance")
    return records


def check(manifest, start, end, *, dose_demo=False):
    start, end = window(start, end)
    manifest = checked_site(manifest)
    before = identities(manifest)
    report = {
        "workflowSha": os.environ["GITHUB_WORKFLOW_SHA"],
        "runReference": runner.reference(),
        "originalProvisionReference": manifest["fullDeployment"]["finalizeProvisionReference"],
        "queryStartUtc": start.isoformat(), "queryEndUtc": end.isoformat(),
        "loginAuditVerified": False, "operatorControlVerified": False, "agentSignedIn": False,
        "agentControlPosted": False, "identityPrincipals": before,
    }
    path = Path(".local/hmi-login-audit-receipt.json")
    environment.write_json(path, report)
    workspace = lifecycle.outputs()["foundation"]["workspaceCustomerId"]
    with azure_credentials.credential() as identity:
        rows = verify_ingestion.query(identity, workspace, query_text(start, end), columns=COLUMNS)
        report["records"] = verified_records(rows, start, end)
        if dose_demo:
            from verify_hmi_control import check as check_control
            report["humanDoseDemo"] = check_control(identity, workspace, start, end)
    environment.write_json(path, report)
    if identities(manifest) != before:
        raise RuntimeError("VM identities changed during HMI audit verification; no acceptance")
    report["loginAuditVerified"] = True
    report["operatorControlVerified"] = dose_demo
    report["verifiedAtUtc"] = datetime.now(timezone.utc).isoformat()
    environment.write_json(path, report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--github-inputs", action="store_true")
    parser.add_argument("--start", default=os.environ.get("TARGET_HMI_LOGIN_START"), required=False)
    parser.add_argument("--end", default=os.environ.get("TARGET_HMI_LOGIN_END"), required=False)
    parser.add_argument("--verify-dose-demo", action="store_true",
                        help="Also read-only verify human ClDoseSetpoint 1.3 then restored 1.2 and process response")
    args = parser.parse_args()
    window(args.start, args.end)
    if args.github_inputs:
        environment.github_inputs("finalize", args.manifest, Path(".local/hmi-login-context.json"))
    check(lifecycle.load_manifest(args.manifest), args.start, args.end, dose_demo=args.verify_dose_demo)
