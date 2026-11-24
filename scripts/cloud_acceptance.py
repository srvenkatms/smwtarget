"""Verify powered-site buffering and every original event's private cloud replay."""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import time
import uuid

import azure_credentials
import environment
import lifecycle
import runner
import site_activation
import site_health
import verify_ingestion

COLUMNS = ("EventId", "Copies", "Source", "Kind", "ObservedAt")


def replay_query(evidence):
    start = datetime.fromisoformat(evidence["from"])
    end = datetime.fromisoformat(evidence["through"])
    if start.tzinfo is None or end.tzinfo is None or (end - start).total_seconds() < 900:
        raise ValueError("Replay requires the actual fifteen-minute observation window")
    return f"""
TargetEvidence_CL
| where TimeGenerated > ago(1h)
| where ObservedAt between (datetime({start.isoformat()}) .. datetime({end.isoformat()}))
| where UtilityId == "utility-demo-001" and Simulation == true and SchemaVersion == "1"
| where (Source == "plant" and Kind == "process") or (Source == "hmi" and Kind == "hmi-health")
| summarize Copies=count(), Source=take_any(Source), Kind=take_any(Kind), ObservedAt=take_any(ObservedAt) by EventId
| project EventId, Copies, Source, Kind, ObservedAt
"""


def match_replay(rows, evidence):
    counts = {}
    ids = []
    copies = 0
    for event_id, count, source, kind, stamp in rows:
        if (str(uuid.UUID(event_id)) != event_id or type(count) is not int or count < 1
                or (source, kind) not in (("plant", "process"), ("hmi", "hmi-health"))):
            raise ValueError("Invalid cloud replay record")
        observed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if not datetime.fromisoformat(evidence["from"]) <= observed <= datetime.fromisoformat(evidence["through"]):
            raise ValueError("Cloud replay record is outside the actual outage")
        ids.append(event_id)
        copies += count
        counts[(source, kind)] = counts.get((source, kind), 0) + 1
    if len(set(ids)) != len(ids):
        raise ValueError("Cloud replay query did not deduplicate stable identities")
    expected = {(item["source"], item["kind"]): item["records"] for item in evidence["sources"]}
    digest = hashlib.sha256("\n".join(sorted(ids)).encode()).hexdigest()
    return counts == expected and len(ids) == evidence["records"] and digest == evidence["eventIdsSha256"], copies


def exercise(manifest):
    lifecycle.gates(manifest)
    site_health.inspect_site(manifest)
    site_activation.intended_vm(manifest, "edge")
    reference = runner.reference()
    runner.deploy_template("site-command.bicep", f"cloud-loss-{reference}", {
        "location": manifest["location"], "vmName": "vm-tgt-gateway",
        "operation": "accept-cloud-loss", "runReference": reference,
    }, resource_group=lifecycle.GROUPS[0])
    command = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
        "--vm-name", "vm-tgt-gateway", "--name", f"target-accept-cloud-loss-{reference}", "--expand", "instanceView")
    view = command.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError("Controlled cloud-loss check failed; inspect its exact guest command and recovery timer")
    report = json.loads(view.get("output", "null"))
    if (not isinstance(report, dict) or report.get("role") != "gateway"
            or report.get("operation") != "accept-cloud-loss" or report.get("outageSeconds", 0) < 960
            or report.get("rejectedPackets", 0) < 1 or report.get("ruleRemoved") is not True
            or report.get("outboxDrained") is not True or report.get("cloudReplayVerified") is not False):
        raise ValueError("Guest did not prove the bounded relay fault and restoration")
    query = replay_query(report["queued"])
    workspace = lifecycle.outputs()["foundation"]["workspaceCustomerId"]
    with azure_credentials.credential() as identity:
        for attempt in range(20):
            rows = verify_ingestion.query(identity, workspace, query, columns=COLUMNS)
            matches, copies = match_replay(rows, report["queued"])
            if matches:
                report["cloudReplayVerified"] = True
                report["rawCloudCopies"] = copies
                break
            if attempt < 19:
                time.sleep(30)
        else:
            raise RuntimeError("Private cloud records do not match every original queued event; no replay acceptance")
    site_health.inspect_site(manifest)
    verify_ingestion.check(manifest)
    report.update({"workflowSha": os.environ["GITHUB_WORKFLOW_SHA"], "runReference": reference,
                   "originalProvisionReference": manifest["fullDeployment"]["finalizeProvisionReference"]})
    environment.write_json(Path(".local/cloud-loss-receipt.json"), report)
    print(json.dumps({"actualCloudLossAcceptance": report}), flush=True)
    return report


if __name__ == "__main__":
    from post_deploy import checked_site
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--github-inputs", action="store_true")
    args = parser.parse_args()
    if args.github_inputs:
        environment.github_inputs("finalize", args.manifest, Path(".local/cloud-loss-context.json"))
    exercise(checked_site(lifecycle.load_manifest(args.manifest)))
