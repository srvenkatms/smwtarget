"""Read-only cloud evidence contracts; source records are data, never instructions."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
import uuid

from .utility_scope import DEFAULT_UTILITY, UTILITY_SYNC, admitted_utility, synthetic_event_id

UTILITY = DEFAULT_UTILITY
SCOPE = json.loads(Path(__file__).with_name("target_scope.json").read_text())
TENANT = SCOPE["tenantId"]
SUBSCRIPTION = SCOPE["subscriptionId"]

def owned_vm_ids(generation):
    if generation not in ("", "r1", "r2", "r3"):
        raise ValueError("Unsupported evidence replacement generation")
    return {
        role: f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{SCOPE['resourceGroups'][0]}/"
              f"providers/Microsoft.Compute/virtualMachines/vm-tgt-{role}"
              + (f"-{generation}" if generation and role in ("hmi", "gateway") else "")
        for role in ("plant", "hmi", "gateway", "operator")
    }


VM_IDS = owned_vm_ids(os.environ.get("EVIDENCE_REPLACEMENT_GENERATION", ""))
METRICS = {
    "TankLevelPct": ("percent", 0, 100),
    "ClResidual": ("mg/L", 0, 5),
    "FlowPctPerMin": ("percent/minute", 0, 100),
    "PumpLowSetpoint": ("percent", 0, 100),
    "PumpHighSetpoint": ("percent", 0, 100),
    "ClDoseSetpoint": ("mg/L", 0, 5),
    "PumpOverride": ("boolean", 0, 1),
    "Mode": ("enum", 0, 1),
    "PumpState": ("boolean", 0, 1),
    "DoseRate": ("mg/L", 0, 5),
}
COLUMNS = ("EventId", "ObservedAt", "IngestedAt", "Source", "Kind", "Payload", "ResourceId")
SYNTHETIC_FIELDS = {"SyntheticRunId", "SyntheticScenario"}


def synthetic_labels(payload):
    present = SYNTHETIC_FIELDS & payload.keys()
    if present:
        run = payload.get("SyntheticRunId")
        if (present != SYNTHETIC_FIELDS or not isinstance(run, str) or str(uuid.UUID(run)) != run
                or payload["SyntheticScenario"] not in ("normal", "gap", "concern")):
            raise ValueError("Invalid synthetic run labels")
    return present


def utc(value):
    if not isinstance(value, str):
        raise ValueError("Evidence timestamp must be an explicit UTC string")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None or result.utcoffset() != timedelta(0):
        raise ValueError("Evidence timestamp must be UTC")
    return result


def invalid_constant(value):
    raise ValueError("Non-finite JSON values are not evidence")


def bounded_minutes(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9]\d?", value) or int(value) > 60:
        raise ValueError("windowMinutes must be an integer from 1 to 60")
    return int(value)


@dataclass(frozen=True)
class PortalSettings:
    audience: str
    client_id: str
    workspace: str
    origin: str
    readers: dict
    hosting_mode: str = "direct-tls"

    def __post_init__(self):
        for value in (self.audience, self.client_id, self.workspace):
            if str(uuid.UUID(value)) != value:
                raise ValueError("Portal identity/workspace IDs must be canonical GUIDs")
        origins = {
            "direct-tls": r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)*\.swutgt\.internal",
            "container-apps": r"https://ca-swutgt-evidence\.[a-z0-9-]+\.westus3\.azurecontainerapps\.io",
        }
        if self.hosting_mode not in origins or not re.fullmatch(origins[self.hosting_mode], self.origin):
            raise ValueError("Portal requires its reviewed private HTTPS origin")
        if not isinstance(self.readers, dict) or not self.readers:
            raise ValueError("Explicit server-side reader assignments are required")
        for actor, utilities in self.readers.items():
            if (actor != "role:Target.ApproverPublisher" and str(uuid.UUID(actor)) != actor
                    or not isinstance(utilities, list) or not utilities
                    or any(not isinstance(utility, str) or utility not in (UTILITY, UTILITY_SYNC) for utility in utilities)
                    or len(utilities) != len(set(utilities))):
                raise ValueError("Reader must be an exact Entra object ID or publisher role scoped to admitted utilities")


def normalize(row, workspace, now, *, utility=UTILITY):
    admitted_utility(utility)
    if (not isinstance(row, list) or len(row) != len(COLUMNS)
            or not all(isinstance(value, str) for value in row)):
        raise ValueError("Unexpected evidence row shape")
    event_id, observed, ingested, source, kind, raw, resource_id = row
    seen, received = utc(observed), utc(ingested)
    if seen > now + timedelta(minutes=1) or received > now + timedelta(minutes=1):
        raise ValueError("Future-dated evidence is not accepted")
    if received < seen - timedelta(minutes=1):
        raise ValueError("Evidence ingestion precedes observation")
    if not isinstance(raw, str) or len(raw) > 32768:
        raise ValueError("Evidence payload exceeds its contract")
    payload = json.loads(raw, parse_constant=invalid_constant)
    if not isinstance(payload, dict):
        raise ValueError("Evidence payload must be an object")
    if utility == UTILITY_SYNC and (kind not in ("process", "hmi-health") or not synthetic_labels(payload)):
        raise ValueError("Utility-Sync admits only explicitly labelled synthetic process/health evidence")
    if utility == UTILITY_SYNC and event_id not in {
            synthetic_event_id(utility, payload["SyntheticRunId"], source, index) for index in range(3)}:
        raise ValueError("Synthetic record identity does not belong to this utility/run/source")
    if kind in ("process", "hmi-audit", "hmi-health", "collection-error"):
        uuid.UUID(event_id)
        expected = {"process": "plant", "hmi-audit": "hmi", "hmi-health": "hmi", "collection-error": "edge"}
        if source != expected[kind] or resource_id != "":
            raise ValueError("Unexpected custom evidence source")
        source_asset = {"plant": "plc-01", "hmi": "hmi-01", "edge": "edge-01"}[source]
        source_kind = "SimulatedProcess" if kind == "process" else "HmiAudit" if kind == "hmi-audit" else "CollectionHealth"
        labels = synthetic_labels(payload) if kind in ("process", "hmi-health") else set()
        if kind == "process":
            if set(payload) - labels != set(METRICS):
                raise ValueError("Incomplete process register snapshot")
            for tag in METRICS:
                value = payload[tag]
                _, low, high = METRICS[tag]
                if (type(value) not in (int, float) or not math.isfinite(value)
                        or not low <= value <= high
                        or tag in ("PumpOverride", "PumpState", "Mode") and value not in (0, 1)):
                    raise ValueError("Invalid process measurement")
        elif kind == "hmi-audit":
            allowed = {"actor", "session", "path", "method", "result", "source", "requestId", "action"}
            if set(payload) != allowed or not isinstance(payload["actor"], str):
                raise ValueError("Invalid HMI audit shape")
            uuid.UUID(payload["requestId"])
            if (payload["result"] != "intent"
                    and (type(payload["result"]) is not int or not 100 <= payload["result"] <= 599)):
                raise ValueError("Invalid HMI audit result")
        elif kind == "hmi-health":
            if set(payload) - labels != {"auditCursor"} or type(payload["auditCursor"]) is not int or payload["auditCursor"] < 0:
                raise ValueError("Invalid HMI collection health")
        elif payload not in ({"source": "plant"}, {"source": "hmi"}):
            raise ValueError("Invalid collection failure source")
    elif kind in ("heartbeat", "syslog", "windows-event"):
        if (not isinstance(event_id, str) or not re.fullmatch(r"[a-f0-9]{64}", event_id)
                or source not in VM_IDS or not isinstance(resource_id, str)
                or resource_id.casefold() != VM_IDS[source].casefold()):
            raise ValueError("Native host evidence is outside owned resource scope")
        if (kind == "windows-event" and source != "operator"
                or kind == "syslog" and source == "operator"):
            raise ValueError("Native host feed does not match the owned OS/source")
        source_asset, source_kind = resource_id, "AzureMonitorHost"
    else:
        raise ValueError("Unsupported evidence kind")
    age = max(0, (now - seen).total_seconds())
    return {
        "schemaVersion": "1", "utilityId": utility, "eventId": event_id,
        "sourceAssetId": source_asset, "sourceKind": source_kind, "kind": kind,
        "observedAt": observed, "ingestedAt": ingested, "ageSeconds": round(age, 1),
        "freshness": "fresh" if age <= (900 if kind == "heartbeat" else 300) else "stale",
        "delivery": "delayed" if (received - seen).total_seconds() > 300 else "timely",
        "replayStatus": "unknown", "payload": payload,
        "provenance": {"service": "AzureMonitor", "workspaceId": workspace,
                       "table": "TargetEvidence_CL" if kind in ("process", "hmi-audit", "hmi-health", "collection-error")
                       else {"heartbeat": "Heartbeat", "syslog": "Syslog", "windows-event": "Event"}[kind],
                       "recordId": event_id},
    }


def response(records, workspace, minutes, now, failures, *, utility=UTILITY):
    admitted_utility(utility)
    if any(record["utilityId"] != utility for record in records):
        raise ValueError("Evidence response cannot combine utility scopes")
    process = [record for record in records if record["kind"] == "process"]
    latest = max(process, key=lambda record: utc(record["observedAt"])) if process else None
    health = []
    for kind, asset in [("process", "plc-01"), ("hmi-health", "hmi-01")] + ([
            ("heartbeat", value) for value in VM_IDS.values()] if utility == UTILITY else []):
        matches = [r for r in records if r["kind"] == kind and r["sourceAssetId"] == asset]
        last = max(matches, key=lambda record: utc(record["observedAt"])) if matches else None
        unavailable = "hosts" in failures if kind == "heartbeat" else "health" in failures if kind == "hmi-health" else "process" in failures
        errors = [r for r in records if r["kind"] == "collection-error"
                  and r["payload"]["source"] == ("plant" if kind == "process" else "hmi")]
        failed = kind != "heartbeat" and any(not last or utc(r["observedAt"]) >= utc(last["observedAt"]) for r in errors)
        health.append({"kind": kind, "assetId": asset,
                       "status": "unavailable" if unavailable else "collection-error" if failed else last["freshness"] if last else "no-records-in-window",
                       "lastObservedAt": last["observedAt"] if last else None})
    body = {
        "schemaVersion": "1", "utilityId": utility,
        "generatedAt": now.isoformat(), "windowMinutes": minutes,
        "status": "partial" if failures else "queried",
        "process": latest, "records": sorted(records, key=lambda r: utc(r["observedAt"]), reverse=True),
        "health": health, "sourceErrors": sorted(failures),
        "coverage": [
            {"source": "process/HMI", "status": "partial" if any(x in failures for x in ("process", "audit", "health")) else "queried",
             "note": "Simulated process; genuine application audit. No-records does not mean healthy."},
            {"source": "Azure Monitor host", "status": "unavailable" if "hosts" in failures else "queried",
             "note": "Selected owned-VM Heartbeat/Syslog/Event only; not Defender findings."},
            {"source": "Native Defender", "status": "unavailable",
             "note": "Native evidence was previously verified; no live portal adapter is enabled."},
            {"source": "Perception", "status": "unavailable",
             "note": "Tenant readiness and supported finding retrieval remain unverified."},
            {"source": "Entra/MFA correlation", "status": "unavailable",
             "note": "VPN diagnostics can be queried separately; HMI source address is not proof of Entra/MFA or a VPN session."},
            {"source": "Utility assessments", "status": "not-implemented",
             "note": "No automatic causal claims or invented security findings."},
        ],
        "assetContext": {"status": "review-required",
                         "note": "Logical source IDs only; physical/host impact relationships are not approved by this API."},
        "measurementUnits": {key: value[0] for key, value in METRICS.items()},
    }
    if utility == UTILITY_SYNC:
        body["synthetic"] = True
        body["coverage"] = [{
            "source": "Utility-Sync synthetic process/health",
            "status": "partial" if failures else "queried",
            "note": "Labelled synthetic input, not demo OpenPLC, actual HMI, VM health, or native security evidence. No-records does not mean healthy.",
        }]
    return body
