"""Synthetic values in the unchanged collector and Log Analytics contracts."""
from datetime import datetime, timedelta, timezone
import json
import math
import uuid

UTILITY = "utility-demo-001"
STREAM = "Custom-TargetEvidence"
FIELDS = {"TimeGenerated", "ObservedAt", "EventId", "UtilityId", "Source",
          "Kind", "Payload", "Simulation", "SchemaVersion"}
TAGS = {
    "TankLevelPct", "ClResidual", "FlowPctPerMin", "PumpLowSetpoint", "PumpHighSetpoint",
    "ClDoseSetpoint", "PumpOverride", "Mode", "PumpState", "DoseRate",
}


def normal_operation(run_id, end, policy):
    """Three 10-second collector polls, with a running pump and rising tank."""
    namespace = uuid.UUID(run_id)
    if str(namespace) != run_id or end.utcoffset() != timedelta(0):
        raise ValueError("A canonical run UUID and explicit UTC time are required")
    if policy["utilityId"] != UTILITY:
        raise ValueError("Only the existing isolated lab utility is admitted")
    records = []
    for index in range(3):
        payload = {
            "TankLevelPct": 50 + index * .6, "ClResidual": 1.0, "FlowPctPerMin": 3.6,
            "PumpLowSetpoint": 30, "PumpHighSetpoint": 70, "ClDoseSetpoint": 1.0,
            "PumpOverride": 0, "Mode": 0, "PumpState": 1, "DoseRate": 1.0,
        }
        for asset in policy["assets"]:
            for limit in asset["limits"]:
                value = payload.get(limit["tag"])
                if (value is None or not limit["minimum"] <= value <= limit["maximum"]):
                    raise ValueError("Normal fixture is outside a published operating limit; review the fixture, not the policy")
        observed = (end - timedelta(seconds=(2 - index) * 10)).isoformat()
        for source, kind, body in (
                ("plant", "process", payload),
                ("hmi", "hmi-health", {"auditCursor": 0})):
            records.append({
                "TimeGenerated": observed, "ObservedAt": observed,
                "EventId": str(uuid.uuid5(namespace, f"{source}:{index}")),
                "UtilityId": UTILITY, "Source": source, "Kind": kind,
                "Payload": json.dumps(body, allow_nan=False, sort_keys=True),
                "Simulation": True, "SchemaVersion": "1",
            })
    return {
        "runId": run_id, "scenario": "normal", "synthetic": True,
        "createdAt": datetime.now(timezone.utc).isoformat(),
        "utilityId": UTILITY, "stream": STREAM, "records": records,
        "processEventIds": [r["EventId"] for r in records if r["Kind"] == "process"],
        "healthEventIds": [r["EventId"] for r in records if r["Kind"] == "hmi-health"],
        "expectedOutcome": "no-concern",
        "scope": "Process assessment only; not a security all-clear or collector-connectivity test",
    }


def validate_records(plan):
    records = plan["records"]
    if (len(records) != 6 or plan["scenario"] != "normal" or plan["synthetic"] is not True
            or plan["stream"] != STREAM or plan["utilityId"] != UTILITY):
        raise ValueError("Exactly one bounded normal-operation fixture is admitted")
    namespace = uuid.UUID(plan["runId"])
    start = datetime.fromisoformat(records[0]["ObservedAt"])
    seen = set()
    for index, record in enumerate(records):
        if (set(record) != FIELDS or record["UtilityId"] != UTILITY
                or record["Simulation"] is not True or record["SchemaVersion"] != "1"
                or record["TimeGenerated"] != record["ObservedAt"]):
            raise ValueError("Collector envelope differs")
        identifier = str(uuid.UUID(record["EventId"]))
        if identifier in seen or identifier != record["EventId"]:
            raise ValueError("Unique canonical event IDs required")
        seen.add(identifier)
        timestamp = datetime.fromisoformat(record["ObservedAt"])
        if timestamp.utcoffset() != timedelta(0):
            raise ValueError("Source timestamps must be UTC")
        source, kind = (("plant", "process"), ("hmi", "hmi-health"))[index % 2]
        if (record["Source"] != source or record["Kind"] != kind
                or identifier != str(uuid.uuid5(namespace, f"{source}:{index // 2}"))
                or timestamp != start + timedelta(seconds=index // 2 * 10)):
            raise ValueError("Three paired 10-second polls and run-derived IDs required")
        payload = json.loads(record["Payload"])
        if record["Kind"] == "process":
            if (record["Source"] != "plant" or set(payload) != TAGS
                    or any(type(v) not in (int, float) or not math.isfinite(v) for v in payload.values())):
                raise ValueError("Complete finite register snapshot required")
        elif record["Kind"] != "hmi-health" or record["Source"] != "hmi" or payload != {"auditCursor": 0}:
            raise ValueError("Unexpected source family")
    if (set(plan["processEventIds"]) != {r["EventId"] for r in records if r["Kind"] == "process"}
            or set(plan["healthEventIds"]) != {r["EventId"] for r in records if r["Kind"] == "hmi-health"}):
        raise ValueError("Run manifest IDs differ from submitted records")
    return records
