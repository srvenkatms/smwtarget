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
EXPECTED_OUTCOMES = {"normal": "no-concern", "gap": "insufficient-evidence"}


def normal_operation(run_id, end, policy):
    """Three 10-second collector polls, with a running pump and rising tank."""
    return fixture("normal", run_id, end, policy)


def fixture(scenario, run_id, end, policy):
    """Generate only the bounded source families required by an admitted test."""
    if scenario not in EXPECTED_OUTCOMES:
        raise ValueError("Only normal operation and missing plant readings are admitted")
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
        if scenario == "normal":
            for asset in policy["assets"]:
                for limit in asset["limits"]:
                    value = payload.get(limit["tag"])
                    if (value is None or not limit["minimum"] <= value <= limit["maximum"]):
                        raise ValueError("Normal fixture is outside a published operating limit; review the fixture, not the policy")
        observed = (end - timedelta(seconds=(2 - index) * 10)).isoformat()
        for source, kind, body in (
                ("plant", "process", payload),
                ("hmi", "hmi-health", {"auditCursor": 0})):
            if scenario == "gap" and source == "plant":
                continue
            records.append({
                "TimeGenerated": observed, "ObservedAt": observed,
                "EventId": str(uuid.uuid5(namespace, f"{source}:{index}")),
                "UtilityId": UTILITY, "Source": source, "Kind": kind,
                "Payload": json.dumps(body, allow_nan=False, sort_keys=True),
                "Simulation": True, "SchemaVersion": "1",
            })
    return {
        "runId": run_id, "scenario": scenario, "synthetic": True,
        "createdAt": datetime.now(timezone.utc).isoformat(),
        "utilityId": UTILITY, "stream": STREAM, "records": records,
        "processEventIds": [r["EventId"] for r in records if r["Kind"] == "process"],
        "healthEventIds": [r["EventId"] for r in records if r["Kind"] == "hmi-health"],
        "expectedOutcome": EXPECTED_OUTCOMES[scenario],
        "scope": "Process assessment only; not a security all-clear or collector-connectivity test",
    }


def validate_records(plan):
    records = plan["records"]
    scenario = plan["scenario"]
    if (scenario not in EXPECTED_OUTCOMES
            or len(records) != (6 if scenario == "normal" else 3) or plan["synthetic"] is not True
            or plan["expectedOutcome"] != EXPECTED_OUTCOMES[scenario]
            or plan["stream"] != STREAM or plan["utilityId"] != UTILITY):
        raise ValueError("Exactly one bounded admitted scenario fixture is required")
    namespace = uuid.UUID(plan["runId"])
    if str(namespace) != plan["runId"]:
        raise ValueError("A canonical run UUID is required")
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
        source, kind = (("plant", "process"), ("hmi", "hmi-health"))[index % 2] if scenario == "normal" else ("hmi", "hmi-health")
        poll = index // 2 if scenario == "normal" else index
        if (record["Source"] != source or record["Kind"] != kind
                or identifier != str(uuid.uuid5(namespace, f"{source}:{poll}"))
                or timestamp != start + timedelta(seconds=poll * 10)):
            raise ValueError("Three 10-second polls with admitted sources and run-derived IDs required")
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
