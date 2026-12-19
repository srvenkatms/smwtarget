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
EXPECTED_OUTCOMES = {"normal": "no-concern", "gap": "insufficient-evidence", "concern": "potential-concern"}


def normal_operation(run_id, end, policy):
    """Three 10-second collector polls, with a running pump and rising tank."""
    return fixture("normal", run_id, end, policy)


def hmi_failed_logins_with_plant(run_id, end, policy):
    """Five synthetic failures with fifteen minutes of sampled plant/health history."""
    return _failed_logins_with_plant(run_id, end, policy, sentinel=False)


def sentinel_failed_logins_with_plant(run_id, activity_end, policy):
    """Plan a recent login burst plus real-time, separately submitted after-history."""
    return _failed_logins_with_plant(run_id, activity_end + timedelta(minutes=5), policy, sentinel=True)


def _failed_logins_with_plant(run_id, end, policy, *, sentinel):
    from target.plant import step

    template = json.loads(normal_operation(run_id, end, policy)["records"][0]["Payload"])
    namespace = uuid.UUID(run_id)
    start = end - timedelta(minutes=15)
    activity_start = start + timedelta(seconds=600 if sentinel else 300)
    # One synthetic instant prevents five distinct attempts straddling a scheduled window.
    audit_times = [activity_start + timedelta(seconds=index * (0 if sentinel else 75)) for index in range(5)]
    records = []

    def append(kind, index, at, payload):
        records.append({
            "TimeGenerated": at.isoformat(), "ObservedAt": at.isoformat(),
            "EventId": str(uuid.uuid5(namespace, f"hmi-plant:{kind}:{index}")),
            "UtilityId": UTILITY, "Source": "plant" if kind == "process" else "hmi",
            "Kind": kind, "Payload": json.dumps(payload, allow_nan=False, sort_keys=True),
            "Simulation": True, "SchemaVersion": "1",
        })

    for index, at in enumerate(audit_times):
        append("hmi-audit", index, at, _failed_login_payload(run_id, index))
    level, chlorine, pump = 50.0, 1.0, 1
    for second in range(901):
        if level >= template["PumpHighSetpoint"]:
            pump = 0
        elif level <= template["PumpLowSetpoint"]:
            pump = 1
        if second % 30 == 0:
            at = start + timedelta(seconds=second)
            payload = {**template, "TankLevelPct": round(level, 2), "ClResidual": round(chlorine, 2),
                       "PumpState": pump}
            for asset in policy["assets"]:
                for limit in asset["limits"]:
                    if not limit["minimum"] <= payload[limit["tag"]] <= limit["maximum"]:
                        raise ValueError("Synthetic baseline exceeds an approved plant limit")
            append("process", second // 30, at, payload)
            append("hmi-health", second // 30, at,
                   {"auditCursor": sum(instant <= at for instant in audit_times)})
        level, chlorine, _ = step(level, chlorine, {"PumpState": pump, "DoseRate": template["DoseRate"]})
    records.sort(key=lambda row: (row["ObservedAt"], row["Kind"]))
    return {"runId": run_id, "scenario": "sentinel" if sentinel else "hmi", "synthetic": True,
            "utilityId": UTILITY, "stream": STREAM, "records": records,
            "plantContext": validate_hmi_plant_records(records, run_id, sentinel=sentinel)}


def _failed_login_payload(run_id, index):
    namespace = uuid.UUID(run_id)
    return {"actor": "", "session": "", "path": "/login", "method": "POST", "result": 401,
            "source": "synthetic-test-" + run_id,
            "requestId": str(uuid.uuid5(namespace, f"hmi-plant:request:{index}")),
            "action": {"attemptedUser": "synthetic-hmi-" + run_id}}


def validate_hmi_plant_records(records, run_id, *, sentinel=False):
    """Reject partial, relabelled or temporally inconsistent plant-context fixtures."""
    from target.evidence import METRICS

    namespace = uuid.UUID(run_id)
    if str(namespace) != run_id or len(records) != 67:
        raise ValueError("One canonical HMI run with 67 synthetic records is required")
    families = {kind: sorted((row for row in records if row["Kind"] == kind),
                             key=lambda row: row["ObservedAt"])
                for kind in ("process", "hmi-health", "hmi-audit")}
    if [len(families[kind]) for kind in families] != [31, 31, 5]:
        raise ValueError("Exactly 31 plant, 31 health and five failed-login records are required")
    start = datetime.fromisoformat(families["process"][0]["ObservedAt"])
    if start.utcoffset() != timedelta(0):
        raise ValueError("Synthetic history must use explicit UTC timestamps")
    # Keep the original staged cadence readable for retained, immutable test receipts.
    simultaneous = sentinel and all(
        row["ObservedAt"] == (start + timedelta(seconds=600)).isoformat()
        for row in families["hmi-audit"])
    audit_times = [start + timedelta(seconds=(600 if simultaneous else
                                              580 + index * 5 if sentinel else 300 + index * 75))
                   for index in range(5)]
    for kind, rows in families.items():
        for index, row in enumerate(rows):
            at = audit_times[index] if kind == "hmi-audit" else start + timedelta(seconds=index * 30)
            if (set(row) != FIELDS or row["Simulation"] is not True or row["SchemaVersion"] != "1"
                    or row["UtilityId"] != UTILITY
                    or row["Source"] != ("plant" if kind == "process" else "hmi")
                    or row["TimeGenerated"] != at.isoformat() or row["ObservedAt"] != at.isoformat()
                    or row["EventId"] != str(uuid.uuid5(namespace, f"hmi-plant:{kind}:{index}"))):
                raise ValueError("Synthetic HMI/plant envelope, identity or cadence differs")
            payload = json.loads(row["Payload"])
            if kind == "process":
                if (set(payload) != set(METRICS)
                        or any(type(value) not in (int, float) or not math.isfinite(value)
                               or not METRICS[tag][1] <= value <= METRICS[tag][2]
                               or tag in ("PumpOverride", "PumpState", "Mode") and value not in (0, 1)
                               for tag, value in payload.items())):
                    raise ValueError("Complete finite plant register snapshots are required")
            elif payload != ({"auditCursor": sum(instant <= at for instant in audit_times)}
                             if kind == "hmi-health" else _failed_login_payload(run_id, index)):
                raise ValueError("Synthetic audit or collection-health continuity differs")
    return {"windowStart": start.isoformat(), "windowEnd": (start + timedelta(minutes=15)).isoformat(),
            "activityStart": audit_times[0].isoformat(), "activityEnd": audit_times[-1].isoformat(),
            "durationSeconds": 900, "sampleCadenceSeconds": 30,
            "processRecords": 31, "healthRecords": 31, "auditRecords": 5}


def fixture(scenario, run_id, end, policy):
    """Generate only the bounded source families required by an admitted test."""
    if scenario not in EXPECTED_OUTCOMES:
        raise ValueError("Only normal, missing-readings and low-chlorine concern fixtures are admitted")
    namespace = uuid.UUID(run_id)
    if str(namespace) != run_id or end.utcoffset() != timedelta(0):
        raise ValueError("A canonical run UUID and explicit UTC time are required")
    if policy["utilityId"] != UTILITY:
        raise ValueError("Only the existing isolated lab utility is admitted")
    chlorine = [limit for asset in policy["assets"] if asset["id"] == "tank-01"
                for limit in asset["limits"] if limit["tag"] == "ClResidual"]
    if scenario == "concern" and (len(chlorine) != 1 or chlorine[0]["minimum"] <= 0):
        raise ValueError("A published positive tank chlorine minimum is required for the low-chlorine test")
    records = []
    for index in range(3):
        payload = {
            "TankLevelPct": 50 + index * .6, "ClResidual": 1.0, "FlowPctPerMin": 3.6,
            "PumpLowSetpoint": 30, "PumpHighSetpoint": 70, "ClDoseSetpoint": 1.0,
            "PumpOverride": 0, "Mode": 0, "PumpState": 1, "DoseRate": 1.0,
        }
        if scenario == "concern":
            payload["ClResidual"] = chlorine[0]["minimum"] / 2
        if scenario != "gap":
            for asset in policy["assets"]:
                for limit in asset["limits"]:
                    value = payload.get(limit["tag"])
                    if scenario == "concern" and asset["id"] == "tank-01" and limit["tag"] == "ClResidual":
                        continue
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
        "scope": ("Synthetic low chlorine; real bounded case/notification test; no equipment actions"
                  if scenario == "concern" else
                  "Process assessment only; not a security all-clear or collector-connectivity test"),
    }


def validate_records(plan):
    records = plan["records"]
    scenario = plan["scenario"]
    if (scenario not in EXPECTED_OUTCOMES
            or len(records) != (3 if scenario == "gap" else 6) or plan["synthetic"] is not True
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
        source, kind = (("plant", "process"), ("hmi", "hmi-health"))[index % 2] if scenario != "gap" else ("hmi", "hmi-health")
        poll = index // 2 if scenario != "gap" else index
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
