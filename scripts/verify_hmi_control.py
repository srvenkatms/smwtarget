"""Read-only proof of the explicitly human-operated simulated dosing demonstration."""
from datetime import datetime, timedelta
import ipaddress
import math
import uuid

from runtime_recovery import operator_username
import verify_ingestion

AUDIT_COLUMNS = ("EventId", "ObservedAt", "Actor", "Result", "SourceAddress", "RequestId", "Tag", "Value")
PROCESS_COLUMNS = ("EventId", "ObservedAt", "Setpoint", "DoseRate", "Residual", "Mode")


def timestamp(value, start, end):
    observed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if observed.tzinfo is None or not start <= observed <= end:
        raise ValueError("Human control evidence is outside the exact approved time window")
    return observed


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("Human control evidence contains a non-finite or invalid number")
    return value


def verify_rows(audits, processes, start, end):
    requests, event_ids = {}, set()
    for row in audits:
        if not isinstance(row, list) or len(row) != len(AUDIT_COLUMNS):
            raise ValueError("Unexpected human control audit schema")
        record = dict(zip(AUDIT_COLUMNS, row))
        uuid.UUID(record["EventId"])
        uuid.UUID(record["RequestId"])
        timestamp(record["ObservedAt"], start, end)
        if (record["EventId"] in event_ids or record["Actor"] != operator_username()
                or ipaddress.ip_address(record["SourceAddress"]) not in ipaddress.ip_network("10.250.0.0/24")
                or record["Tag"] != "ClDoseSetpoint" or record["Result"] not in ("intent", "200")
                or number(record["Value"]) not in (1.2, 1.3)):
            raise ValueError("Human control audit differs from the bounded simulated dosing demo")
        event_ids.add(record["EventId"])
        requests.setdefault(record["RequestId"], []).append(record)
    commands = []
    for records in requests.values():
        if len(records) != 2 or {record["Result"] for record in records} != {"intent", "200"}:
            raise RuntimeError("Human control requires both durable intent and successful completion")
        intent = next(record for record in records if record["Result"] == "intent")
        result = next(record for record in records if record["Result"] == "200")
        if (any(intent[key] != result[key] for key in ("Actor", "SourceAddress", "Tag", "Value"))
                or timestamp(intent["ObservedAt"], start, end) > timestamp(result["ObservedAt"], start, end)):
            raise ValueError("Control intent and completion do not describe the same ordered operation")
        commands.append({"intent": intent, "completion": result})
    commands.sort(key=lambda command: timestamp(command["completion"]["ObservedAt"], start, end))
    if [command["completion"]["Value"] for command in commands] != [1.3, 1.2]:
        raise RuntimeError("Requires exactly the human change to 1.3 followed by restoration to 1.2")
    observations = []
    for row in processes:
        if not isinstance(row, list) or len(row) != len(PROCESS_COLUMNS):
            raise ValueError("Unexpected simulated process readback schema")
        record = dict(zip(PROCESS_COLUMNS, row))
        uuid.UUID(record["EventId"])
        timestamp(record["ObservedAt"], start, end)
        if record["EventId"] in event_ids:
            raise ValueError("Duplicate process evidence identity")
        event_ids.add(record["EventId"])
        for field in ("Setpoint", "DoseRate", "Residual", "Mode"):
            number(record[field])
        if record["Mode"] != 0 or not 0 <= record["Residual"] <= 5:
            raise ValueError("Simulated dosing demo requires unchanged automatic mode and valid sensor readings")
        observations.append(record)
    first_intent = timestamp(commands[0]["intent"]["ObservedAt"], start, end)
    baseline = [record for record in observations
                if first_intent - timedelta(minutes=3) <= timestamp(record["ObservedAt"], start, end) < first_intent
                and record["Setpoint"] == 1.2 and record["DoseRate"] == 1.2]
    if not baseline:
        raise RuntimeError("No recent baseline process evidence before the human dosing command")
    baseline = max(baseline, key=lambda record: timestamp(record["ObservedAt"], start, end))
    for index, command in enumerate(commands):
        completed = timestamp(command["completion"]["ObservedAt"], start, end)
        until = min(completed + timedelta(minutes=3), end)
        if index + 1 < len(commands):
            until = min(until, timestamp(commands[index + 1]["intent"]["ObservedAt"], start, end))
        target = command["completion"]["Value"]
        matches = [record for record in observations
                   if completed < timestamp(record["ObservedAt"], start, end) < until
                   and record["Setpoint"] == target and record["DoseRate"] == target]
        if not matches:
            raise RuntimeError("No matching timely simulated dosing response after the human command")
        command["processEvidence"] = min(matches, key=lambda record: record["ObservedAt"])
    first_completed = timestamp(commands[0]["completion"]["ObservedAt"], start, end)
    trend_until = min(first_completed + timedelta(minutes=15),
                      timestamp(commands[1]["intent"]["ObservedAt"], start, end))
    rising = [record for record in observations
              if first_completed < timestamp(record["ObservedAt"], start, end) < trend_until
              and record["Setpoint"] == 1.3 and record["DoseRate"] == 1.3
              and baseline["Residual"] < record["Residual"] <= 1.3]
    if not rising:
        raise RuntimeError("No observed rising chlorine sensor response while the human dose increase was active")
    return {"simulation": True, "tag": "ClDoseSetpoint", "commands": commands, "baselineEvidence": baseline,
            "risingChlorineEvidence": min(rising, key=lambda record: timestamp(record["ObservedAt"], start, end)),
            "restoredBaseline": 1.2, "operatorControlVerified": True,
            "chlorineSettledVerified": False,
            "agentSignedIn": False, "agentControlPosted": False,
            "physicalEquipmentAcceptance": False}


def check(identity, workspace, start, end, *, on_diagnostic=None):
    bounds = (f'| where TimeGenerated > ago(1d) and UtilityId == "utility-demo-001"\n'
              f'| where Simulation == true and SchemaVersion == "1"\n'
              f'| where ObservedAt between (datetime({start:%Y-%m-%dT%H:%M:%SZ}) .. '
              f'datetime({end:%Y-%m-%dT%H:%M:%SZ}))\n')
    audits = verify_ingestion.query(identity, workspace, "TargetEvidence_CL\n" + bounds + f"""
| where Source == "hmi" and Kind == "hmi-audit"
| extend p=parse_json(Payload)
| where tostring(p.path) == "/setpoint" and tostring(p.method) == "POST"
| where tostring(p.actor) == "{operator_username()}"
| summarize arg_max(TimeGenerated, *) by EventId
| project EventId, ObservedAt, Actor=tostring(p.actor), Result=tostring(p.result),
          SourceAddress=tostring(p.source), RequestId=tostring(p.requestId),
          Tag=tostring(p.action.tag), Value=toreal(p.action.value)
| take 101
""", columns=AUDIT_COLUMNS, on_diagnostic=on_diagnostic)
    processes = verify_ingestion.query(identity, workspace, "TargetEvidence_CL\n" + bounds + """
| where Source == "plant" and Kind == "process"
| summarize arg_max(TimeGenerated, *) by EventId
| extend p=parse_json(Payload)
| project EventId, ObservedAt, Setpoint=toreal(p.ClDoseSetpoint),
          DoseRate=toreal(p.DoseRate), Residual=toreal(p.ClResidual), Mode=toreal(p.Mode)
| take 1001
""", columns=PROCESS_COLUMNS, on_diagnostic=on_diagnostic)
    if len(audits) > 100 or len(processes) > 1000:
        raise RuntimeError("Human control query exceeded its bounded result size")
    return verify_rows(audits, processes, start, end)
