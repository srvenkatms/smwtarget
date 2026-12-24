"""One actual synthetic Azure Sentinel-to-IQ intake; never fabricates incidents or model results."""
import argparse
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from urllib.parse import quote, urlsplit
import uuid

from azure.core.credentials import AccessToken
from azure.core.exceptions import AzureError
from azure.monitor.ingestion import LogsIngestionClient
from defusedxml.ElementTree import fromstring

from .cloud import Cloud
from .scenarios import normal_operation, sentinel_failed_logins_with_plant, validate_hmi_plant_records, STREAM, UTILITY
from .sentinel import inspect_sentinel

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "site"))
import sentinel_lifecycle as lifecycle
from replacement_pair import AzureRead
from target.cyber_incident import SENTINEL_RESOURCE_ID, RULE_RESOURCE_ID, TITLE, TENANT
from target.case_handoff import canonical_guid, unique_fields
from target.evidence import invalid_constant, normalize, utc
from target.evidence_query import PrivateConnection, HOST as MONITOR_HOST, SCOPE as MONITOR_SCOPE
from target.sentinel_worker import FullSentinelSource, PrivateStorage
from target.utility_config import configuration_digest, encoded

STEPS = [
    ("ingestion", "Upload and read back 67 exact audit, plant and health records"),
    ("detection", "Observe the native analytics-generated incident and matching alert"),
    ("notification", "Verify the playbook's initial email service outcome"),
    ("dispatch", "Verify native playbook execution and private worker provenance"),
    ("context", "Verify native findings, plant evidence and the saved IQ case index"),
]


class SentinelExecution:
    def __init__(self, path):
        self.path = Path(path)
        if (self.path.name != "execution.json" or self.path.is_symlink()
                or self.path.resolve().parent.parent != (ROOT / ".local").resolve()):
            raise ValueError("Select one named .local Sentinel execution.json")

    def read(self):
        if not self.path.exists():
            return None
        value = json.loads(self.path.read_text(encoding="utf-8"))
        if (value["scenario"] != "sentinel" or value["mode"] != "actual-azure-intake"
                or str(uuid.UUID(value["runId"])) != value["runId"]
                or value["status"] not in ("preflight", "running", "intake-passed", "failed", "blocked-private-connectivity")
                or value["fullAdvisoryFlowVerified"] is not False
                or any(value[key] != 0 for key in ("modelCalls", "equipmentActions", "actualHmiRequests"))
                or [(item["id"], item["name"]) for item in value["steps"]] != STEPS
                or any(item["status"] not in ("pending", "running", "passed", "failed") for item in value["steps"])
                or not isinstance(value["uploadedEventIds"], list)
                or len(set(value["uploadedEventIds"])) != len(value["uploadedEventIds"])
                or len(value["uploadedEventIds"]) > 67):
            raise ValueError("Actual Sentinel intake receipt contract differs")
        if value["status"] == "intake-passed" and (
                value["intakeVerified"] is not True or value["caseIndexVerified"] is not True
                or value["contextVerification"]["matchedRecords"] != 67
                or any(item["status"] != "passed" for item in value["steps"])):
            raise ValueError("Sentinel intake cannot pass with incomplete native/data stages")
        return {**value, "readOnly": True}


class Credential:
    def __init__(self, azure):
        self.azure, self.tokens = azure, {}

    def get_token(self, scope, **kwargs):
        if scope not in (
                "https://management.azure.com/.default", "https://storage.azure.com/.default",
                "https://cosmos.azure.com/.default", "https://communication.azure.com/.default"):
            raise ValueError("Only native Sentinel, private evidence and notification outcome reads are admitted")
        previous = self.tokens.get(scope)
        if previous is None or previous.expires_on < time.time() + 120:
            value = self.azure.invoke("account", "get-access-token", "--scope", scope)
            if value["tenant"] != TENANT:
                raise ValueError("Unexpected token tenant")
            previous = self.tokens[scope] = AccessToken(value["accessToken"], int(value["expires_on"]))
        return previous


class Journal:
    def __init__(self, directory, *, resume_preflight=False, run_id=None, on_save=None):
        self.on_save = on_save
        if run_id is not None:
            canonical_guid(run_id)
        self.directory = Path(directory).resolve()
        if self.directory.parent != (ROOT / ".local").resolve():
            raise ValueError("Use a new named directory directly inside this worktree's .local")
        if self.directory.exists():
            if not resume_preflight:
                raise ValueError("Use a new named directory; never replay an existing test")
            value = SentinelExecution(self.directory / "execution.json").read()
            if (value is None or value["status"] != "blocked-private-connectivity"
                    or value["uploadedEventIds"] or "plan" in value or list(self.directory.glob("upload-*.json"))):
                raise ValueError("Only a pre-upload connectivity block can resume; uncertain writes must not replay")
            value.pop("readOnly")
            self.value = value
            self.save(status="preflight", error=None)
            return
        self.directory.mkdir()
        self.value = {
            "scenario": "sentinel", "mode": "actual-azure-intake", "status": "preflight",
            "runId": run_id or str(uuid.uuid4()), "startedAt": datetime.now(timezone.utc).isoformat(),
            "steps": [{"id": key, "name": label, "status": "pending"} for key, label in STEPS],
            "uploadedEventIds": [], "intakeVerified": False, "fullAdvisoryFlowVerified": False,
            "modelCalls": 0, "equipmentActions": 0, "actualHmiRequests": 0, "events": [],
            "limitations": [
                "Synthetic collector-format data, not actual HMI sign-ins or live equipment.",
                "This test covers native Sentinel-to-IQ intake, not AI assessment or a final impact email.",
                "Native detection is not confirmed compromise, causation or proof of plant impact.",
                "ACS success is not independent confirmation of inbox receipt.",
            ],
        }
        self.save()

    def save(self, **updates):
        self.value.update(updates, observedAt=datetime.now(timezone.utc).isoformat())
        temporary = self.directory / "execution.tmp"
        temporary.write_text(json.dumps(self.value, indent=2, allow_nan=False), encoding="utf-8")
        temporary.replace(self.directory / "execution.json")
        if self.on_save is not None:
            self.on_save(deepcopy(self.value))

    def step(self, key, status, **updates):
        step = next(item for item in self.value["steps"] if item["id"] == key)
        if step["status"] == status and not updates:
            return
        step["status"] = status
        self.value["events"].append({"step": key, "status": status, "at": datetime.now(timezone.utc).isoformat()})
        self.save(**updates)


def native_alert_evidence(cloud, snapshot):
    identifiers = sorted({canonical_guid(alert["properties"]["systemAlertId"]) for alert in snapshot["alerts"]})
    if not 1 <= len(identifiers) <= 64:
        raise ValueError("Bounded native incident alert identities required")
    workspace = str(uuid.UUID(cloud.workspace))
    query = (
        "SecurityAlert | where TimeGenerated > ago(1d)"
        f" | where SystemAlertId in ({','.join(json.dumps(item) for item in identifiers)})"
        " | summarize arg_max(TimeGenerated, *) by SystemAlertId"
        " | project SystemAlertId, ExtendedProperties"
    )
    connection = PrivateConnection(MONITOR_HOST, timeout=20, context=ssl.create_default_context())
    try:
        connection.connect()
        token = cloud.get_token(MONITOR_SCOPE).token
        connection.request("POST", f"/v1/workspaces/{workspace}/query",
                           body=encoded({"query": query, "timespan": "P1D"}),
                           headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        reply = connection.getresponse()
        raw = reply.read(400001)
        if reply.status != 200 or len(raw) > 400000:
            raise ValueError("Native SecurityAlert correlation query unavailable or exceeds its bound")
        value = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
    finally:
        connection.close()
    tables = value.get("tables") if isinstance(value, dict) else None
    if (not isinstance(tables, list) or value.get("error") or len(tables) != 1
            or not isinstance(tables[0], dict)
            or tables[0].get("name") != "PrimaryResult"
            or [column.get("name") for column in tables[0].get("columns", [])]
            != ["SystemAlertId", "ExtendedProperties"]
            or not isinstance(tables[0].get("rows"), list) or len(tables[0]["rows"]) > 64):
        raise ValueError("Complete bounded native SecurityAlert correlation response required")
    records, seen = [], set()
    for row in tables[0]["rows"]:
        if (not isinstance(row, list) or len(row) != 2 or row[0] not in identifiers or row[0] in seen
                or not isinstance(row[1], str)):
            raise ValueError("Unique exact native SecurityAlert records required")
        seen.add(row[0])
        records.append({"systemAlertId": row[0], "extendedProperties": json.loads(
            row[1], parse_constant=invalid_constant, object_pairs_hook=unique_fields)})
    return {"table": "SecurityAlert", "workspaceResourceId": lifecycle.WORKSPACE,
            "workspaceId": workspace, "incidentResourceId": snapshot["incident"]["resourceId"],
            "records": records}


def correlated_native_alerts(native, run_id, evidence):
    identifiers = {canonical_guid(alert["properties"]["systemAlertId"]) for alert in native["alerts"]}
    if (evidence["table"] != "SecurityAlert" or evidence["workspaceResourceId"] != lifecycle.WORKSPACE
            or evidence["incidentResourceId"] != native["incident"]["resourceId"]
            or len(evidence["records"]) > 64):
        raise ValueError("Independent native alert evidence must belong to this exact workspace and incident")
    canonical_guid(evidence["workspaceId"])
    seen, matched = set(), False
    for record in evidence["records"]:
        identifier, properties = record["systemAlertId"], record["extendedProperties"]
        if identifier not in identifiers or identifier in seen or not isinstance(properties, dict):
            raise ValueError("Unique incident-linked native alert evidence required")
        seen.add(identifier)
        details = json.loads(properties.get("Custom Details", "{}"), parse_constant=invalid_constant,
                             object_pairs_hook=unique_fields)
        rules = json.loads(properties.get("Analytic Rule Ids", "[]"))
        if not isinstance(details, dict) or not isinstance(rules, list):
            raise ValueError("Native alert custom details and analytic rule identities must be structured")
        if (details.get("ReportedAddress") == ["synthetic-test-" + run_id]
                and rules == [RULE_RESOURCE_ID.rsplit("/", 1)[-1]]):
            matched = True
    return matched


def verify_packet(plan, packet, receipt, alert_evidence):
    validate_hmi_plant_records(plan["records"], plan["runId"], sentinel=True)
    if (packet["utilityId"] != UTILITY or receipt["utilityId"] != UTILITY
            or receipt["caseId"] != packet["caseId"] or packet["source"] != "sentinel-automation"
            or receipt["status"] != "iq-evidence-saved" or receipt["modelInvoked"] is not False
            or receipt["requiresHumanReview"] is not True
            or receipt["packetSha256"] != hashlib.sha256(encoded(packet).encode()).hexdigest()):
        raise ValueError("Immutable native/IQ packet and receipt do not agree")
    native, iq = packet["nativeFindings"], packet["utilityIQ"]
    if (not correlated_native_alerts(native, plan["runId"], alert_evidence)
            or native["incident"]["ruleId"] != RULE_RESOURCE_ID
            or iq["sourceErrors"] or iq["context"]["approvalVerified"] is not True):
        raise ValueError("Native detection correlation or reviewed IQ sources are missing")
    expected = {item["EventId"]: item for item in plan["records"]}
    found = {}
    for family, rows in iq["evidence"].items():
        for row in rows:
            if row["eventId"] not in expected:
                continue
            source = expected[row["eventId"]]
            if (row["eventId"] in found or row["payload"] != json.loads(source["Payload"])
                    or utc(row["observedAt"]) != utc(source["ObservedAt"])
                    or row["kind"] != source["Kind"]
                    or row["sourceAssetId"] != ("plc-01" if source["Source"] == "plant" else "hmi-01")):
                raise ValueError("Saved IQ evidence differs from the exact submitted synthetic run")
            found[row["eventId"]] = family
    if set(found) != set(expected):
        raise ValueError(f"Saved IQ packet includes {len(found)} of 67 exact records; no complete-context claim")
    return {"matchedRecords": len(found), "plantRecords": sum(value == "process" for value in found.values()),
            "auditRecords": sum(value == "audit" for value in found.values()),
            "healthRecords": sum(value == "health" for value in found.values()),
            "nativeAlertCount": len(native["alerts"]), "nativeEntityCount": len(native["entities"]),
            "iqStatus": iq["status"], "iqGaps": iq["gaps"]}


def observe(cloud, plan):
    expected = {row["EventId"]: row for row in plan["records"]}
    ids = ",".join(json.dumps(key) for key in expected)
    rows = cloud.evidence._query(f"""
TargetEvidence_CL
| where TimeGenerated > ago(1d) and UtilityId == "{UTILITY}" and Simulation == true and SchemaVersion == "1"
| where EventId in ({ids})
| extend IngestedAt=ingestion_time()
| summarize arg_max(IngestedAt, *) by EventId
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId=""
""")
    found = set()
    for row in rows:
        record = normalize(row, cloud.workspace, datetime.now(timezone.utc))
        source = expected.get(record["eventId"])
        if (source is None or record["eventId"] in found or record["payload"] != json.loads(source["Payload"])
                or record["kind"] != source["Kind"]
                or record["sourceAssetId"] != ("plc-01" if source["Source"] == "plant" else "hmi-01")
                or utc(record["observedAt"]) != utc(source["ObservedAt"])):
            raise ValueError("Actual Log Analytics content differs from submitted run")
        found.add(record["eventId"])
    return {"expected": 67, "queryable": len(found), "complete": found == set(expected)}


def upload_due(cloud, journal, plan):
    now = datetime.now(timezone.utc)
    submitted = set(journal.value["uploadedEventIds"])
    rows = [row for row in plan["records"] if row["EventId"] not in submitted and utc(row["ObservedAt"]) <= now]
    if not rows:
        return
    if any(utc(row["ObservedAt"]).timestamp() < now.timestamp() - 900 for row in rows):
        raise ValueError("Unsubmitted fixture became stale; do not replay or backfill this test")
    # Persist the irreversible upload intent first; an uncertain result is not automatically repeated.
    lifecycle.record(journal.directory, "upload-" + str(len(submitted)),
                     {"status": "submitted-outcome-unknown", "eventIds": [row["EventId"] for row in rows]})
    connection = PrivateConnection(urlsplit(cloud.endpoint).hostname, timeout=20)
    try:
        connection.connect()
    finally:
        connection.close()
    client = LogsIngestionClient(cloud.endpoint, cloud, retry_total=0)
    try:
        client.upload(rule_id=cloud.rule, stream_name=STREAM, logs=rows)
    finally:
        client.close()
    journal.save(uploadedEventIds=journal.value["uploadedEventIds"] + [row["EventId"] for row in rows])


def upload_current_telemetry(cloud, journal, plan, policy, now):
    feed = journal.value.get("currentTelemetry")
    if not feed or feed["enabled"] is not True:
        return
    history_end = max(utc(row["ObservedAt"]) for row in plan["records"])
    batches = feed["batches"]
    if (now < history_end + timedelta(seconds=30)
            or batches and now < utc(batches[-1]["observedAt"]) + timedelta(seconds=120)):
        return
    if len(batches) >= 13:
        raise ValueError("Bounded current synthetic telemetry feed exhausted; do not extend or replay it")
    identifier = str(uuid.uuid5(uuid.UUID(plan["runId"]), f"current-telemetry:{len(batches)}"))
    current = normal_operation(identifier, now.replace(microsecond=0), policy)
    if min(utc(row["ObservedAt"]) for row in current["records"]) <= history_end:
        raise ValueError("Current telemetry must be separate from immutable incident-window evidence")
    lifecycle.record(journal.directory, f"current-telemetry-{len(batches)}-submission",
                     {"status": "submitted-outcome-unknown", "plan": current})
    cloud.upload(current)
    journal.save(currentTelemetry={**feed, "batches": batches + [{
        "runId": identifier, "observedAt": current["records"][-1]["ObservedAt"],
        "uploadedEventIds": [row["EventId"] for row in current["records"]],
    }]})


def case_index(settings, credential, case_id, key):
    connection = PrivateConnection(urlsplit(settings["workerSettings"]["cosmosEndpoint"]).hostname,
                                   timeout=20, context=ssl.create_default_context())
    try:
        token = credential.get_token("https://cosmos.azure.com/.default").token
        connection.connect()
        connection.request("GET", f"/dbs/target/colls/cases/docs/sentinel-{case_id}-{key}", headers={
            "Authorization": quote(f"type=aad&ver=1.0&sig={token}", safe=""),
            "x-ms-version": "2020-07-15", "x-ms-documentdb-partitionkey": encoded([UTILITY]),
            "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
        })
        response = connection.getresponse()
        raw = response.read(32001)
        if response.status == 404:
            return None
        if response.status != 200 or len(raw) > 32000:
            raise ValueError(f"Independent private case index read failed: HTTP {response.status}")
        return json.loads(raw)
    finally:
        connection.close()


def notification(azure, settings, credential, case_id):
    status, raw = lifecycle.blob_request(
        azure, settings["storageAccount"], "GET", f"sentinel-notifications/{case_id}/submission.json")
    if status == 404:
        return None
    if status != 200:
        raise ValueError(f"Initial notification receipt read failed: HTTP {status}")
    submitted = json.loads(raw)
    if submitted["status"] != "submitted-not-recipient-delivery":
        raise ValueError("Initial notification failed or is uncertain; no automatic resend")
    location = urlsplit(submitted["operationLocation"])
    endpoint = urlsplit(settings["emailEndpoint"])
    if (location.scheme != "https" or location.hostname != endpoint.hostname or location.port not in (None, 443)
            or location.username or location.password or location.fragment
            or not re.fullmatch(r"/emails/operations/[a-f0-9-]{36}", location.path)
            or location.query != "api-version=2023-03-31"):
        raise ValueError("Exact native ACS operation location required; no arbitrary callback")
    token = credential.get_token("https://communication.azure.com/.default").token
    connection = http.client.HTTPSConnection(location.hostname, timeout=20, context=ssl.create_default_context())
    try:
        connection.request("GET", location.path + "?" + location.query, headers={"Authorization": "Bearer " + token})
        reply = connection.getresponse()
        raw = reply.read(32001)
        if reply.status != 200 or len(raw) > 32000:
            raise ValueError("Native ACS operation outcome is unavailable")
        operation = json.loads(raw)
        if operation["status"] in ("Failed", "Canceled"):
            raise ValueError("Native ACS reports initial notification failure; no automatic resend")
        return {"submission": submitted, "serviceOperation": operation,
                "serviceSucceeded": operation["status"] == "Succeeded", "recipientReceiptVerified": False}
    finally:
        connection.close()


def delivery_proof(azure, settings, case_id, run_id, submission):
    execution = submission["dispatchExecutionName"]
    if not re.fullmatch(r"job-swutgt-sentinel-dispatch-[a-z0-9-]{1,34}", execution):
        raise ValueError("Exact private delivery execution required")
    code, raw = lifecycle.blob_request(
        azure, settings["storageAccount"], "GET", f"sentinel-notifications/{case_id}/dispatch.json")
    if code == 404:
        return None
    if code != 200:
        raise ValueError("Independent queue delivery receipt unavailable")
    receipt = json.loads(raw)
    if (receipt["status"] != "queue-accepted" or receipt["playbookRunId"] != run_id
            or receipt["dispatchExecutionName"] != execution
            or receipt["incidentResourceId"] != SENTINEL_RESOURCE_ID + "/incidents/" + case_id
            or submission["playbookRunId"] != run_id):
        raise ValueError("Queue, notification, job and playbook evidence must correlate")
    canonical_guid(receipt["messageId"])
    delivery = azure.get(lifecycle.DISPATCH + "/executions/" + execution, "2025-07-01")
    if delivery["properties"]["status"] in ("Failed", "Stopped"):
        raise ValueError("Private delivery failed; inspect retained records without resending")
    return {"execution": delivery, "queueDelivery": receipt}


def execute(cloud, azure, directory, journal, publication_path, *, keep_current_telemetry=False,
            on_context=None):
    value = lifecycle.load(directory)
    settings = value["settings"]
    digest = lifecycle.publication(publication_path)
    worker = azure.get(lifecycle.WORKER, "2025-07-01")
    if (worker["properties"]["template"]["containers"][0]["image"]
            != f"acrtgtyrdoxikwabeak.azurecr.io/target-runtime@{digest}"):
        raise ValueError("The live private worker must be the exact tested/published image")
    readiness = inspect_sentinel(cloud)
    if readiness["blockers"]:
        raise ValueError("; ".join(readiness["blockers"]))
    exact = [rule for rule in readiness["automationRules"] if rule["enabled"] is True]
    rules = azure.get(lifecycle.WORKSPACE + "/providers/Microsoft.SecurityInsights/automationRules", "2024-03-01")
    if (rules.get("nextLink") or not exact or not any(
            rule["properties"]["triggeringLogic"]["isEnabled"] is True
            and rule["properties"]["triggeringLogic"]["triggersWhen"] == "Created"
            and rule["properties"]["actions"][0]["actionConfiguration"]["logicAppResourceId"] == lifecycle.WORKFLOW
            for rule in rules["value"])):
        raise ValueError("Exact enabled native playbook automation is required")
    source = hashlib.sha256((ROOT / "site" / "target" / "sentinel_worker.py").read_text(encoding="utf-8").encode()).hexdigest()
    configuration = settings["workerSettings"]["worker"]
    code, raw = lifecycle.blob_request(
        azure, settings["storageAccount"], "GET",
        f"sentinel-iq/runtime/{configuration['configurationSha256']}-{source}.json")
    if code != 200:
        raise ValueError("Actual private worker startup/configuration binding required")
    binding = json.loads(raw)
    if (binding["workerSourceSha256"] != source or binding["contextApprovalVerified"] is not True
            or configuration_digest(binding["policy"]) != configuration["configurationSha256"]):
        raise ValueError("The native worker's published configuration differs")
    cloud.inspect_transport()
    plan = sentinel_failed_logins_with_plant(
        journal.value["runId"], datetime.now(timezone.utc).replace(microsecond=0), binding["policy"])
    validate_hmi_plant_records(plan["records"], plan["runId"], sentinel=True)
    journal.save(status="running", plan=plan, readiness=readiness,
                 workerImage=worker["properties"]["template"]["containers"][0]["image"],
                 currentTelemetry={"enabled": keep_current_telemetry, "batches": []})
    journal.step("ingestion", "running")
    credential = Credential(azure)
    storage, native = PrivateStorage(settings["storageAccount"], credential), FullSentinelSource(credential)
    deadline, case_id, packet, receipt, verified = time.monotonic() + 1500, None, None, None, None
    while time.monotonic() < deadline:
        upload_due(cloud, journal, plan)
        upload_current_telemetry(cloud, journal, plan, binding["policy"], datetime.now(timezone.utc))
        ingestion = observe(cloud, plan)
        journal.save(ingestion=ingestion)
        if ingestion["complete"]:
            journal.step("ingestion", "passed")
        if case_id is None:
            incidents = azure.get(SENTINEL_RESOURCE_ID + "/incidents", "2024-03-01",
                                  query={"$top": 50, "$orderby": "properties/createdTimeUtc desc"})
            candidates = [item for item in incidents["value"]
                          if utc(item["properties"]["createdTimeUtc"]) >= utc(journal.value["startedAt"])
                          and item["properties"]["title"] == TITLE]
            if incidents.get("nextLink") and len(candidates) == 50:
                raise ValueError("Native incident correlation inventory is incomplete")
            for item in candidates:
                snapshot = native.read(item["name"])
                alert_evidence = native_alert_evidence(cloud, snapshot)
                if correlated_native_alerts(snapshot, plan["runId"], alert_evidence):
                    if case_id is not None:
                        raise ValueError("Multiple native incidents match; operator selection required")
                    case_id = item["name"]
                    journal.step("detection", "passed", caseId=case_id, nativeFindings=snapshot,
                                 nativeAlertEvidence=alert_evidence)
        if case_id:
            code, raw = lifecycle.blob_request(
                azure, settings["storageAccount"], "GET", f"sentinel-notifications/{case_id}/reservation.json")
            if code not in (200, 404):
                raise ValueError("Native notification reservation inspection failed")
            if code == 200:
                reserved = json.loads(raw)
                run_id = reserved["playbookRunId"]
                if (reserved["incidentResourceId"] != SENTINEL_RESOURCE_ID + "/incidents/" + case_id
                        or not re.fullmatch(r"[a-zA-Z0-9-]{1,128}", run_id)):
                    raise ValueError("Exact native notification reservation provenance required")
                run = azure.get(lifecycle.WORKFLOW + "/runs/" + run_id, lifecycle.WORKFLOW_API)
                if run["properties"]["status"] in ("Failed", "Cancelled", "TimedOut", "Aborted"):
                    journal.step("dispatch", "failed", failedPlaybookRun=run_id)
                    raise ValueError("Native playbook failed; inspect retained queue/email records without resending")
            mail = notification(azure, settings, credential, case_id)
            if mail is not None:
                journal.save(notification=mail)
                if mail["serviceSucceeded"]:
                    journal.step("notification", "passed")
            status, raw = storage.request("blob", "GET",
                f"/sentinel-iq/?restype=container&comp=list&maxresults=100&prefix=receipts/{case_id}/")
            if status != 200:
                raise ValueError(f"Private worker receipt inventory unavailable: HTTP {status}")
            root = fromstring(raw)
            if root.tag != "EnumerationResults" or root.findtext("NextMarker"):
                raise ValueError("Complete bounded worker receipt inventory required")
            for blob in root.findall("./Blobs/Blob"):
                name = blob.findtext("Name")
                if not name or not re.fullmatch(f"receipts/{case_id}/[a-f0-9]{{64}}\\.json", name):
                    raise ValueError("Unexpected case receipt identity")
                status, raw = storage.request("blob", "GET", "/sentinel-iq/" + name)
                if status != 200:
                    raise ValueError("Native worker receipt cannot be read back")
                receipt = json.loads(raw)
                key = name.rsplit("/", 1)[-1][:-5]
                if receipt["packetBlob"] != f"sentinel-iq/packets/{case_id}/{key}.json":
                    raise ValueError("The case receipt must reference its exact immutable evidence packet")
                status, raw = storage.request("blob", "GET", "/" + receipt["packetBlob"])
                if status != 200:
                    raise ValueError("Native/IQ evidence packet cannot be read back")
                packet = json.loads(raw)
                verified = verify_packet(plan, packet, receipt, journal.value["nativeAlertEvidence"])
                index = case_index(settings, credential, case_id, key)
                if index is None:
                    continue
                if any(index.get(field) != item for field, item in receipt.items()):
                    raise ValueError("Independent Cosmos case index differs from the worker receipt")
                run_id = receipt["playbookRunId"]
                if not re.fullmatch(r"[a-zA-Z0-9-]{1,128}", run_id):
                    raise ValueError("Bounded native playbook run identifier required")
                run = azure.get(lifecycle.WORKFLOW + "/runs/" + run_id, lifecycle.WORKFLOW_API)
                delivery = None
                if mail:
                    delivery = delivery_proof(azure, settings, case_id, run_id, mail["submission"])
                if (run["properties"]["status"] == "Succeeded" and delivery
                        and delivery["execution"]["properties"]["status"] == "Succeeded"):
                    journal.step("dispatch", "passed", playbookRun={
                        "name": run_id, "status": "Succeeded", "workflowResourceId": lifecycle.WORKFLOW},
                        dispatchExecution={"name": mail["submission"]["dispatchExecutionName"],
                                           "status": "Succeeded", "jobResourceId": lifecycle.DISPATCH},
                        queueDelivery=delivery["queueDelivery"])
                journal.step("context", "passed", contextVerification=verified, workerReceipt=receipt,
                             caseIndexVerified=True)
                if on_context is not None:
                    on_context(journal.value)
                if (ingestion["complete"] and mail and mail["serviceSucceeded"]
                        and run["properties"]["status"] == "Succeeded"
                        and delivery and delivery["execution"]["properties"]["status"] == "Succeeded"
                        and mail["submission"]["playbookRunId"] == run_id):
                    lifecycle.record(journal.directory, "native-iq-packet", packet)
                    journal.save(status="intake-passed", intakeVerified=True)
                    return
        time.sleep(20)
    raise TimeoutError("Native Sentinel-to-IQ intake not verified in 25 minutes; no replay, fake incident or substituted result")


class ScopedAzureRead(AzureRead):
    def __init__(self, cloud):
        self.cloud = cloud
        super().__init__(cloud.cli_python)

    def invoke(self, *args, timeout=40):
        lifecycle.lifecycle.guard_azure_command(
            ["az", *args, "--subscription", lifecycle.lifecycle.SUBSCRIPTION])
        return self.cloud.az(*args)


def monitoring_progress(tasks, intake, configuration):
    """Correlate persisted worker state, never infer an assessment from successful intake."""
    from target.sentinel_monitoring import checked_reference

    receipt = intake["workerReceipt"]
    expected = {
        "incidentResourceId": SENTINEL_RESOURCE_ID + "/incidents/" + canonical_guid(intake["caseId"]),
        "packetBlob": receipt["packetBlob"], "packetSha256": receipt["packetSha256"],
        "configurationVersion": configuration["configurationVersion"],
        "configurationSha256": configuration["configurationSha256"],
    }
    matches = [task for task in tasks
               if all(task.get("sentinelTrigger", {}).get(key) == value for key, value in expected.items())]
    if len(matches) > 1:
        raise ValueError("Multiple Monitoring tasks match the same native packet; no substituted result")
    if not matches:
        return {"status": "waiting", "readOnly": True, "task": None, "modelCalls": None}
    task = matches[0]
    reference = checked_reference(task["sentinelTrigger"])
    if task["configurationVersion"] != configuration["configurationVersion"]:
        raise ValueError("The correlated Monitoring task uses a different configuration")
    if task["status"] == "completed":
        decision = task.get("decision", {})
        if (task["assessmentStatus"] not in ("no-concern", "potential-concern", "insufficient-evidence")
                or decision.get("securityFinding") != reference
                or decision.get("security") != "reported-concern"
                or decision.get("operational") != task["assessmentStatus"]
                or decision.get("outcome") != "potential-concern"
                or decision.get("cyberCausation") != "not-established"):
            raise ValueError("Completed Monitoring task lacks its exact native finding and separate operational outcome")
    return {
        "status": task["status"], "readOnly": True, "modelCalls": None,
        "task": {key: deepcopy(task[key]) for key in
                 ("id", "configurationVersion", "status", "assessmentStatus", "completedAt", "error",
                  "sentinelTrigger", "assessment", "decision") if key in task},
    }


class SentinelTest:
    """Run native intake once, then only observe the already enabled Monitoring worker."""
    def __init__(self, integration_directory, publication):
        self.directory = Path(integration_directory).resolve(strict=True)
        self.publication = Path(publication).resolve(strict=True)
        lifecycle.load(self.directory)

    def execute(self, cloud, run_id, update):
        from target.monitoring_state import DAILY_ASSESSMENT_LIMIT

        progress = {"status": "waiting", "readOnly": True, "task": None, "modelCalls": None}
        journal = None

        def publish(value):
            details = {key: deepcopy(item) for key, item in value.items()
                       if key not in ("mode", "events", "modelCalls", "runId", "scenario", "steps")}
            state = "passed" if progress["status"] == "completed" else (
                "failed" if progress["status"] == "expired" else
                "running" if progress["task"] else "pending")
            details["steps"] = [*deepcopy(value["steps"]), {
                "id": "monitoring", "name": "Observe the same native packet in the existing Monitoring worker",
                "status": state,
            }]
            details["limitations"] = [
                "Synthetic collector-format inputs, not live utility equipment or actual HMI sign-ins.",
                "Native intake and existing Monitoring completion are verified separately.",
                "Model-call counts are not collected; Monitoring may stop at its evidence gate.",
                "No Perception, later advisory stages, human approval or equipment actions are invoked.",
                "Native findings do not establish compromise or cyber-to-plant causation; ACS success is not inbox receipt.",
            ]
            update(value["status"], **details, mode="actual-azure-monitoring",
                   modelCalls=None, monitoring=deepcopy(progress), passed=False,
                   nativeJournal=str(journal.directory / "execution.json") if journal else None)

        journal = Journal(ROOT / ".local" / ("sentinel-generated-" + canonical_guid(run_id)),
                          run_id=run_id, on_save=publish)
        if getattr(cloud, "inspection_source_hashes", None) is not None:
            raise ValueError("Diagnostic source overrides cannot authorize generated Sentinel tests")
        binding = cloud.inspect()
        configuration = lifecycle.load(self.directory)["settings"]["workerSettings"]["worker"]
        state = binding["sentinelMonitoring"]
        day = datetime.now(timezone.utc).date().isoformat()
        if (state["configuredEnabled"] is not True or state["scheduledEnabled"] is not False
                or state["sourceConfigured"] is not True or binding["approvedContext"] is not True
                or binding["policy"]["monitoring"]["enabled"] is not True
                or binding["configurationVersion"] != configuration["configurationVersion"]
                or binding["configurationSha256"] != configuration["configurationSha256"]
                or state["assessmentDays"].get(day, 0) >= DAILY_ASSESSMENT_LIMIT):
            raise ValueError("Enabled Sentinel-only Monitoring, reviewed matching policy and assessment capacity "
                             "are required before generating any records; no worker settings were changed")
        pins = ("configurationVersion", "configurationSha256", "assessmentInterface",
                "modelDeployment", "policySha256", "agentVersion")
        journal.save(monitoringPreflight={key: binding[key] for key in pins if key in binding})

        def observe_monitoring(value):
            nonlocal progress
            observed = cloud.probe("inspect")
            if any(observed.get(key) != binding.get(key) for key in pins):
                raise ValueError("Monitoring binding changed during the test; no substitute invocation")
            progress = monitoring_progress(observed["sentinelMonitoring"]["tasks"], value, configuration)
            publish(value)
            if progress["status"] == "expired" or progress["task"] and (
                    progress["task"]["assessmentStatus"] == "daily-assessment-cap-reached"):
                raise RuntimeError("The correlated Monitoring task is blocked or expired; inspect its saved state")

        execute(cloud, ScopedAzureRead(cloud), self.directory, journal, self.publication,
                keep_current_telemetry=True, on_context=observe_monitoring)
        native = SentinelExecution(journal.directory / "execution.json").read()
        if native is None or native["status"] != "intake-passed":
            raise ValueError("Native intake did not produce a verified completion receipt")
        deadline = time.monotonic() + 180
        while progress["status"] != "completed":
            observe_monitoring(journal.value)
            if progress["status"] == "completed":
                break
            if time.monotonic() >= deadline:
                raise TimeoutError("Native intake passed, but matching Monitoring completion is not verified; "
                                   "no manual invocation, retry or fabricated result")
            time.sleep(20)
        publish(journal.value)
        update("monitoring-passed", status="monitoring-passed", passed=True, monitoringVerified=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli-python", type=Path, required=True)
    parser.add_argument("--azure-config-dir", type=Path, required=True)
    parser.add_argument("--integration-directory", type=Path, required=True)
    parser.add_argument("--publication", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--resume-preflight", action="store_true",
                        help="Resume only a saved connectivity block that has never generated or uploaded records")
    parser.add_argument("--keep-current-telemetry", action="store_true",
                        help="Separately submit bounded synthetic process/health polls while awaiting native intake; "
                             "never refresh historical timestamps or bypass Monitoring freshness checks")
    args = parser.parse_args()
    os.environ["AZURE_CONFIG_DIR"] = str(args.azure_config_dir.resolve(strict=True))
    journal = Journal(args.output, resume_preflight=args.resume_preflight)
    try:
        azure = AzureRead(args.cli_python.resolve(strict=True))
        execute(Cloud(args.cli_python, args.azure_config_dir), azure,
                args.integration_directory.resolve(), journal, args.publication,
                keep_current_telemetry=args.keep_current_telemetry)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError, AzureError, http.client.HTTPException) as error:
        journal.save(status="failed", error={"type": type(error).__name__, "message": str(error)[:2000]})
        raise
    print(json.dumps({key: value for key, value in journal.value.items()
                      if key not in ("plan", "nativeFindings", "events")}, indent=2))


if __name__ == "__main__":
    main()
