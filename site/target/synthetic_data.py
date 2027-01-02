"""Opt-in bounded lab generation; admission is durable before irreversible ingestion."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import http.client
import logging
import re
import uuid
from urllib.parse import urlsplit

from azure.core.exceptions import AzureError

from .case_handoff import canonical_guid
from .evidence import UTILITY
from .evidence_query import PrivateConnection, SourceUnavailable
from .monitoring_state import METADATA, WorkflowCapacity, WorkflowConflict, WorkflowUnavailable
from .utility_config import fields
from .utility_scope import UTILITY_SYNC, admitted_utility, synthetic_event_id

LOG = logging.getLogger(__name__)
STREAM = "Custom-TargetEvidence"
MAX_RUNS = 64
DAILY_LIMIT = 4


def fixture(scenario, run_id, end, policy, *, labelled=False):
    """Canonical source shared by the external harness and the optional Azure UI."""
    outcomes = {"normal": "no-concern", "gap": "insufficient-evidence", "concern": "potential-concern"}
    if scenario not in outcomes:
        raise ValueError("Only normal, missing-readings and low-chlorine concern fixtures are admitted")
    namespace = uuid.UUID(run_id)
    if str(namespace) != run_id or end.utcoffset() != timedelta(0):
        raise ValueError("A canonical run UUID and explicit UTC time are required")
    utility = admitted_utility(policy["utilityId"])
    if utility == UTILITY_SYNC and not labelled:
        raise ValueError("Utility-Sync requires explicitly labelled synthetic input")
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
                    if scenario == "concern" and asset["id"] == "tank-01" and limit["tag"] == "ClResidual":
                        continue
                    if not limit["minimum"] <= payload.get(limit["tag"], float("inf")) <= limit["maximum"]:
                        raise ValueError("Normal fixture is outside a published operating limit; review the fixture, not the policy")
        observed = (end - timedelta(seconds=(2 - index) * 10)).isoformat()
        for source, kind, body in (("plant", "process", payload), ("hmi", "hmi-health", {"auditCursor": 0})):
            if scenario == "gap" and source == "plant":
                continue
            if labelled:
                body = {**body, "SyntheticRunId": run_id, "SyntheticScenario": scenario}
            records.append({
                "TimeGenerated": observed, "ObservedAt": observed,
                "EventId": synthetic_event_id(utility, run_id, source, index),
                "UtilityId": utility, "Source": source, "Kind": kind,
                "Payload": json.dumps(body, allow_nan=False, sort_keys=True),
                "Simulation": True, "SchemaVersion": "1",
            })
    return {
        "runId": run_id, "scenario": scenario, "synthetic": True,
        "createdAt": datetime.now(timezone.utc).isoformat(),
        "utilityId": utility, "stream": STREAM, "records": records,
        "processEventIds": [r["EventId"] for r in records if r["Kind"] == "process"],
        "healthEventIds": [r["EventId"] for r in records if r["Kind"] == "hmi-health"],
        "expectedOutcome": outcomes[scenario],
        "scope": ("Synthetic low chlorine; enabled downstream policies may consume it; no equipment actions"
                  if scenario == "concern" else
                  "Process assessment only; not a security all-clear or collector-connectivity test"),
    }


class PrivateSyntheticUploader:
    def __init__(self, configuration, credential):
        fields(configuration, "endpoint ruleId configurationVersion")
        if not isinstance(configuration["endpoint"], str) or not isinstance(configuration["ruleId"], str):
            raise ValueError("An explicit ingestion HTTPS endpoint and immutable DCR ID are required")
        parsed = urlsplit(configuration["endpoint"])
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"dce-target-[a-z0-9-]+\.westus3-1\.ingest\.monitor\.azure\.com", parsed.hostname)
                or parsed.path not in ("", "/") or parsed.port not in (None, 443)
                or parsed.query or parsed.fragment or parsed.username or parsed.password
                or not re.fullmatch(r"dcr-[a-f0-9]{32}", configuration["ruleId"])):
            raise ValueError("Exact owned Target private ingestion endpoint and immutable DCR ID required")
        if (type(configuration["configurationVersion"]) is not int
                or not 1 <= configuration["configurationVersion"] <= 2_147_483_647):
            raise ValueError("One explicit published configuration version required")
        self.endpoint, self.host = configuration["endpoint"], parsed.hostname
        self.rule, self.credential = configuration["ruleId"], credential

    def upload(self, plan):
        connection = PrivateConnection(self.host, timeout=20)
        try:
            connection.connect()
            token = self.credential.get_token("https://monitor.azure.com/.default").token
            connection.request(
                "POST", f"/dataCollectionRules/{self.rule}/streams/{STREAM}?api-version=2023-01-01",
                body=json.dumps(plan["records"], allow_nan=False).encode(),
                headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status != 204:
                raise WorkflowUnavailable(f"Synthetic upload returned HTTP {response.status}; inspect before retrying")
        finally:
            connection.close()


class SyntheticData:
    def __init__(self, container, configurations, uploader, evidence, configuration_version, *, clock=None,
                 downstream=None, utility=UTILITY, assessment_reader=None):
        self.utility = admitted_utility(utility)
        if utility == UTILITY_SYNC and getattr(evidence, "utility", None) != utility:
            raise ValueError("Synthetic ingestion/readback must use the same explicitly scoped utility")
        self.container, self.configurations = container, configurations
        self.uploader, self.evidence = uploader, evidence
        self.configuration_version = configuration_version
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.downstream = downstream
        self.assessment_reader = assessment_reader

    def _read(self):
        try:
            value = self.container.operation("GET", self.utility)
        except KeyError:
            return {"id": "synthetic-tests", "schemaVersion": "1", "utilityId": self.utility, "runs": []}
        if (value.get("id") != "synthetic-tests" or value.get("utilityId") != self.utility
                or value.get("schemaVersion") != "1" or not isinstance(value.get("runs"), list)
                or len(value["runs"]) > MAX_RUNS):
            raise WorkflowUnavailable("Synthetic test journal is invalid; no run submitted")
        if any(run["plan"]["utilityId"] != self.utility
               or any(row["UtilityId"] != self.utility for row in run["plan"]["records"]) for run in value["runs"]):
            raise WorkflowUnavailable("Synthetic journal contains another utility's plan")
        return value

    def start(self, actor, body, *, before_upload=None):
        fields(body, "runId previousRunId scenario confirmed")
        canonical_guid(actor)
        canonical_guid(body["runId"])
        if body["previousRunId"] is not None:
            canonical_guid(body["previousRunId"])
        if body["confirmed"] is not True:
            raise ValueError("Confirm that synthetic records enter the real lab evidence pipeline")
        now = self.clock()
        published = self.configurations.read_published(self.utility, self.configuration_version)
        if published["configuration"]["utilityId"] != self.utility:
            raise WorkflowUnavailable("Published synthetic policy belongs to another utility")
        plan = fixture(body["scenario"], body["runId"], now - timedelta(seconds=1), published["configuration"],
                       labelled=True)
        document = self._read()
        runs = document["runs"]
        if any(run["runId"] == body["runId"] for run in runs):
            raise WorkflowConflict("This run was already admitted; read its result, never replay")
        last = runs[-1] if runs else None
        if body["previousRunId"] != (last["runId"] if last else None):
            raise WorkflowConflict("Current run changed; reload before generating")
        if last and last["status"] != "upload-accepted":
            raise WorkflowConflict("Previous submission is uncertain; inspect it before generating again")
        if last and (now - datetime.fromisoformat(last["submittedAt"])).total_seconds() < 60:
            raise WorkflowCapacity("Wait at least one minute between synthetic runs")
        if len(runs) >= MAX_RUNS or sum(run["submittedAt"][:10] == now.date().isoformat()
                                      for run in runs) >= DAILY_LIMIT:
            raise WorkflowCapacity("Synthetic run capacity reached; nothing was evicted")
        entry = {"runId": body["runId"], "actorId": actor, "scenario": body["scenario"],
                 "submittedAt": now.isoformat(), "status": "upload-outcome-unknown",
                 "configurationVersion": published["version"],
                 "configurationSha256": published["contentSha256"], "plan": plan}
        saved = {key: deepcopy(value) for key, value in document.items() if key not in METADATA}
        saved["runs"].append(entry)
        # A losing or uncertain CAS cannot proceed to ingestion.
        saved = self.container.operation("PUT" if "_etag" in document else "POST", self.utility,
                                         saved, etag=document.get("_etag"))
        if before_upload is not None:
            before_upload(deepcopy(plan))
        try:
            self.uploader.upload(plan)
        except (AzureError, OSError, ValueError, http.client.HTTPException, SourceUnavailable,
                WorkflowUnavailable) as error:
            LOG.exception("Synthetic upload outcome unknown; durable intent retained, no automatic retry")
            raise WorkflowUnavailable("Upload outcome is unknown. Read the saved run; do not generate again.") from error
        completed = {key: deepcopy(value) for key, value in saved.items() if key not in METADATA}
        completed["runs"][-1]["status"] = "upload-accepted"
        self.container.operation("PUT", self.utility, completed, etag=saved["_etag"])
        return self._projection(completed["runs"][-1])

    @staticmethod
    def _projection(entry):
        return {key: deepcopy(value) for key, value in entry.items() if key != "plan"}

    def read(self, run_id=None):
        if run_id is not None:
            canonical_guid(run_id)
        document = self._read()
        runs = [self._projection(entry) for entry in document["runs"]]
        summary = {"utilityId": self.utility, "runs": runs,
                   "latestRunId": runs[-1]["runId"] if runs else None}
        if run_id is not None and not any(entry["runId"] == run_id for entry in runs):
            raise KeyError("Synthetic run not found")
        if not document["runs"]:
            return {**summary, "run": None}
        entry = next(entry for entry in document["runs"] if entry["runId"] == run_id) if run_id else document["runs"][-1]
        identifiers = {row["EventId"]: row for row in entry["plan"]["records"]}
        for value in identifiers:
            canonical_guid(value)
        values = ",".join(json.dumps(value) for value in identifiers)
        rows = self.evidence._query(f"""
TargetEvidence_CL
| where TimeGenerated > ago(1d) and UtilityId == "{self.utility}" and Simulation == true and SchemaVersion == "1"
| where EventId in ({values})
| extend IngestedAt=ingestion_time()
| summarize arg_max(IngestedAt, *) by EventId
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId=""
""")
        seen = set()
        for row in rows:
            original = identifiers.get(row[0])
            if (original is None or row[0] in seen
                    or datetime.fromisoformat(row[1].replace("Z", "+00:00"))
                    != datetime.fromisoformat(original["ObservedAt"])
                    or row[3:5] != [original["Source"], original["Kind"]]
                    or json.loads(row[5]) != json.loads(original["Payload"])):
                raise WorkflowUnavailable("Queryable synthetic evidence differs from the admitted run")
            seen.add(row[0])
        gates = self.downstream() if self.downstream else {}
        result = {**summary, "run": self._projection(entry), "eventIds": sorted(seen),
                "ingestion": {"expected": len(identifiers), "queryable": len(seen),
                              "complete": seen == set(identifiers)},
                "assessmentInvokedByGenerator": False,
                "assessment": {
                    "scope": "current-monitoring-scheduling-gate",
                    "status": "blocked" if gates.get("monitoringEnabled") is False else "not-evaluated",
                    "reason": ("Monitoring scheduling is disabled; saved concerns, if any, are read separately in Signals."
                               if gates.get("monitoringEnabled") is False else
                               "No assessment receipt has been correlated to this exact synthetic run.")},
                "notifications": {
                    "scope": "current-monitoring-notification-gate",
                    "status": "blocked" if gates.get("notificationsEnabled") is False else "not-evaluated",
                    "reason": ("Monitoring notifications are disabled."
                               if gates.get("notificationsEnabled") is False else
                               "No delivery receipt has been correlated to this exact synthetic run.")},
                "dashboard": {"status": "not-evaluated", "scope": "generator-receipt-only",
                              "reason": "Ingestion is not proof of assessment or dashboard delivery."}}
        if self.assessment_reader is not None:
            assessments = self.assessment_reader(self.utility, set(identifiers))
            if assessments:
                result["assessment"] = {
                    "status": "evaluated", "scope": "persisted-worker-assessments-citing-selected-run",
                    "evaluations": assessments,
                    "reason": "Actual saved worker results cite selected EventIds; other inputs may also be included.",
                }
        return result
