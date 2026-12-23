"""Explicitly scoped Azure adapter for the external administrator test harness."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from azure.core.credentials import AccessToken
from azure.monitor.ingestion import LogsIngestionClient

from .scenarios import FIELDS, STREAM, UTILITY, validate_records

ROOT = Path(__file__).resolve().parents[2]
SUB = "cdc3a3af-3639-47eb-89d6-31497f8b169f"
TENANT = "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf"
GROUP = "rg-swutgt-u001-data"
FOLLOWUP_CASE = "e9b29284-9750-5e46-8af0-ae1f841fc9d9"


class Cloud:
    def __init__(self, cli_python, azure_config, *, allow_workflow_test=False, allow_followup_test=False,
                 inspection_source_hashes=None):
        self.cli_python = str(Path(cli_python).resolve(strict=True))
        self.env = {**os.environ, "AZURE_CONFIG_DIR": str(Path(azure_config).resolve(strict=True))}
        self.image = None
        self.workspace = None
        self.rule = None
        self.endpoint = None
        self.tokens = {}
        self.allow_workflow_test = allow_workflow_test
        self.allow_followup_test = allow_followup_test
        self.inspection_source_hashes = inspection_source_hashes
        if inspection_source_hashes is not None and (
                not isinstance(inspection_source_hashes, dict)
                or set(inspection_source_hashes) != {p.stem for p in (ROOT / "site" / "target").glob("*.py")}
                or any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value)
                       for value in inspection_source_hashes.values())):
            raise ValueError("The complete actual installed source-hash receipt is required for diagnosis")

    def az(self, *args):
        reply = subprocess.run(
            [self.cli_python, "-m", "azure.cli", *args, "--subscription", SUB, "--only-show-errors", "-o", "json"],
            env=self.env, capture_output=True, text=True, timeout=120)
        if reply.returncode:
            raise RuntimeError("Scoped Azure operation failed: " + reply.stderr[-2000:])
        return json.loads(reply.stdout)

    def get_token(self, *scopes, **kwargs):
        if scopes not in (("https://monitor.azure.com/.default",),
                          ("https://monitor.azure.com//.default",),
                          ("https://api.loganalytics.io/.default",)):
            raise ValueError("Harness credential is limited to ingestion and Monitor queries")
        cached = self.tokens.get(scopes[0])
        if cached and cached.expires_on > datetime.now(timezone.utc).timestamp() + 120:
            return cached
        value = self.az("account", "get-access-token", "--scope", scopes[0])
        if value.get("tenant") != TENANT:
            raise RuntimeError("Unexpected token tenant")
        token = AccessToken(value["accessToken"], int(value["expires_on"]))
        self.tokens[scopes[0]] = token
        return token

    def resource(self, kind, name):
        identifier = f"/subscriptions/{SUB}/resourceGroups/{GROUP}/providers/{kind}/{name}"
        value = self.az("resource", "show", "--ids", identifier)
        if value["id"].casefold() != identifier.casefold() or value["tags"].get("managedBy") != "smwtarget":
            raise RuntimeError("Only existing owned lab resources are admitted")
        return value

    def probe(self, operation, **values):
        if operation not in ("inspect", "assess", "followup-read", "followup-diagnose", "followup-recover", "followup-correct", "followup-repair", "followup-finalize",
                             "followup-run", "followup-notify"):
            raise ValueError("Only fixed production assessment/follow-up operations are admitted")
        if operation.startswith("followup-"):
            if values.get("caseId") != FOLLOWUP_CASE:
                raise ValueError("Only the previously created low-chlorine case is admitted")
            if operation != "followup-read" and not self.allow_followup_test:
                raise ValueError("Existing-case continuation has not been explicitly armed")
        modules = sorted(path.stem for path in (ROOT / "site" / "target").glob("*.py"))
        inspected = getattr(self, "inspection_source_hashes", None)
        if inspected is not None and operation not in ("inspect", "followup-read", "followup-diagnose"):
            raise ValueError("A deployed-source inspection pin cannot invoke workflow mutations")
        request = {
            "operation": operation, "image": self.image,
            "sourceHashes": {name: hashlib.sha256((ROOT / "site" / "target" / (name + ".py"))
                                                .read_text().encode()).hexdigest() for name in modules},
            **values,
        }
        if inspected is not None:
            request["sourceHashes"] = inspected
        bridge = Path(__file__).with_name("console_bridge.py")
        # Fixed source and validated JSON arguments only; no uploaded scripts or arbitrary console commands.
        timeout = 1050 if operation == "followup-run" else 660 if values.get("scenario") == "concern" else 420
        reply = subprocess.run([self.cli_python, str(bridge)], input=json.dumps(request), env=self.env,
                               capture_output=True, text=True, timeout=timeout)
        if reply.returncode:
            raise RuntimeError("Installed runtime probe failed; no automatic replay: " + reply.stderr[-2000:])
        response = json.loads(reply.stdout)
        if not response["ok"]:
            raise RuntimeError(response["errorType"] + ": " + response["message"])
        return {**response["value"], "revision": response["revision"]}

    def inspect(self):
        self.inspect_transport()
        binding = self.probe("inspect")
        self.binding = binding
        # CLI startup must not consume the private query connection's idle deadline.
        self.get_token("https://api.loganalytics.io/.default")
        return binding

    def inspect_transport(self):
        account = self.az("account", "show")
        if account["id"] != SUB or account["tenantId"] != TENANT:
            raise ValueError("Explicitly authenticated Target tenant/subscription required")
        app = self.az("containerapp", "show", "-g", "rg-swutgt-platform", "-n", "ca-swutgt-evidence")
        if app["tags"].get("managedBy") != "smwtarget":
            raise ValueError("Owned lab accelerator required")
        self.image = app["properties"]["template"]["containers"][0]["image"]
        if not self.image.startswith("acrtgtyrdoxikwabeak.azurecr.io/target-runtime@sha256:"):
            raise ValueError("Existing immutable private runtime required")
        vms = self.az("vm", "list", "-g", "rg-swutgt-u001-site", "--show-details")
        if len(vms) != 6 or any(v["powerState"] != "VM deallocated" for v in vms):
            raise ValueError("Test requires all site VMs parked; do not mix generated and live utility data")
        rule = self.resource("Microsoft.Insights/dataCollectionRules", "dcr-target-evidence")["properties"]
        endpoint = self.resource("Microsoft.Insights/dataCollectionEndpoints", "dce-target")
        if (rule["dataCollectionEndpointId"].casefold() != endpoint["id"].casefold()
                or endpoint["properties"]["networkAcls"]["publicNetworkAccess"] != "Disabled"
                or {c["name"] for c in rule["streamDeclarations"][STREAM]["columns"]} != FIELDS
                or rule["dataFlows"] != [{
                    "streams": [STREAM], "destinations": ["evidence"],
                    "transformKql": "source", "outputStream": "Custom-TargetEvidence_CL",
                }]):
            raise ValueError("Existing private collector DCR contract differs")
        destinations = rule["destinations"]["logAnalytics"]
        if len(destinations) != 1 or destinations[0]["name"] != "evidence":
            raise ValueError("One reviewed workspace destination required")
        workspace = self.az("resource", "show", "--ids", destinations[0]["workspaceResourceId"])
        if (workspace["tags"].get("managedBy") != "smwtarget"
                or f"/resourcegroups/{GROUP}/" not in workspace["id"].casefold()):
            raise ValueError("Owned lab workspace required")
        self.workspace = workspace["properties"]["customerId"]
        self.rule, self.endpoint = rule["immutableId"], endpoint["properties"]["logsIngestion"]["endpoint"]
        sys.path.insert(0, str(ROOT / "site"))
        from target.evidence_query import MonitorEvidence
        self.evidence = MonitorEvidence(self.workspace, self)

    def upload(self, plan):
        records = validate_records(plan)
        from target.evidence import normalize
        from target.evidence_query import PrivateConnection
        from urllib.parse import urlsplit
        now = datetime.now(timezone.utc)
        for record in records:
            checked = normalize([record["EventId"], record["ObservedAt"], now.isoformat(),
                                 record["Source"], record["Kind"], record["Payload"], ""],
                                self.workspace, now)
            if checked["freshness"] != "fresh" or checked["delivery"] != "timely":
                raise ValueError("Generated data became stale before submission; do not write it")
        connection = PrivateConnection(urlsplit(self.endpoint).hostname, timeout=20)
        try:
            connection.connect()
        finally:
            connection.close()
        client = LogsIngestionClient(self.endpoint, self, retry_total=0)
        try:
            client.upload(rule_id=self.rule, stream_name=STREAM, logs=records)
        finally:
            client.close()

    def observe(self, plan):
        self.get_token("https://api.loganalytics.io/.default")
        identifiers = [r["EventId"] for r in validate_records(plan)]
        values = ",".join(json.dumps(value) for value in identifiers)
        statement = f"""
TargetEvidence_CL
| where TimeGenerated > ago(1d) and UtilityId == "{UTILITY}" and Simulation == true and SchemaVersion == "1"
| where EventId in ({values})
| extend IngestedAt=ingestion_time()
| summarize arg_max(IngestedAt, *) by EventId
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId=""
"""
        rows = self.evidence._query(statement)
        submitted = {r["EventId"]: r for r in plan["records"]}
        from target.evidence import normalize
        now = datetime.now(timezone.utc)
        found = set()
        for row in rows:
            record = normalize(row, self.workspace, now)
            source = submitted.get(record["eventId"])
            if (source is None or record["eventId"] in found or record["kind"] != source["Kind"]
                    or record["payload"] != json.loads(source["Payload"])
                    or datetime.fromisoformat(record["observedAt"].replace("Z", "+00:00"))
                    != datetime.fromisoformat(source["ObservedAt"])):
                raise RuntimeError("Queryable record differs from submitted run content")
            found.add(record["eventId"])
        return {"expected": len(identifiers), "queryable": len(found), "complete": found == set(identifiers)}

    def assess(self, plan):
        validate_records(plan)
        if plan["scenario"] == "concern":
            self.authorize_workflow()
        return self.probe("assess", runId=plan["runId"], scenario=plan["scenario"],
                          processEventIds=plan["processEventIds"], healthEventIds=plan["healthEventIds"],
                          configurationVersion=self.binding["configurationVersion"],
                          configurationSha256=self.binding["configurationSha256"],
                          **({"workflowStateSha256": self.binding["workflowReadiness"]["sha256"]}
                             if plan["scenario"] == "concern" else {}))

    def authorize_workflow(self):
        if not self.allow_workflow_test:
            raise RuntimeError("Case creation and one email require explicit --allow-workflow-test authorization")
        from .installed_probe import workflow_readiness
        workflow_readiness(self.binding)
