from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import re
import subprocess
import sys
import uuid
import time
from types import SimpleNamespace

import pytest
from azure.core.pipeline.transport import HttpResponse, HttpTransport
from azure.monitor.ingestion import LogsIngestionClient

from target.collector import event
from target.evidence import normalize, utc
from target.plant import step
from test_evidence import WORKSPACE
from test_utility_configuration import configuration
from tools.accelerator_test.scenarios import (
    fixture, hmi_failed_logins_with_plant, normal_operation, sentinel_failed_logins_with_plant,
    validate_hmi_plant_records, validate_records, UTILITY,
)
from tools.accelerator_test.installed_probe import execute_existing_followup, execute_workflow, outcome_expectation, verify_evidence, workflow_readiness
from tools.accelerator_test.server import Runs, create_app
from tools.accelerator_test import server
from tools.accelerator_test.cloud import Cloud as AzureCloud, FOLLOWUP_CASE

NOW = datetime(2026, 12, 16, 18, tzinfo=timezone.utc)
RUN = "22222222-2222-4222-8222-222222222222"


@pytest.mark.parametrize("operation", ["inspect", "assess", "followup-read"])
def test_active_workers_admit_only_read_only_inspection(monkeypatch, operation):
    import hashlib
    from pathlib import Path
    import target
    import target.evidence_api
    import target.monitoring_state
    from tools.accelerator_test.installed_probe import execute

    task = {"id": RUN, "status": "completed", "sentinelTrigger": {"packetSha256": "a" * 64},
            "assessmentStatus": "insufficient-evidence", "assessment": None}
    workflow = {"revision": 7, "scheduler": {}, "tasks": {RUN: task}, "cases": {},
                "notifications": {}, "assessmentDays": {}, "lastEvaluation": None, "visibility": None}
    context = SimpleNamespace(
        configurations=SimpleNamespace(read=lambda utility: {"publishedVersion": 3}),
        read_binding=lambda utility, version: {
            "context": {"approvalVerified": True},
            "configuration": {"configuration": {"monitoring": {"enabled": True}}, "contentSha256": "b" * 64}},
    )
    runtime = SimpleNamespace(
        enabled=True, thread=object(), scheduled_enabled=False, sentinel_source=object(),
        poll_seconds=15, assessor=SimpleNamespace(agent_version="4"), sender=object(),
    )
    app = SimpleNamespace(config={
        "MONITORING_RUNTIME": runtime,
        "CYBER_IMPACT_RUNTIME": SimpleNamespace(
            enabled=True, workflow=SimpleNamespace(notifications_enabled=True)),
        "IQ_READ_PROVIDER": SimpleNamespace(context=context, evidence=SimpleNamespace(credential=None)),
    })
    monkeypatch.setattr(target.evidence_api, "from_environment", lambda: app)
    monkeypatch.setenv("EVIDENCE_IQ_COSMOS_ENDPOINT", "https://cosmos-target-yrdoxikwabeak.documents.azure.com")
    monkeypatch.setattr(target.monitoring_state, "CosmosWorkflowStore", lambda *args: SimpleNamespace(
        read_existing=lambda utility: deepcopy(workflow)))
    hashes = {path.stem: hashlib.sha256(path.read_text().encode()).hexdigest()
              for path in Path(target.__file__).parent.glob("*.py")}
    request = {"operation": operation, "sourceHashes": hashes}
    if operation != "inspect":
        with pytest.raises(RuntimeError, match="requires paused"):
            execute(request)
    else:
        before = deepcopy(workflow)
        result = execute(request)["sentinelMonitoring"]
        assert result["readOnly"] and result["configuredEnabled"] and result["sourceConfigured"]
        assert result["scheduledEnabled"] is False
        assert result["tasks"] == [task] and result["assessmentDays"] == {}
        assert workflow == before


def test_sentinel_fixture_fits_actual_five_minute_rule_and_stages_real_after_window():
    from tools.accelerator_test.sentinel import batches, due_records
    plan = sentinel_failed_logins_with_plant(RUN, NOW, configuration(UTILITY))
    parts = batches(plan)
    assert {key: len(rows) for key, rows in parts.items()} == {"initial": 47, "after": 20}
    audits = [row for row in parts["initial"] if row["Kind"] == "hmi-audit"]
    assert len(audits) == 5
    assert all(NOW - timedelta(minutes=5) < utc(row["TimeGenerated"]) <= NOW for row in audits)
    assert {utc(row["ObservedAt"]) for row in audits} == {NOW}
    for boundary in (NOW - timedelta(microseconds=1), NOW, NOW + timedelta(microseconds=1)):
        counts = [sum(boundary - timedelta(minutes=5) < utc(row["ObservedAt"]) <= boundary
                      for row in audits),
                  sum(boundary < utc(row["ObservedAt"]) <= boundary + timedelta(minutes=5)
                      for row in audits)]
        assert sorted(counts) == [0, 5]
    assert due_records(plan, NOW) == parts["initial"]
    assert len(due_records(plan, NOW + timedelta(minutes=5))) == 67
    assert all(utc(row["ObservedAt"]) > NOW for row in parts["after"])
    assert len({json.loads(row["Payload"])["source"] for row in audits}) == 1
    assert validate_hmi_plant_records(plan["records"], RUN, sentinel=True) == plan["plantContext"]
    with pytest.raises(ValueError):
        validate_hmi_plant_records(plan["records"], RUN)
    with pytest.raises(ValueError, match="UTC"):
        due_records(plan, NOW.replace(tzinfo=None))
    for row in parts["initial"]:
        normalize([row["EventId"], row["ObservedAt"], NOW.isoformat(), row["Source"],
                   row["Kind"], row["Payload"], ""], WORKSPACE, NOW)


def test_retained_staggered_sentinel_burst_remains_readable_without_rewriting_it():
    plan = sentinel_failed_logins_with_plant(RUN, NOW, configuration(UTILITY))
    audits = [row for row in plan["records"] if row["Kind"] == "hmi-audit"]
    for index, row in enumerate(audits):
        row["ObservedAt"] = row["TimeGenerated"] = (NOW - timedelta(seconds=20 - 5 * index)).isoformat()
    plan["records"].sort(key=lambda row: (row["ObservedAt"], row["Kind"]))
    before = deepcopy(plan["records"])
    context = validate_hmi_plant_records(plan["records"], RUN, sentinel=True)
    assert context["activityStart"] == (NOW - timedelta(seconds=20)).isoformat()
    assert context["activityEnd"] == NOW.isoformat()
    assert plan["records"] == before
    audits[2]["ObservedAt"] = audits[2]["TimeGenerated"] = (NOW - timedelta(seconds=9)).isoformat()
    with pytest.raises(ValueError, match="cadence differs"):
        validate_hmi_plant_records(plan["records"], RUN, sentinel=True)


def test_sentinel_preflight_reads_actual_rule_and_exposes_missing_automation():
    from target.cyber_incident import RULE_RESOURCE_ID, SUBSCRIPTION, TENANT
    from tools.accelerator_test.sentinel import inspect_sentinel
    calls = []

    def az(*args):
        calls.append(args)
        if args == ("account", "show"):
            return {"id": SUBSCRIPTION, "tenantId": TENANT}
        assert args[:3] == ("rest", "--method", "GET")
        if "/automationRules?" in args[-1]:
            return {"value": []}
        return {"id": RULE_RESOURCE_ID, "kind": "Scheduled", "properties": {
            "query": (server.ROOT / "infra" / "detections" / "hmi-login-failures.kql").read_text(),
            "queryFrequency": "PT5M", "queryPeriod": "PT5M", "enabled": True,
            "incidentConfiguration": {"createIncident": True}}}

    result = inspect_sentinel(SimpleNamespace(az=az))
    assert result["ruleEnabled"] and result["queryMatchesSource"] and result["createsIncidents"]
    assert len(result["blockers"]) == 1 and "No enabled Sentinel automation rule" in result["blockers"][0]
    assert result["e2eExecuted"] is False
    assert len(calls) == 3


def test_sentinel_preflight_never_calls_an_incomplete_inventory_ready():
    from tools.accelerator_test.sentinel import inspect_sentinel
    from target.cyber_incident import RULE_RESOURCE_ID, SUBSCRIPTION, TENANT
    rule = {"id": RULE_RESOURCE_ID, "kind": "Scheduled", "properties": {
        "query": "", "queryFrequency": "PT5M", "queryPeriod": "PT5M", "enabled": False,
        "incidentConfiguration": {"createIncident": False}}}
    inventory = {"value": [], "nextLink": "https://management.azure.com/not-consumed"}

    def az(*args):
        return ({"id": SUBSCRIPTION, "tenantId": TENANT} if args[0] == "account"
                else inventory if "/automationRules?" in args[-1] else rule)

    with pytest.raises(ValueError, match="Incomplete"):
        inspect_sentinel(SimpleNamespace(az=az))
    inventory.pop("nextLink")
    assert len(inspect_sentinel(SimpleNamespace(az=az))["blockers"]) == 4


def test_sentinel_preparation_is_read_only_exclusive_and_cannot_be_promoted_to_execution(tmp_path, monkeypatch):
    from tools.accelerator_test import sentinel
    from target.cyber_incident import RULE_RESOURCE_ID
    root = tmp_path
    (root / ".local").mkdir()
    monkeypatch.setattr(sentinel, "ROOT", root)
    readiness = {"ruleId": RULE_RESOURCE_ID, "blockers": ["No automation"], "e2eExecuted": False,
                 "azureWrites": 0, "modelCalls": 0, "emailsSent": 0}
    monkeypatch.setattr(sentinel, "inspect_sentinel", lambda cloud: readiness)
    cloud = SimpleNamespace(inspect=lambda: {
        "policy": configuration(UTILITY), "configurationVersion": 2, "configurationSha256": "a" * 64})
    folder = root / ".local" / "sentinel-test"
    result = sentinel.prepare(cloud, folder)
    path = folder / "preparation.json"
    reader = sentinel.SentinelPreparation(path, root=root)
    assert result["status"] == "prepared-not-executed"
    assert reader.read()["readOnly"] is True
    with pytest.raises(ValueError, match="new named"):
        sentinel.prepare(cloud, folder)
    result["steps"][0]["status"] = "completed"
    path.write_text(json.dumps(result), encoding="utf-8")
    with pytest.raises(ValueError, match="cannot be presented"):
        reader.read()


def test_hmi_plant_fixture_reaches_real_historical_contract_with_complete_fifteen_minute_coverage():
    from target.cyber_impact_contract import historical_packet
    from test_failed_signins import setup
    impact, source, review, _ = setup()
    policy = review.configuration(2)
    plan = hmi_failed_logins_with_plant(RUN, impact.clock() - timedelta(seconds=30), policy)
    assert validate_hmi_plant_records(plan["records"], RUN) == plan["plantContext"]
    for family in source.records:
        source.records[family] = []
    for row in plan["records"]:
        record = normalize([row["EventId"], row["ObservedAt"], impact.clock().isoformat(),
                            row["Source"], row["Kind"], row["Payload"], ""], WORKSPACE, impact.clock())
        family = {"process": "process", "hmi-health": "health", "hmi-audit": "audit"}[row["Kind"]]
        source.records[family].append(record)
    left = utc(plan["plantContext"]["activityStart"]) - timedelta(seconds=1)
    right = utc(plan["plantContext"]["activityEnd"]) + timedelta(seconds=1)
    impact.failed_signins.admit(left.isoformat(), right.isoformat())
    impact.failed_signins.enqueue_assessments()
    task, = impact.store.read(UTILITY)["tasks"].values()
    request = historical_packet(impact._current(task), review.context.read_followup_context(UTILITY, 2),
                                source, impact.clock())
    assert not request["gaps"]
    assert (utc(request["windows"]["after"][1]) - utc(request["windows"]["before"][0])).total_seconds() == 900
    assert {item["family"]: item["count"] for item in request["coverage"] if item["family"] in (
        "process", "audit", "health")} == {"process": 31, "audit": 5, "health": 31}
    for phase in ("before", "during", "after"):
        first, last = map(utc, request["windows"][phase])
        assert any(first <= utc(item["observedAt"]) <= last for item in request["observations"])
    assert len({item["eventId"] for item in request["observations"]}) == 31
    from target.cyber_impact_contract import validate_result
    during = [item["eventId"] for item in request["observations"]
              if utc(request["activityStart"]) <= utc(item["observedAt"]) <= utc(request["activityEnd"])]
    candidate = {"outcome": "no-impact-observed-in-available-evidence", "severity": "low",
                 "summary": "Fixture-only normal readings", "evidenceIds": list(dict.fromkeys(
                     during + [request["audit"][0]["eventId"]]))}
    with pytest.raises(ValueError, match="before/during/after"):
        validate_result(candidate, request)


@pytest.mark.parametrize("damage", ["missing-process", "missing-health", "cursor", "timestamp", "nonsynthetic"])
def test_hmi_plant_fixture_rejects_missing_or_misrepresented_context(damage):
    policy = configuration(UTILITY)
    plan = hmi_failed_logins_with_plant(RUN, NOW, policy)
    kind = "hmi-health" if damage in ("missing-health", "cursor") else "process"
    record = next(row for row in plan["records"] if row["Kind"] == kind)
    if damage.startswith("missing"):
        plan["records"].remove(record)
    elif damage == "cursor":
        record["Payload"] = '{"auditCursor":100}'
    elif damage == "timestamp":
        record["ObservedAt"] = NOW.isoformat()
    else:
        record["Simulation"] = False
    with pytest.raises(ValueError):
        validate_hmi_plant_records(plan["records"], RUN)


def test_hmi_receipt_requires_actual_historical_plant_coverage_not_only_a_generated_fixture(tmp_path):
    from tools.accelerator_test.hmi_receipts import HmiReceipts
    directory = tmp_path / ".local" / "hmi-plant-test"
    directory.mkdir(parents=True)
    plan = hmi_failed_logins_with_plant(RUN, NOW, configuration(UTILITY))
    case_id = str(uuid.uuid4())
    readiness = {"gaps": [], "coverage": [
        {"family": family, "count": count, "truncated": False}
        for family, count in (("process", 31), ("health", 31), ("audit", 5))]}
    values = {
        "request": {"runId": RUN, "caseId": case_id, "syntheticData": True, "actualHmiRequestsAuthorized": False},
        "seed-intent": plan,
        "seed-submitted": {"runId": RUN, "submittedAt": NOW.isoformat()},
        "seed-verified": {"runId": RUN, "recordsQueryable": 67, "actualHmiRequests": 0,
                          "eventIds": [row["EventId"] for row in plan["records"]]},
        "100-historical": {"ok": True, "value": {
            "operation": "historical", "observedAt": NOW.isoformat(), "unrelatedRecordsUnchanged": True,
            "case": {"id": case_id}, "task": {"status": "completed", "result": {
                "outcome": "no-impact-observed-in-available-evidence", "summary": "Fixture-only result"}},
            "historicalReadiness": readiness, "calls": [{"role": "historical", "agentVersion": "1",
                "responseStatus": "completed", "responseId": "resp_" + "b" * 32}]}}
    }
    for name, value in values.items():
        (directory / (name + ".json")).write_text(json.dumps(value))
    reader = HmiReceipts([directory], root=tmp_path)
    result = reader.read()
    assert result["ingestion"] == {"expected": 67, "queryable": 67, "complete": True}
    standalone = subprocess.run(
        [sys.executable, "-c",
         "import json; import tools.accelerator_test.__main__; "
         "from pathlib import Path; from tools.accelerator_test.hmi_receipts import HmiReceipts; "
         f"print(json.dumps(HmiReceipts([Path({str(directory)!r})], root=Path({str(tmp_path)!r})).read()['ingestion']))"],
        capture_output=True, text=True, check=True)
    assert json.loads(standalone.stdout) == result["ingestion"]
    assert result["plantContext"]["durationSeconds"] == 900
    step = next(item for item in result["steps"] if item["id"] == "historical")
    assert step["status"] == "completed" and "31 plant snapshots" in step["summary"]
    readiness["coverage"][1]["count"] = 0
    (directory / "100-historical.json").write_text(json.dumps(values["100-historical"]))
    held = next(item for item in reader.read()["steps"] if item["id"] == "historical")
    assert held["status"] == "held" and "not verified" in held["summary"]


def test_existing_case_probe_has_a_separate_arm_and_cannot_machine_submit_review(monkeypatch):
    cloud = object.__new__(AzureCloud)
    cloud.allow_followup_test = False
    for operation in ("followup-run", "followup-diagnose", "followup-recover", "followup-correct",
                      "followup-repair", "followup-finalize", "followup-notify"):
        with pytest.raises(ValueError, match="explicitly armed"):
            cloud.probe(operation, caseId=FOLLOWUP_CASE)
    with pytest.raises(ValueError, match="previously created"):
        cloud.probe("followup-read", caseId=str(uuid.uuid4()))
    with pytest.raises(ValueError, match="fixed production"):
        cloud.probe("followup-review", caseId=FOLLOWUP_CASE)


def test_actual_deployed_source_receipt_cannot_arm_case_mutations():
    cloud = object.__new__(AzureCloud)
    cloud.allow_followup_test = True
    cloud.inspection_source_hashes = {}
    for operation in ("assess", "followup-run", "followup-recover", "followup-correct",
                      "followup-repair", "followup-finalize", "followup-notify"):
        with pytest.raises(ValueError, match="cannot invoke workflow mutations"):
            cloud.probe(operation, caseId=FOLLOWUP_CASE)


def diagnostic_fixture():
    from target.monitoring_foundry import FoundryAssessor
    from target.utility_config import configuration_digest, encoded
    model = object.__new__(FoundryAssessor)
    model.host, model.path, model.agent_version = "ai-swutgt-owned.services.ai.azure.com", "/api/projects/target-monitoring", "1"
    model.credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="PRIVATE_TOKEN"))
    body = {"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "version": "1"},
            "store": False, "tool_choice": "none", "text": {"format": {"type": "json_schema"}},
            "input": [{"role": "developer", "content": "PRIVATE_INPUT"}]}
    digest = configuration_digest(body)
    projection = {"status": "held-unknown", "followUpSha256": "a" * 64, "followUp": {
        "historicalCorrection": {"requestJson": encoded(body), "execution": {"inputSha256": digest}},
        "stages": {"historical": {"actualModelCalls": 3, "modelCallTrace": [{}, {}, {
            "inputSha256": digest, "error": "Foundry assessment returned HTTP 400", "responseId": None}]}}}}
    request = {"diagnosticId": RUN, "followUpSha256": "a" * 64,
               "authorization": {"reference": "Actual user instruction", "reason": "Fix HTTP400 with one diagnostic request"}}
    return SimpleNamespace(models={"historical": model}), projection, request


@pytest.mark.parametrize("damage", ["authorization", "hash", "payload", "budget", "response", "later-stage"])
def test_provider_diagnostic_rejects_changed_or_unbound_requests_before_network(monkeypatch, damage):
    from tools.accelerator_test.installed_probe import diagnose_failed_historical_request
    service, projection, request = diagnostic_fixture()
    stage = projection["followUp"]["stages"]["historical"]
    if damage == "authorization":
        request["authorization"]["actorId"] = "forged"
    elif damage == "hash":
        request["followUpSha256"] = "b" * 64
    elif damage == "payload":
        projection["followUp"]["historicalCorrection"]["requestJson"] += " "
        projection["followUp"]["historicalCorrection"]["execution"]["inputSha256"] = "b" * 64
    elif damage == "budget":
        stage["actualModelCalls"] = 4
    elif damage == "response":
        stage["modelCallTrace"][-1]["responseId"] = "unexpected"
    else:
        projection["followUp"]["stages"]["operatorCoach"] = {}
    monkeypatch.setattr("http.client.HTTPSConnection", lambda *a, **k: pytest.fail("No network permitted"))
    with pytest.raises(ValueError):
        diagnose_failed_historical_request(service, projection, request)


@pytest.mark.parametrize("status", [200, 400])
@pytest.mark.parametrize("repaired", [False, True])
def test_one_provider_diagnostic_preserves_held_state_and_never_accepts_findings(monkeypatch, status, repaired):
    from tools.accelerator_test.installed_probe import diagnose_failed_historical_request
    from target.utility_config import configuration_digest, encoded
    service, projection, request = diagnostic_fixture()
    if repaired:
        request["repairOutputFormat"] = True
        follow = projection["followUp"]
        follow["evidencePacketJson"] = "{}"
        follow["historicalCorrection"]["heldAttempt"] = {"stages": {"historical": {}}}
        follow["stages"]["historical"]["untrustedRejectedResponse"] = {"responseJson": '{"output":[]}'}
        body = json.loads(follow["historicalCorrection"]["requestJson"])
        del body["text"]
        for item in body["input"]:
            item.update(type="message", content=[{"type": "input_text", "text": item["content"]}])
        request["expectedRepairedSha256"] = configuration_digest(body)
        def validate(document, packet, partial):
            assert document["id"] == "actual-diagnostic-response" and packet == {} and partial is True
            return {"outcome": "insufficient-evidence"}
        service.models["historical"]._validated_response = validate
    before = deepcopy(projection)
    calls, closed = [], []
    document = ({"id": "actual-diagnostic-response", "output": ["PRIVATE_OUTPUT"]} if status == 200 else {
        "error": {"code": "invalid_request_error", "param": "input.role",
                  "message": "Unsupported role 'developer'; supplied value 'PRIVATE_INPUT'."}})
    response = json.dumps(document).encode()

    class Connection:
        def connect(self):
            pass

        def request(self, method, path, **kwargs):
            calls.append((method, path, kwargs["body"]))
            assert kwargs["headers"]["Authorization"] == "Bearer PRIVATE_TOKEN"

        def getresponse(self):
            return SimpleNamespace(status=status, getheader=lambda name: "req_" + "a" * 32,
                                   read=lambda maximum: response[:maximum])

        def close(self):
            closed.append(True)

    monkeypatch.setattr("http.client.HTTPSConnection", lambda *a, **k: Connection())
    result = diagnose_failed_historical_request(service, projection, request)
    assert projection == before and len(calls) == 1 and closed == [True]
    assert result["submittedRequests"] == 1 and result["caseMutation"] is False
    assert result["resultAccepted"] is False and result["httpStatus"] == status
    assert ("text" not in json.loads(calls[0][2])) is repaired
    assert "PRIVATE" not in json.dumps(result)
    if status == 400:
        assert result["parameter"] == "input.role"
        assert "'developer'" in result["diagnosticMessage"]
        assert "'[redacted]'" in result["diagnosticMessage"]
    else:
        assert result["responseId"] == "actual-diagnostic-response"
        if repaired:
            assert result["candidateValidation"] == "passed"
            assert result["candidateOutcome"] == "insufficient-evidence"


def test_repair_diagnostic_rejects_any_change_beyond_the_proven_forbidden_parameter(monkeypatch):
    from tools.accelerator_test.installed_probe import diagnose_failed_historical_request
    from target.utility_config import encoded
    service, projection, request = diagnostic_fixture()
    request["repairOutputFormat"] = True
    follow = projection["followUp"]
    follow["evidencePacketJson"] = "{}"
    follow["historicalCorrection"]["heldAttempt"] = {"stages": {"historical": {}}}
    follow["stages"]["historical"]["untrustedRejectedResponse"] = {"responseJson": '{"output":[]}'}
    body = json.loads(follow["historicalCorrection"]["requestJson"])
    del body["text"]
    body["store"] = True
    service.models["historical"].prepare_correction = lambda *args: encoded(body).encode()
    monkeypatch.setattr("http.client.HTTPSConnection", lambda *a, **k: pytest.fail("No network permitted"))
    with pytest.raises(ValueError, match="independently prepared"):
        diagnose_failed_historical_request(service, projection, request)


def test_recording_actual_followup_preserves_initial_case_email_and_confirmation(tmp_path):
    runs = Runs(None, tmp_path)
    original = {"runId": RUN, "stage": "completed", "passed": True, "events": [],
                "assessment": {"workflow": {"cases": [{"id": FOLLOWUP_CASE}],
                    "recipientDelivery": "operator-confirmed", "delivery": {"operationId": "original"}}}}
    runs.persist(deepcopy(original))
    verified = {"projection": {"caseId": FOLLOWUP_CASE, "utilityId": UTILITY,
                              "followUp": {"review": None}},
                "protectedRecordsUnchanged": True, "caseAndInitialRecordsUnchanged": True,
                "sourceHashes": {"monitoring_followup": "a" * 64}, "revision": "actual-ready-revision"}
    result = runs.record_followup(RUN, verified)
    assert result["assessment"] == original["assessment"]
    assert result["stage"] == original["stage"]
    assert result["followup"]["projection"]["followUp"]["review"] is None
    for changed in (
        {**verified, "protectedRecordsUnchanged": False},
        {**verified, "projection": {**verified["projection"], "caseId": str(uuid.uuid4())}},
    ):
        with pytest.raises(ValueError):
            runs.record_followup(RUN, changed)
        assert runs.read() == result


@pytest.mark.parametrize("damage", [
    None, "initial-notice", "protected-document", "held-response", "protocol-repair", "unaccounted-fourth"])
def test_installed_followup_probe_calls_only_the_continuation_and_checks_protected_records(monkeypatch, damage):
    protected = {"value": "original"}
    calls = []
    initial = {"messageId": "initial-notice", "status": "submitted", "attempts": 1}
    state = {"revision": 1, "tasks": {"original": {"status": "completed"}},
             "cases": {FOLLOWUP_CASE: {"id": FOLLOWUP_CASE}}, "scheduler": {"3": {}},
             "notifications": {"initial-notice": deepcopy(initial)},
             "followUps": {"pending": {"id": "pending", "concernId": FOLLOWUP_CASE}}}

    class Container:
        def __init__(self, *args, **kwargs):
            pass

        def operation(self, method, utility):
            assert method == "GET" and utility == UTILITY
            return deepcopy(protected)

    monkeypatch.setattr("target.monitoring_state.PrivateWorkflowContainer", Container)

    class Service:
        def read(self):
            return {"caseId": FOLLOWUP_CASE, "utilityId": UTILITY,
                    "workflowRevision": state["revision"], "sourceSha256": "a" * 64,
                    "followUp": deepcopy(state["followUps"]["pending"])}

        def run(self, revision, source):
            calls.append((revision, source))
            stage = {"status": "completed", "agentInvoked": True, "skipped": False,
                     "actualModelCalls": 1, "responseId": "actual-response",
                     "responseIds": ["actual-response"], "modelCallTrace": [
                         {"responseId": "actual-response", "status": "returned", "attempted": True}],
                     "resultSha256": "b" * 64}
            state["revision"] += 1
            state["followUps"]["pending"].update(
                stages={name: deepcopy(stage) for name in
                        ("historical", "operatorCoach", "responseCoordinator", "exposureAssessment")},
                notification={"messageId": "followup-notice", "status": "pending"})
            for name, entry in state["followUps"]["pending"]["stages"].items():
                entry.update(agentVersion="1", agentName={
                    "historical": "target-plant-assessment", "operatorCoach": "target-operator-coach",
                    "responseCoordinator": "target-response-coordinator",
                    "exposureAssessment": "target-exposure-assessor"}[name])
                if name == "historical":
                    entry.update(actualModelCalls=2, toolTrace=[{"callId": "actual-tool-call"}])
            if damage in ("protocol-repair", "unaccounted-fourth"):
                historical = state["followUps"]["pending"]["stages"]["historical"]
                historical["actualModelCalls"] = 4
                historical["modelCallTrace"] = [
                    {"status": "returned", "responseId": "actual-first", "attempted": True},
                    {"status": "returned", "responseId": "actual-second", "attempted": True},
                    {"status": "held-unknown", "responseId": None, "attempted": True},
                    {"status": "returned", "responseId": "actual-response", "inputSha256": "c" * 64, "attempted": True}]
                if damage == "protocol-repair":
                    from target.monitoring_followup import KNOWN_PROTOCOL_FAILURE_SHA256
                    state["followUps"]["pending"]["historicalProtocolRepair"] = {
                        "heldAttemptSha256": KNOWN_PROTOCOL_FAILURE_SHA256,
                        "authorization": {"inputSha256": "c" * 64},
                        "execution": {"status": "returned-valid", "modelCallOrdinal": 4, "inputSha256": "c" * 64}}
            if damage == "held-response":
                historical = state["followUps"]["pending"]["stages"]["historical"]
                historical.update(status="held-unknown", actualModelCalls=None, responseId=None,
                                  resultSha256=None, error="Historical output rejected")
                historical["modelCallTrace"].append(
                    {"status": "returned", "attempted": True, "responseId": "actual-second-response"})
                historical["responseIds"].append("actual-second-response")
                state["followUps"]["pending"]["stages"] = {"historical": historical}
            state["notifications"]["followup-notice"] = {"messageId": "followup-notice", "status": "pending"}
            if damage == "initial-notice":
                state["notifications"]["initial-notice"]["attempts"] += 1
            elif damage == "protected-document":
                protected["value"] = "changed"

    reader = SimpleNamespace(evidence=SimpleNamespace(credential=None),
                             context=SimpleNamespace(configurations=SimpleNamespace(container=Container())))
    app = SimpleNamespace(config={"MONITORING_FOLLOWUP": Service(), "IQ_READ_PROVIDER": reader})
    store = SimpleNamespace(read_existing=lambda utility: deepcopy(state))
    monkeypatch.setenv("EVIDENCE_IQ_COSMOS_ENDPOINT", "https://owned.invalid")
    monkeypatch.setenv("EVIDENCE_MONITORING_FOLLOWUP", json.dumps({
        key: "1" for key in ("historicalAgentVersion", "coachAgentVersion",
                             "coordinatorAgentVersion", "exposureAgentVersion")}))
    request = {"caseId": FOLLOWUP_CASE, "operation": "followup-run",
               "expectedRevision": 1, "sourceSha256": "a" * 64}
    if damage in ("initial-notice", "protected-document"):
        with pytest.raises(RuntimeError, match="protected record changed"):
            execute_existing_followup(app, store, request, {})
    else:
        result = execute_existing_followup(app, store, request, {})
        assert result["allContinuationAgentsInvoked"] is (damage not in ("held-response", "unaccounted-fourth"))
        if damage == "held-response":
            assert result["allContinuationAgentsCalled"] is False
            historical = result["calls"][0]
            assert historical["agentCalled"] is True
            assert historical["verifiedInvocation"] is False
            assert historical["actualModelCalls"] == 2
            assert historical["responseId"] == "actual-second-response"
            assert historical["iqReadCount"] == 1
            assert all(not call["agentCalled"] for call in result["calls"][1:])
        assert result["humanReviewSubmittedByProbe"] is False
        assert result["caseAndInitialRecordsUnchanged"] is True
        assert state["notifications"]["initial-notice"] == initial
    assert calls == [(1, "a" * 64)]


def plan():
    return normal_operation(RUN, NOW, configuration(UTILITY))


@pytest.mark.parametrize("damage", [None, "hash", "actor"])
@pytest.mark.parametrize("operation", ["followup-recover", "followup-correct", "followup-repair", "followup-finalize"])
def test_recovery_probe_binds_the_original_attempt_without_calling_agents_or_impersonating_review(monkeypatch, damage, operation):
    calls = []
    initial = {"messageId": "initial", "attempts": 1}
    original = {"id": "pending", "concernId": FOLLOWUP_CASE, "status": "held-unknown"}
    state = {"revision": 14, "tasks": {}, "cases": {FOLLOWUP_CASE: {"id": FOLLOWUP_CASE}},
             "scheduler": {}, "notifications": {"initial": initial},
             "followUps": {"pending": deepcopy(original)}}

    class Container:
        def __init__(self, *args, **kwargs):
            pass

        def operation(self, method, utility):
            assert method == "GET" and utility == UTILITY
            return {}

    class Service:
        def read(self):
            return {"caseId": FOLLOWUP_CASE, "utilityId": UTILITY,
                    "workflowRevision": state["revision"], "sourceSha256": "a" * 64,
                    "followUpSha256": "b" * 64, "followUp": deepcopy(state["followUps"]["pending"])}

        def authorize_recovery(self, revision, source, attempt, **authorization):
            self.authorize("followup-recover", revision, source, attempt, authorization)

        def authorize_historical_correction(self, revision, source, attempt, **authorization):
            self.authorize("followup-correct", revision, source, attempt, authorization)

        def authorize_protocol_repair(self, revision, source, attempt, **authorization):
            self.authorize("followup-repair", revision, source, attempt, authorization)

        def finalize_completed(self, revision, source, attempt, **authorization):
            self.authorize("followup-finalize", revision, source, attempt, authorization)

        def authorize(self, action, revision, source, attempt, authorization):
            calls.append((action, revision, source, attempt, authorization))
            state["revision"] += 1
            state["followUps"]["pending"]["recovery"] = {"originalAttempt": deepcopy(original)}

    monkeypatch.setattr("target.monitoring_state.PrivateWorkflowContainer", Container)
    monkeypatch.setenv("EVIDENCE_IQ_COSMOS_ENDPOINT", "https://owned.invalid")
    monkeypatch.setenv("EVIDENCE_MONITORING_FOLLOWUP", json.dumps({
        key: "1" for key in ("historicalAgentVersion", "coachAgentVersion",
                             "coordinatorAgentVersion", "exposureAgentVersion")}))
    reader = SimpleNamespace(evidence=SimpleNamespace(credential=None),
                             context=SimpleNamespace(configurations=SimpleNamespace(container=Container())))
    app = SimpleNamespace(config={"MONITORING_FOLLOWUP": Service(), "IQ_READ_PROVIDER": reader})
    request = {"caseId": FOLLOWUP_CASE, "operation": operation, "expectedRevision": 14,
               "sourceSha256": "a" * 64, "followUpSha256": ("c" if damage == "hash" else "b") * 64,
               "authorization": {"reference": "Actual task request", "reason": "Correct point-event admission"}}
    if damage == "actor":
        request["authorization"]["actor"] = "fabricated-human"
    if damage:
        with pytest.raises(ValueError, match="original-attempt hash and explicit task"):
            execute_existing_followup(app, SimpleNamespace(read_existing=lambda _: deepcopy(state)), request, {})
        assert calls == []
    else:
        result = execute_existing_followup(
            app, SimpleNamespace(read_existing=lambda _: deepcopy(state)), request, {})
        assert calls == [(operation, 14, "a" * 64, "b" * 64, {
            "authorization_reference": "Actual task request", "reason": "Correct point-event admission"})]
        assert result["allContinuationAgentsCalled"] is False
        assert result["humanReviewSubmittedByProbe"] is False
        assert result["projection"]["followUp"]["recovery"]["originalAttempt"] == original
    assert state["notifications"] == {"initial": initial}


def test_normal_fixture_matches_real_collector_and_reader_without_demo_fields():
    value = plan()
    records = validate_records(value)
    assert len({r["EventId"] for r in records}) == 6
    process = []
    for record in records:
        assert set(record) == set(event("plant", "process", {}))
        normalized = normalize([record["EventId"], record["ObservedAt"], NOW.isoformat(),
                                record["Source"], record["Kind"], record["Payload"], ""], WORKSPACE, NOW)
        assert normalized["provenance"]["recordId"] == record["EventId"]
        if record["Kind"] == "process":
            process.append(normalized["payload"])
    for previous, current in zip(process, process[1:]):
        level, chlorine, flow = step(previous["TankLevelPct"], previous["ClResidual"], previous, seconds=10)
        assert current["TankLevelPct"] == pytest.approx(level)
        assert current["ClResidual"] == pytest.approx(chlorine)
        assert current["FlowPctPerMin"] == flow
    assert normal_operation(RUN, NOW, configuration(UTILITY))["records"] == records
    assert normal_operation(str(uuid.uuid4()), NOW, configuration(UTILITY))["records"][0]["EventId"] != records[0]["EventId"]


def test_fixture_must_fit_the_actual_published_limits_not_rewrite_them():
    policy = configuration(UTILITY)
    policy["assets"][0]["limits"][0]["maximum"] = 40
    before = deepcopy(policy)
    with pytest.raises(ValueError, match="published operating limit"):
        normal_operation(RUN, NOW, policy)
    assert policy == before
    with pytest.raises(ValueError, match="UTC"):
        normal_operation(RUN, NOW.replace(tzinfo=None), configuration(UTILITY))


def test_concern_fixture_only_crosses_the_published_chlorine_minimum():
    policy = configuration(UTILITY)
    policy["assets"][0]["limits"].append(
        {"tag": "ClResidual", "unit": "mg/L", "minimum": 0.2, "maximum": 4})
    before = deepcopy(policy)
    value = fixture("concern", RUN, NOW, policy)
    records = validate_records(value)
    assert len(records) == 6 and len(value["processEventIds"]) == len(value["healthEventIds"]) == 3
    assert value["expectedOutcome"] == "potential-concern"
    for record in records:
        if record["Kind"] == "process":
            payload = json.loads(record["Payload"])
            assert payload["ClResidual"] == 0.1
            assert 10 <= payload["TankLevelPct"] <= 95
    assert policy == before
    policy["assets"][0]["limits"][-1]["minimum"] = 0
    with pytest.raises(ValueError, match="positive tank chlorine minimum"):
        fixture("concern", RUN, NOW, policy)


def test_workflow_readiness_requires_enabled_policy_and_no_unrelated_work():
    policy = configuration(UTILITY)
    state = {"scheduler": {}, "tasks": [], "notifications": [], "senderConfigured": True}
    binding = {"configurationVersion": 3, "policy": policy, "workflowReadiness": state}
    with pytest.raises(RuntimeError, match="disables Monitoring"):
        workflow_readiness(binding)
    policy["monitoring"]["enabled"] = True
    policy["notifications"]["recipients"] = ["srvenkat@microsoft.com"]
    workflow_readiness(binding)
    for changed in (
        {"scheduler": {"3": {}}}, {"tasks": [{"status": "pending"}]},
        {"notifications": [{"status": "not-configured"}]},
        {"notifications": [{"status": "submitted", "serviceStatus": "Running"}]},
        {"senderConfigured": False},
    ):
        with pytest.raises(RuntimeError):
            workflow_readiness({**binding, "workflowReadiness": {**state, **changed}})


@pytest.mark.parametrize("mode", ["succeeded", "unknown", "supporting-citations"])
def test_bounded_installed_workflow_saves_real_case_and_never_resends_or_claims_inbox_delivery(monkeypatch, mode):
    from target import monitoring_workflow
    from target.utility_config import configuration_digest
    from test_monitoring_workflow import Context, Assessor, MemoryContainer, CosmosWorkflowStore

    original = monitoring_workflow.MonitoringWorkflow
    monkeypatch.setattr(monitoring_workflow, "MonitoringWorkflow",
                        lambda *args, **kwargs: original(*args, **kwargs, clock=lambda: NOW))
    context = Context(lambda: NOW, UTILITY)
    context.policy["assets"][0]["limits"] = [
        {"tag": "ClResidual", "unit": "mg/L", "minimum": 0.2, "maximum": 4}]
    joined = context.read(UTILITY, 1)
    joined["evaluation"]["observations"][0].update(tag="ClResidual", unit="mg/L", value=0.1)
    if mode == "supporting-citations":
        context.policy["assets"][0]["limits"].append(
            {"tag": "TankLevelPct", "unit": "percent", "minimum": 10, "maximum": 95})
        joined["configuration"].update(configuration=deepcopy(context.policy),
                                       contentSha256=configuration_digest(context.policy))
        joined["evaluation"]["configurationSha256"] = configuration_digest(context.policy)
        observation = deepcopy(joined["evaluation"]["observations"][0])
        observation.update(id="reading-supporting", tag="TankLevelPct", unit="percent", value=50)
        joined["evaluation"]["observations"].append(observation)
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY])
    sends, polls = [], []
    operation = str(uuid.uuid4())

    def send(entry):
        assert entry["status"] == "sending" and entry["attempts"] == 1
        sends.append(deepcopy(entry))
        return {"status": "unknown"} if mode == "unknown" else {"status": "submitted", "operationId": operation}

    def status(value):
        polls.append(value)
        return {"status": "submitted", "serviceStatus": "Succeeded", "operationId": value}

    runtime = SimpleNamespace(assessor=Assessor(), sender=SimpleNamespace(send=send, status=status))
    reader = SimpleNamespace(context=SimpleNamespace(workspace=context.workspace))
    request = {"configurationVersion": 1, "workflowStateSha256": configuration_digest(store.read_existing(UTILITY))}
    report, actual, evaluation = execute_workflow(runtime, reader, joined, request, store)
    assert len(runtime.assessor.calls) == 1 and actual["outcome"] == "potential-concern"
    assert report["recipientDelivery"] == "unverified"
    saved = store.read_existing(UTILITY)
    assert len(saved["tasks"]) == 1
    if mode == "supporting-citations":
        assert not sends and not polls and not saved["cases"] and not saved["notifications"]
        assert "before case creation" in report["error"]
    else:
        assert len(sends) == len(saved["cases"]) == len(saved["notifications"]) == 1
        assert report["cases"][0]["condition"] == "below-minimum"
        assert saved["cases"][report["cases"][0]["id"]]["evaluationId"] == evaluation["evaluationId"]
        assert (report["error"] is None) == (mode == "succeeded")
        assert len(polls) == (1 if mode == "succeeded" else 0)
    with pytest.raises(RuntimeError, match="changed after preflight"):
        execute_workflow(runtime, reader, joined, request, store)
    assert len(runtime.assessor.calls) == 1


def test_real_ingestion_sdk_can_authenticate_without_broadening_credential_authority():
    class Response(HttpResponse):
        def body(self):
            return b""

    class Transport(HttpTransport):
        requests = []

        def open(self):
            pass

        def close(self):
            pass

        def __exit__(self, *args):
            self.close()

        def send(self, request, **kwargs):
            self.requests.append(request)
            response = Response(request, None)
            response.status_code, response.headers = 204, {}
            return response

    calls = []
    credential = AzureCloud.__new__(AzureCloud)
    credential.tokens = {}

    def az(*args):
        calls.append(args)
        return {"tenant": "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf",
                "accessToken": "synthetic-unit-test-token", "expires_on": int(time.time()) + 3600}

    credential.az = az
    transport = Transport()
    with LogsIngestionClient("https://test.invalid", credential, transport=transport, retry_total=0) as client:
        client.upload(rule_id="dcr-test", stream_name="Custom-TargetEvidence", logs=plan()["records"])
    assert len(transport.requests) == 1
    assert transport.requests[0].headers["Authorization"] == "Bearer synthetic-unit-test-token"
    assert calls == [("account", "get-access-token", "--scope", "https://monitor.azure.com//.default")]
    credential.get_token("https://monitor.azure.com//.default")
    assert len(calls) == 1
    with pytest.raises(ValueError, match="limited"):
        credential.get_token("https://management.azure.com/.default")


@pytest.mark.parametrize("damage", ["extra-field", "native-source", "duplicate-id", "lost-run-id", "unbounded-time"])
def test_invalid_or_misrepresented_fixture_is_rejected(damage):
    value = plan()
    if damage == "extra-field":
        value["records"][0]["RunId"] = RUN
    elif damage == "native-source":
        value["records"][0]["Source"] = "Defender"
    elif damage == "duplicate-id":
        value["records"][1]["EventId"] = value["records"][0]["EventId"]
    elif damage == "lost-run-id":
        value["processEventIds"] = []
    else:
        value["records"][-1]["TimeGenerated"] = value["records"][-1]["ObservedAt"] = (NOW + timedelta(days=1)).isoformat()
    with pytest.raises(ValueError):
        validate_records(value)


def test_stale_generated_data_is_rejected_before_any_ingestion_connection():
    credential = AzureCloud.__new__(AzureCloud)
    credential.workspace = WORKSPACE
    old = normal_operation(RUN, datetime.now(timezone.utc) - timedelta(minutes=6), configuration(UTILITY))
    with pytest.raises(ValueError, match="stale before submission"):
        credential.upload(old)


class Cloud:
    def __init__(self, *, ingest=True, fail_upload=False, passed=True):
        self.uploads, self.assessments = [], []
        self.ingest, self.fail_upload, self.passed = ingest, fail_upload, passed

    def inspect(self):
        return {"configurationVersion": 2, "policy": configuration(UTILITY)}

    def upload(self, value):
        self.uploads.append(value)
        if self.fail_upload:
            raise RuntimeError("Upload outcome uncertain")

    def observe(self, value):
        count = len(value["records"])
        return {"expected": count, "queryable": count if self.ingest else 0, "complete": self.ingest}

    def assess(self, value):
        self.assessments.append(value)
        return {"passed": self.passed,
                "result": {"outcome": value["expectedOutcome"] if self.passed else "potential-concern"}}


def run_inline(tmp_path, cloud):
    runs = Runs(cloud, tmp_path, wait_seconds=0)
    runs.current = {"runId": RUN, "scenario": "normal", "events": [], "passed": False}
    runs.execute()
    return runs


def test_run_uses_observed_results_and_persists_receipt(tmp_path):
    cloud = Cloud()
    value = run_inline(tmp_path, cloud).read()
    assert value["stage"] == "completed" and value["passed"]
    assert len(cloud.uploads) == len(cloud.assessments) == 1
    assert json.loads((tmp_path / (RUN + ".json")).read_text()) == value
    stages = [e["stage"] for e in value["events"]]
    assert stages.index("ingestion-verified") < stages.index("assessment-submitted")


def test_direct_assessment_blocks_before_upload_when_monitoring_is_already_enabled(tmp_path):
    cloud = Cloud()
    inspect = cloud.inspect
    cloud.inspect = lambda: {**inspect(), "sentinelMonitoring": {"configuredEnabled": True}}
    value = run_inline(tmp_path, cloud).read()
    assert value["stage"] == "failed" and not value["passed"]
    assert "select Sentinel" in value["error"]["message"]
    assert not cloud.uploads and not cloud.assessments


def test_context_dependent_assessment_completes_without_claiming_scenario_pass_or_failure(tmp_path):
    cloud = Cloud()
    cloud.assess = lambda plan: cloud.assessments.append(plan) or {
        "passed": None, "expectation": {"status": "context-dependent"}, "result": {"outcome": "no-concern"}}
    result = run_inline(tmp_path, cloud).read()
    assert result["stage"] == "completed" and result["passed"] is None
    assert Runs(cloud, tmp_path).read() == result
    assert len(cloud.uploads) == len(cloud.assessments) == 1


@pytest.mark.parametrize("failure", ["upload", "timeout", "wrong-outcome"])
def test_failed_or_uncertain_run_never_reuploads_or_claims_pass(tmp_path, failure):
    cloud = Cloud(ingest=failure != "timeout", fail_upload=failure == "upload", passed=failure != "wrong-outcome")
    runs = run_inline(tmp_path, cloud)
    assert not runs.read()["passed"]
    assert len(cloud.uploads) == 1
    assert len(cloud.assessments) == (1 if failure == "wrong-outcome" else 0)
    with pytest.raises(ValueError, match="current run changed"):
        runs.start()


def test_service_rejection_preserves_status_and_request_id_without_copying_headers(tmp_path):
    class Rejection(RuntimeError):
        status_code = 403
        response = SimpleNamespace(headers={"x-ms-request-id": "unit-test-request",
                                            "Authorization": "synthetic-sensitive-header"})

    cloud = Cloud()

    def reject(value):
        cloud.uploads.append(value)
        raise Rejection("DCR ingestion denied")

    cloud.upload = reject
    result = run_inline(tmp_path, cloud).read()
    assert result["error"] == {"type": "Rejection", "message": "DCR ingestion denied",
                               "httpStatus": 403, "requestId": "unit-test-request"}
    assert len(cloud.uploads) == 1 and not cloud.assessments
    assert "synthetic-sensitive-header" not in (tmp_path / (RUN + ".json")).read_text()


def test_loopback_ui_has_separate_controls_and_requires_same_origin_authority(tmp_path):
    cloud = Cloud()
    runs = Runs(cloud, tmp_path)
    app = create_app(runs, "http://127.0.0.1:8766")
    client = app.test_client()
    html = client.get("/", base_url="http://127.0.0.1:8766")
    assert html.status_code == 200 and b'id="generate"' in html.data
    assert b'id="play"' in html.data
    assert "connect-src 'self'" in html.headers["Content-Security-Policy"]
    assert "'unsafe-inline'" not in html.headers["Content-Security-Policy"]
    token = re.search(rb'id="harness-token" type="hidden" value="([^"]+)"', html.data)[1].decode()
    base = {"base_url": "http://127.0.0.1:8766"}
    assert client.get("/api/run", **base).status_code == 403
    assert client.post("/api/run", json={"scenario": "normal"}, **base).status_code == 403
    headers = {"X-Harness-Token": token, "Origin": "http://127.0.0.1:8766"}
    assert client.get("/api/run", headers=headers, **base).json is None
    assert client.post("/api/run", json={"scenario": "impact"}, headers=headers, **base).status_code == 400
    assert client.post("/api/run", json={"scenario": "normal"},
                       headers={**headers, "Origin": "https://foreign.invalid"}, **base).status_code == 403
    assert client.get("/", base_url="http://attacker.invalid:8766").status_code == 403
    assert client.get("/", environ_overrides={"REMOTE_ADDR": "192.0.2.1"}, **base).status_code == 403
    assert not cloud.uploads and not cloud.assessments


def test_real_case_email_mode_is_disarmed_by_default_before_any_ingestion(tmp_path):
    cloud = Cloud()
    runs = Runs(cloud, tmp_path)
    with pytest.raises(ValueError, match="explicitly armed"):
        runs.start(scenario="concern")
    assert runs.read() is None and not cloud.uploads and not cloud.assessments
    html = create_app(runs, "http://127.0.0.1:8766").test_client().get("/", base_url="http://127.0.0.1:8766").data
    assert b'<option value="concern" disabled>' in html


def test_recipient_confirmation_is_separate_local_explicit_and_never_resends(tmp_path):
    cloud = Cloud()
    runs = Runs(cloud, tmp_path)
    case_id, message_id, operation_id = [str(uuid.uuid4()) for _ in range(3)]
    body = {"runId": RUN, "caseId": case_id, "messageId": message_id, "operationId": operation_id, "received": True}
    runs.current = {"runId": RUN, "scenario": "concern", "events": [], "passed": None,
                    "assessment": {"passed": None, "workflow": {
                        "cases": [{"id": case_id}], "error": None, "recipientDelivery": "unverified",
                        "delivery": {"messageId": message_id, "operationId": operation_id, "serviceStatus": "Succeeded"}}}}
    runs.update("awaiting-recipient-confirmation")
    with pytest.raises(ValueError, match="outcome is unconfirmed"):
        runs.start(RUN)
    client = create_app(runs, "http://127.0.0.1:8766").test_client()
    base = {"base_url": "http://127.0.0.1:8766"}
    token = re.search(rb'id="harness-token" type="hidden" value="([^"]+)"', client.get("/", **base).data)[1].decode()
    headers = {"X-Harness-Token": token, "Origin": base["base_url"]}
    route = "/api/run/recipient-confirmation"
    assert client.post(route, json=body, **base).status_code == 403
    for changed in ({"runId": str(uuid.uuid4())}, {"operationId": str(uuid.uuid4())}, {"received": False}, {"received": 1}):
        assert client.post(route, json={**body, **changed}, headers=headers, **base).status_code == 409
    assert client.get("/api/run", headers=headers, **base).json["passed"] is None
    response = client.post(route, json=body, headers=headers, **base)
    assert response.status_code == 200 and response.json["passed"] is True
    assert response.json["assessment"]["workflow"]["recipientConfirmation"]["source"] == "operator-reported"
    assert response.json["assessment"]["workflow"]["delivery"]["serviceStatus"] == "Succeeded"
    assert client.post(route, json=body, headers=headers, **base).status_code == 409
    assert Runs(cloud, tmp_path).read() == response.json
    assert not cloud.uploads and not cloud.assessments


def test_duplicate_submission_keeps_original_run_available_for_recovery(tmp_path):
    cloud = Cloud()
    runs = Runs(cloud, tmp_path)
    original = {"runId": RUN, "scenario": "normal", "stage": "failed", "passed": False,
                "error": {"message": "DCR ingestion permission required"}}
    runs.current = deepcopy(original)
    client = create_app(runs, "http://127.0.0.1:8766").test_client()
    base = {"base_url": "http://127.0.0.1:8766"}
    html = client.get("/", **base).data
    token = re.search(rb'id="harness-token" type="hidden" value="([^"]+)"', html)[1].decode()
    headers = {"X-Harness-Token": token, "Origin": base["base_url"]}
    assert client.post("/api/run", json={"scenario": "normal", "previousRunId": None},
                       headers=headers, **base).status_code == 409
    assert client.get("/api/run", headers=headers, **base).json == original
    assert not cloud.uploads and not cloud.assessments


class InlineThread:
    def __init__(self, *, target, daemon):
        self.target = target

    def start(self):
        self.target()


def test_fresh_runs_replace_only_current_result_and_preserve_both_receipts(tmp_path, monkeypatch):
    monkeypatch.setattr(server.threading, "Thread", InlineThread)
    cloud = Cloud()
    runs = Runs(cloud, tmp_path)
    first_id = runs.start()["runId"]
    first = runs.read()
    assert first["stage"] == "completed"
    first_file = tmp_path / (first_id + ".json")
    first_saved = first_file.read_bytes()
    second_id = runs.start(first_id)["runId"]
    second = runs.read()
    assert second["stage"] == "completed" and second_id != first_id
    assert len(cloud.uploads) == len(cloud.assessments) == 2
    assert set(r["EventId"] for r in first["plan"]["records"]).isdisjoint(
        r["EventId"] for r in second["plan"]["records"])
    assert first["plan"]["records"][-1]["ObservedAt"] < second["plan"]["records"][-1]["ObservedAt"]
    assert first_file.read_bytes() == first_saved
    assert json.loads((tmp_path / (second_id + ".json")).read_text()) == second
    assert Runs(cloud, tmp_path).read() == second
    with pytest.raises(ValueError, match="current run changed"):
        runs.start(first_id)
    assert len(cloud.uploads) == len(cloud.assessments) == 2


def test_overlapping_process_window_blocks_fresh_upload_without_reusing_old_result(tmp_path, monkeypatch):
    monkeypatch.setattr(server.threading, "Thread", InlineThread)
    cloud = Cloud()
    runs = Runs(cloud, tmp_path)
    first_id = runs.start()["runId"]

    def reject_overlap():
        raise RuntimeError("Process assessment window already contains data; wait before a new isolated run")

    cloud.inspect = reject_overlap
    second_id = runs.start(first_id)["runId"]
    current = runs.read()
    assert second_id != first_id
    assert current["stage"] == "failed"
    assert "assessment" not in current and "plan" not in current
    assert "window already contains data" in current["error"]["message"]
    assert len(cloud.uploads) == len(cloud.assessments) == 1


def test_active_or_interrupted_run_cannot_be_replaced_or_replayed(tmp_path, monkeypatch):
    class PausedThread(InlineThread):
        def start(self):
            pass

    monkeypatch.setattr(server.threading, "Thread", PausedThread)
    cloud = Cloud()
    runs = Runs(cloud, tmp_path)
    current = runs.start()
    with pytest.raises(ValueError, match="still active"):
        runs.start(current["runId"])
    restored = Runs(cloud, tmp_path)
    assert restored.read()["runId"] == current["runId"]
    assert restored.read()["interrupted"] is True
    with pytest.raises(ValueError, match="outcome is unconfirmed"):
        restored.start(current["runId"])
    assert not cloud.uploads and not cloud.assessments


def test_corrupt_latest_receipt_stops_startup_instead_of_silently_starting_another_run(tmp_path):
    (tmp_path / (RUN + ".json")).write_text(json.dumps({"runId": RUN}), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid latest test receipt"):
        Runs(Cloud(), tmp_path)


def test_generation_api_requires_explicit_current_identity_and_rejects_stale_requests(tmp_path, monkeypatch):
    monkeypatch.setattr(server.threading, "Thread", InlineThread)
    cloud = Cloud()
    runs = Runs(cloud, tmp_path)
    client = create_app(runs, "http://127.0.0.1:8766").test_client()
    base = {"base_url": "http://127.0.0.1:8766"}
    html = client.get("/", **base).data
    token = re.search(rb'id="harness-token" type="hidden" value="([^"]+)"', html)[1].decode()
    headers = {"X-Harness-Token": token, "Origin": base["base_url"]}
    first_body = {"scenario": "normal", "previousRunId": None}
    for invalid in ({"scenario": "normal"}, {**first_body, "previousRunId": "not-a-uuid"},
                    {**first_body, "previousRunId": 123}):
        assert client.post("/api/run", json=invalid, headers=headers, **base).status_code == 400
    first = client.post("/api/run", json=first_body, headers=headers, **base)
    assert first.status_code == 202
    assert client.post("/api/run", json=first_body, headers=headers, **base).status_code == 409
    latest = client.get("/api/run", headers=headers, **base).json
    assert latest["runId"] == first.json["runId"] and latest["stage"] == "completed"
    second = client.post("/api/run", json={"scenario": "normal", "previousRunId": latest["runId"]},
                         headers=headers, **base)
    assert second.status_code == 202 and second.json["runId"] != latest["runId"]
    assert client.get("/api/run", headers=headers, **base).json["runId"] == second.json["runId"]
    assert len(cloud.uploads) == len(cloud.assessments) == 2


def test_missing_plant_fixture_contains_only_three_real_contract_health_records():
    value = fixture("gap", RUN, NOW, configuration(UTILITY))
    records = validate_records(value)
    assert len(records) == 3 and value["processEventIds"] == []
    assert value["expectedOutcome"] == "insufficient-evidence"
    assert len(set(value["healthEventIds"])) == 3
    for record in records:
        normalized = normalize([record["EventId"], record["ObservedAt"], NOW.isoformat(),
                                record["Source"], record["Kind"], record["Payload"], ""], WORKSPACE, NOW)
        assert normalized["kind"] == "hmi-health"
        assert normalized["payload"] == {"auditCursor": 0}
    for damage in ("process-injected", "wrong-expected-answer"):
        invalid = deepcopy(value)
        if damage == "process-injected":
            invalid["records"][0] = plan()["records"][0]
        else:
            invalid["expectedOutcome"] = "no-concern"
        with pytest.raises(ValueError):
            validate_records(invalid)


def gap_context():
    from test_monitoring_context import sources

    joined = sources()[0].read(UTILITY, 1)
    joined["evaluation"]["observations"] = []
    joined["coverage"]["returnedProcessRecords"] = 0
    value = fixture("gap", RUN, NOW, configuration(UTILITY))
    request = {"scenario": "gap", "processEventIds": [], "healthEventIds": value["healthEventIds"]}
    package = {
        "status": "partial", "sourceErrors": [], "observations": [],
        "evidence": {"process": [], "health": [
            {"eventId": event_id, "kind": "hmi-health", "freshness": "fresh", "delivery": "timely"}
            for event_id in value["healthEventIds"]]},
        "gaps": [{"source": "process", "code": "no-records-in-window"}],
        "coverage": [
            {"source": "process", "status": "no-records-in-window", "returnedRecords": 0, "truncated": False},
            {"source": "health", "status": "records-returned", "returnedRecords": 3, "truncated": False}],
    }
    return request, joined, package


def test_health_only_scenario_exercises_real_production_gap_guard_without_model_call():
    from target.monitoring_foundry import FoundryAssessor

    request, joined, package = gap_context()
    gaps = verify_evidence(request, joined, package)
    model = FoundryAssessor("https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
                           None, agent_version="4", workspace=WORKSPACE,
                           iq_reader=SimpleNamespace(utility=UTILITY, workspace=WORKSPACE))
    model._invoke = lambda raw: pytest.fail("A missing-reading test must not call the model")
    model._with_iq = lambda *args: pytest.fail("The production guard must precede model/tool exchanges")
    result = model.evaluate(joined)
    assert result["outcome"] == "insufficient-evidence" and result["severity"] == "none"
    assert result["evidenceIds"] == [] and result["gaps"] == gaps
    assert gaps and all(gap["code"] == "reading-missing" for gap in gaps)


@pytest.mark.parametrize("damage", ["inconsistent-process-coverage", "missing-health", "wrong-health-id",
                                   "stale-health", "source-error", "truncation"])
def test_current_batch_integrity_and_query_failures_remain_explicit(damage):
    request, joined, package = gap_context()
    if damage == "inconsistent-process-coverage":
        joined["evaluation"]["observations"] = [{"provenance": {"recordId": "foreign"}}]
    elif damage == "missing-health":
        package["evidence"]["health"] = []
    elif damage == "wrong-health-id":
        package["evidence"]["health"][0]["eventId"] = str(uuid.uuid4())
    elif damage == "stale-health":
        package["evidence"]["health"][0]["freshness"] = "stale"
    elif damage == "source-error":
        package["sourceErrors"] = ["process-unavailable"]
    elif damage == "truncation":
        package["coverage"][0]["truncated"] = True
    with pytest.raises(RuntimeError):
        verify_evidence(request, joined, package)


def test_existing_health_records_and_their_coverage_gaps_remain_available_to_iq():
    request, joined, package = gap_context()
    package["evidence"]["health"].append({
        "eventId": str(uuid.uuid4()), "kind": "collection-error", "freshness": "stale", "delivery": "timely"})
    package["gaps"].append({"source": "health", "code": "collection-error-in-window"})
    package["coverage"][1]["returnedRecords"] = 4
    original = deepcopy(package)
    gaps = verify_evidence(request, joined, package)
    assert gaps and all(gap["code"] == "reading-missing" for gap in gaps)
    assert package == original and len(package["evidence"]["health"]) == 4


def test_health_only_generation_does_not_hide_existing_plant_readings_or_force_the_no_model_path():
    from target.monitoring_foundry import FoundryAssessor
    from test_monitoring_context import sources

    request, _, package = gap_context()
    joined = sources()[0].read(UTILITY, 1)
    ids = {row["provenance"]["recordId"] for row in joined["evaluation"]["observations"]}
    package.update(status="available", gaps=[])
    package["evidence"]["process"] = [{"eventId": event_id} for event_id in ids]
    package["observations"] = deepcopy(joined["evaluation"]["observations"])
    package["coverage"][0].update(status="records-returned", returnedRecords=len(ids))
    assert verify_evidence(request, joined, package) == []
    assert outcome_expectation("gap", joined["evaluation"], {"outcome": "no-concern"})["status"] == "context-dependent"
    model = FoundryAssessor("https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
                           None, agent_version="4", workspace=WORKSPACE)
    calls = []

    def invoke(payload):
        calls.append(json.loads(payload))
        raise RuntimeError("unit-test-model-path-reached")

    model._invoke = invoke
    with pytest.raises(RuntimeError, match="unit-test-model-path-reached"):
        model.evaluate(joined)
    assert len(calls) == 1
    assert json.loads(calls[0]["input"][0]["content"])["evaluation"]["observations"] == joined["evaluation"]["observations"]


def test_normal_probe_still_requires_complete_process_and_health_context():
    from test_monitoring_context import sources

    request, _, package = gap_context()
    value = plan()
    request.update(scenario="normal", processEventIds=value["processEventIds"])
    joined = sources()[0].read(UTILITY, 1)
    original = deepcopy(joined["evaluation"]["observations"])
    joined["evaluation"]["observations"] = []
    for event_id in value["processEventIds"]:
        for observation in original:
            row = deepcopy(observation)
            row["provenance"]["recordId"] = event_id
            joined["evaluation"]["observations"].append(row)
    joined["coverage"]["returnedProcessRecords"] = 3
    package.update(status="available", gaps=[])
    package["observations"] = deepcopy(joined["evaluation"]["observations"])
    package["evidence"]["process"] = [{"eventId": event_id} for event_id in value["processEventIds"]]
    package["coverage"][0].update(status="records-returned", returnedRecords=3)
    assert verify_evidence(request, joined, package) == []
    package["evidence"]["health"].pop()
    with pytest.raises(RuntimeError, match="HMI health"):
        verify_evidence(request, joined, package)


def test_gap_probe_is_bound_to_scenario_health_ids_and_published_configuration():
    cloud = AzureCloud.__new__(AzureCloud)
    cloud.binding = {"configurationVersion": 2, "configurationSha256": "pinned-policy"}
    calls = []
    cloud.probe = lambda operation, **values: calls.append((operation, values)) or {"passed": True}
    value = fixture("gap", RUN, NOW, configuration(UTILITY))
    assert cloud.assess(value) == {"passed": True}
    assert calls == [("assess", {"runId": RUN, "scenario": "gap", "processEventIds": [],
                                "healthEventIds": value["healthEventIds"],
                                "configurationVersion": 2, "configurationSha256": "pinned-policy"})]


def test_gap_run_persists_three_record_manifest_and_expected_guard_result(tmp_path):
    cloud = Cloud()
    runs = Runs(cloud, tmp_path, wait_seconds=0)
    runs.current = {"runId": RUN, "scenario": "gap", "events": [], "passed": False}
    runs.execute()
    result = runs.read()
    assert result["stage"] == "completed" and result["passed"] is True
    assert result["ingestion"] == {"expected": 3, "queryable": 3, "complete": True}
    assert result["assessment"]["result"]["outcome"] == "insufficient-evidence"
    assert len(cloud.uploads) == len(cloud.assessments) == 1
    assert cloud.uploads[0]["processEventIds"] == []


def test_generation_api_admits_gap_scenario_but_not_unsupported_or_nonstring_input(tmp_path, monkeypatch):
    monkeypatch.setattr("tools.accelerator_test.server.threading.Thread",
                        lambda target, daemon: SimpleNamespace(start=target))
    cloud = Cloud()
    runs = Runs(cloud, tmp_path, wait_seconds=0)
    client = create_app(runs, "http://127.0.0.1:8766").test_client()
    token = re.search('id="harness-token" type="hidden" value="([^"]+)"',
                      client.get("/", base_url="http://127.0.0.1:8766").text)[1]
    headers = {"Origin": "http://127.0.0.1:8766", "X-Harness-Token": token}
    for scenario in ("impact", ["gap"]):
        response = client.post("/api/run", json={"scenario": scenario, "previousRunId": None},
                               base_url="http://127.0.0.1:8766", headers=headers)
        assert response.status_code == 400
    response = client.post("/api/run", json={"scenario": "gap", "previousRunId": None},
                           base_url="http://127.0.0.1:8766", headers=headers)
    assert response.status_code == 202
    assert runs.read()["scenario"] == "gap" and runs.read()["passed"] is True
    assert len(cloud.uploads[0]["records"]) == 3


def test_hmi_receipt_projection_preserves_held_http_request_and_never_mutates_sources(tmp_path):
    from tools.accelerator_test.hmi_receipts import HmiReceipts
    directory = tmp_path / ".local" / "hmi-test"
    directory.mkdir(parents=True)
    records = [{"EventId": str(uuid.uuid4()), "Source": "hmi", "Kind": "hmi-audit", "Simulation": True}
               for _ in range(5)]
    case_id = str(uuid.uuid4())
    values = {
        "request": {"runId": RUN, "caseId": case_id, "syntheticData": True, "actualHmiRequestsAuthorized": False},
        "seed-intent": {"runId": RUN, "records": records},
        "seed-submitted": {"runId": RUN, "submittedAt": NOW.isoformat()},
        "seed-verified": {"runId": RUN, "recordsQueryable": 5, "actualHmiRequests": 0,
                          "eventIds": [row["EventId"] for row in records]},
        "100-read": {"ok": True, "value": {"operation": "read", "observedAt": NOW.isoformat(),
            "unrelatedRecordsUnchanged": True,
            "case": {"id": case_id, "monitoringAssessment": {"status": "completed",
                "result": {"outcome": "potential-concern", "summary": "Fixture concern"}}},
            "task": {"status": "unknown", "error": "AssessmentUnavailable"},
            "calls": [{"role": "monitoring", "agentVersion": "4", "inputSha256": "a" * 64,
                       "responseStatus": "completed", "responseId": "resp_" + "b" * 32}]}}
    }
    for name, value in values.items():
        (directory / (name + ".json")).write_text(json.dumps(value))
    (directory / "101-historical-console.txt").write_text(
        "Foundry assessment failed: HTTP 400; code=invalid_payload; requestId=" + RUN)
    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    reader = HmiReceipts([directory], root=tmp_path)
    result = reader.read()
    steps = {step["id"]: step for step in result["steps"]}
    assert result["readOnly"] and result["stage"] == "held" and not result["passed"]
    assert steps["monitoring"]["status"] == "completed"
    assert steps["historical"]["status"] == "held" and "HTTP 400" in steps["historical"]["summary"]
    assert steps["responseCoordination"]["status"] == steps["utility-impact-final"]["status"] == "pending"
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == before
    values["100-read"]["value"]["case"]["monitoringAssessment"]["status"] = "daily-assessment-cap-reached"
    (directory / "100-read.json").write_text(json.dumps(values["100-read"]))
    capped = next(step for step in reader.read()["steps"] if step["id"] == "monitoring")
    assert capped["status"] == "held" and capped["summary"] == "daily-assessment-cap-reached"
    value = values["100-read"]["value"]
    value["task"]["responseCoordination"] = {"status": "unavailable", "error": "ValueError"}
    value["notifications"] = [{"kind": "cybersecurity-initial", "status": "submitted",
                              "operationId": RUN, "attempts": 1, "serviceStatus": "Running"}]
    value["syntheticEmailTransports"] = [{"operationId": RUN, "subject": "[SYNTHETIC TEST] Fixture",
                                         "wireSha256": "c" * 64}]
    (directory / "100-read.json").write_text(json.dumps(values["100-read"]))
    steps = {step["id"]: step for step in reader.read()["steps"]}
    assert steps["responseCoordination"]["status"] == "held"
    assert steps["cybersecurity-initial"]["status"] == "submitted"
    value["notifications"][0]["serviceStatus"] = "Succeeded"
    (directory / "100-read.json").write_text(json.dumps(values["100-read"]))
    assert next(step for step in reader.read()["steps"]
                if step["id"] == "cybersecurity-initial")["status"] == "completed"
    value["syntheticEmailTransports"] = []
    (directory / "100-read.json").write_text(json.dumps(values["100-read"]))
    unlabelled = reader.read()
    assert not unlabelled["notifications"][0]["syntheticLabelVerified"]
    assert next(step for step in unlabelled["steps"]
                if step["id"] == "cybersecurity-initial")["status"] != "completed"
    values["request"]["actualHmiRequestsAuthorized"] = True
    (directory / "request.json").write_text(json.dumps(values["request"]))
    with pytest.raises(ValueError, match="explicitly synthetic"):
        reader.read()
    with pytest.raises(ValueError, match="directly inside"):
        HmiReceipts([tmp_path], root=tmp_path)


def test_hmi_progress_endpoint_is_authenticated_read_only_and_cannot_generate(tmp_path):
    cloud = Cloud()
    calls = []
    reader = SimpleNamespace(read=lambda: calls.append("read") or {"scenario": "hmi", "stage": "held"})
    client = create_app(Runs(cloud, tmp_path), "http://127.0.0.1:8766", hmi_receipts=reader).test_client()
    base = {"base_url": "http://127.0.0.1:8766"}
    html = client.get("/", **base).text
    token = re.search('id="harness-token" type="hidden" value="([^"]+)"', html)[1]
    headers = {"Origin": base["base_url"], "X-Harness-Token": token}
    assert "Repeated failed HMI logins" in html
    assert client.get("/api/hmi-run", **base).status_code == 403
    assert client.get("/api/hmi-run", headers=headers, **base).json["stage"] == "held"
    assert client.post("/api/hmi-run", headers=headers, **base).status_code == 405
    assert client.post("/api/run", json={"scenario": "hmi", "previousRunId": None},
                       headers=headers, **base).status_code == 400
    assert calls == ["read"] and not cloud.uploads and not cloud.assessments


def test_sentinel_preparation_endpoint_cannot_start_the_unimplemented_flow(tmp_path):
    cloud = Cloud()
    calls = []
    reader = SimpleNamespace(read=lambda: calls.append("read") or {
        "scenario": "sentinel", "status": "prepared-not-executed"})
    client = create_app(Runs(cloud, tmp_path), "http://127.0.0.1:8766",
                        sentinel_preparation=reader).test_client()
    base = {"base_url": "http://127.0.0.1:8766"}
    html = client.get("/", **base).text
    token = re.search('id="harness-token" type="hidden" value="([^"]+)"', html)[1]
    headers = {"Origin": base["base_url"], "X-Harness-Token": token}
    assert "Sentinel flow: synthetic fixture and Azure readiness (not executed)" in html
    assert client.get("/api/sentinel-preparation", **base).status_code == 403
    assert client.get("/api/sentinel-preparation", headers=headers, **base).json["status"] == "prepared-not-executed"
    assert client.post("/api/sentinel-preparation", headers=headers, **base).status_code == 405
    assert client.post("/api/run", json={"scenario": "sentinel", "previousRunId": None},
                       headers=headers, **base).status_code == 400
    assert calls == ["read"] and not cloud.uploads and not cloud.assessments
