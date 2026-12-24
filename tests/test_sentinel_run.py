from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from types import SimpleNamespace

import pytest

from test_utility_configuration import configuration
from target.evidence import normalize
from target.utility_config import encoded
from tools.accelerator_test import sentinel_run as run
from tools.accelerator_test.scenarios import sentinel_failed_logins_with_plant, UTILITY
from tools.accelerator_test.server import Runs, create_app

NOW = datetime(2026, 12, 18, 2, tzinfo=timezone.utc)
RUN = "22222222-2222-4222-8222-222222222222"
CASE = "2eb89109-2d72-4aeb-a751-7929fb245e7b"
ALERT = "736c379d-d48d-b497-df2a-d7bd9e5bf19e"
WORKSPACE = "cd517900-4f94-4115-b407-70638447aebe"


def monitoring_fixture(outcome="no-concern"):
    from target.sentinel_monitoring import monitoring_decision

    configuration = {"configurationVersion": 3, "configurationSha256": "c" * 64}
    reference = {
        "schemaVersion": "1", "utilityId": UTILITY,
        "incidentResourceId": run.SENTINEL_RESOURCE_ID + "/incidents/" + CASE,
        "packetBlob": f"sentinel-iq/packets/{CASE}/{'a' * 64}.json", "packetSha256": "b" * 64,
        **configuration, "createdAt": NOW.isoformat(),
    }
    intake = {"caseId": CASE, "workerReceipt": {key: reference[key] for key in ("packetBlob", "packetSha256")}}
    task = {
        "id": RUN, "configurationVersion": 3, "sentinelTrigger": reference,
        "status": "completed", "assessmentStatus": outcome, "assessment": None,
        "decision": monitoring_decision(outcome, reference=reference),
    }
    return configuration, intake, task


@pytest.mark.parametrize("outcome", ["no-concern", "insufficient-evidence", "potential-concern"])
def test_monitoring_completion_requires_the_same_packet_and_keeps_security_separate(outcome):
    configuration, intake, task = monitoring_fixture(outcome)
    observed = run.monitoring_progress([task], intake, configuration)
    assert observed["status"] == "completed" and observed["readOnly"]
    assert observed["task"]["decision"]["security"] == "reported-concern"
    assert observed["task"]["decision"]["operational"] == outcome
    assert observed["modelCalls"] is None
    task["sentinelTrigger"]["packetSha256"] = "d" * 64
    assert observed["task"]["sentinelTrigger"]["packetSha256"] == "b" * 64
    assert run.monitoring_progress([task], intake, configuration)["task"] is None


def test_ambiguous_or_unbound_monitoring_decision_cannot_complete_the_flow():
    configuration, intake, task = monitoring_fixture()
    with pytest.raises(ValueError, match="Multiple Monitoring"):
        run.monitoring_progress([task, deepcopy(task)], intake, configuration)
    task["decision"]["securityFinding"]["packetSha256"] = "d" * 64
    with pytest.raises(ValueError, match="exact native finding"):
        run.monitoring_progress([task], intake, configuration)


@pytest.mark.parametrize("failure", [None, "disabled", "uncertain-upload"])
def test_explicit_connected_generation_uses_native_runner_once_and_only_observes_monitoring(
        tmp_path, monkeypatch, failure):
    monkeypatch.setattr(run, "ROOT", tmp_path)
    (tmp_path / ".local").mkdir()
    integration = tmp_path / ".local" / "integration"
    integration.mkdir()
    publication = integration / "publication.json"
    publication.write_text("{}", encoding="utf-8")
    configuration, intake, task = monitoring_fixture()
    monkeypatch.setattr(run.lifecycle, "load", lambda _: {
        "settings": {"workerSettings": {"worker": configuration}}})
    monkeypatch.setattr(run, "ScopedAzureRead", lambda _: object())
    monkeypatch.setattr("tools.accelerator_test.server.threading.Thread",
                        lambda target, daemon: SimpleNamespace(start=target))
    binding = {
        **configuration, "approvedContext": True, "policy": {"monitoring": {"enabled": True}},
        "assessmentInterface": "microsoft-decision-v1", "modelDeployment": "decision",
        "policySha256": "e" * 64,
        "sentinelMonitoring": {"readOnly": True, "configuredEnabled": failure != "disabled",
                               "scheduledEnabled": False, "sourceConfigured": True,
                               "assessmentDays": {}, "tasks": [task]},
    }
    calls = []

    def native(cloud, azure, directory, journal, path, *, keep_current_telemetry, on_context):
        calls.append("native")
        assert keep_current_telemetry and path == publication
        assert journal.value["runId"] == runs.read()["runId"]
        if failure == "uncertain-upload":
            journal.step("ingestion", "running")
            raise TimeoutError("Upload outcome uncertain")
        for key, _ in run.STEPS:
            journal.step(key, "passed")
        journal.save(status="intake-passed", intakeVerified=True, caseIndexVerified=True,
                     contextVerification={"matchedRecords": 67}, **intake)
        on_context(journal.value)

    def inspect():
        calls.append("preflight")
        return deepcopy(binding)

    def probe(operation):
        calls.append(operation)
        assert operation == "inspect", "Never invoke the Monitoring assessor or workflow from this runner"
        return deepcopy(binding)

    monkeypatch.setattr(run, "execute", native)
    cloud = SimpleNamespace(inspect=inspect, probe=probe)
    runs = Runs(cloud, tmp_path / "receipts", sentinel_test=run.SentinelTest(integration, publication))
    runs.start(scenario="sentinel")
    result = runs.read()
    if failure:
        assert result["stage"] == result["status"] == "failed" and not result["passed"]
        assert calls == (["preflight"] if failure == "disabled" else ["preflight", "native"])
        assert result.get("monitoringVerified") is not True
    else:
        assert result["stage"] == "monitoring-passed" and result["monitoringVerified"]
        assert result["mode"] == "actual-azure-monitoring" and result["modelCalls"] is None
        assert len(result["steps"]) == 6 and all(step["status"] == "passed" for step in result["steps"])
        assert calls == ["preflight", "native", "inspect"]
        assert Runs(cloud, runs.directory).read() == result
    assert (runs.directory / (result["runId"] + ".json")).is_file()
    with pytest.raises(ValueError, match="current run changed"):
        runs.start(scenario="sentinel")


def test_sentinel_api_is_write_capable_only_when_explicitly_armed(tmp_path, monkeypatch):
    monkeypatch.setattr("tools.accelerator_test.server.threading.Thread",
                        lambda target, daemon: SimpleNamespace(start=lambda: None))
    calls = []
    runner = SimpleNamespace(execute=lambda *args: calls.append(args))
    runs = Runs(SimpleNamespace(), tmp_path, sentinel_test=runner)
    client = create_app(runs, "http://127.0.0.1:8766").test_client()
    base = {"base_url": "http://127.0.0.1:8766"}
    page = client.get("/", **base).get_data(as_text=True)
    token = re.search(r'id="harness-token"[^>]*value="([^"]+)"', page).group(1)
    assert 'id="sentinel-generation-enabled" type="hidden" value="true"' in page
    body = {"scenario": "sentinel", "previousRunId": None}
    headers = {"X-Harness-Token": token, "Origin": base["base_url"]}
    assert client.post("/api/run", json=body, **base).status_code == 403
    assert client.post("/api/run", json=body, headers=headers, **base).status_code == 202
    assert client.post("/api/run", json=body, headers=headers, **base).status_code == 409
    assert not calls


def saved_packet():
    plan = sentinel_failed_logins_with_plant(RUN, NOW, configuration(UTILITY))
    evidence = {"process": [], "audit": [], "health": []}
    for row in plan["records"]:
        evidence[{"process": "process", "hmi-audit": "audit", "hmi-health": "health"}[row["Kind"]]].append(
            normalize([row["EventId"], row["ObservedAt"], (NOW + timedelta(minutes=6)).isoformat(),
                       row["Source"], row["Kind"], row["Payload"], ""],
                      WORKSPACE, NOW + timedelta(minutes=7)))
    packet = {
        "utilityId": UTILITY, "caseId": CASE, "source": "sentinel-automation",
        "nativeFindings": {"incident": {"ruleId": run.RULE_RESOURCE_ID,
                                       "resourceId": run.SENTINEL_RESOURCE_ID + "/incidents/" + CASE},
                           "alerts": [{"properties": {"systemAlertId": ALERT}}],
                           "entities": []},
        "utilityIQ": {"sourceErrors": [], "context": {"approvalVerified": True},
                      "evidence": evidence, "status": "available", "gaps": []},
    }
    receipt = {"utilityId": UTILITY, "caseId": CASE, "status": "iq-evidence-saved",
               "modelInvoked": False, "requiresHumanReview": True,
               "packetSha256": hashlib.sha256(encoded(packet).encode()).hexdigest()}
    alert_evidence = {
        "table": "SecurityAlert", "workspaceResourceId": run.lifecycle.WORKSPACE, "workspaceId": WORKSPACE,
        "incidentResourceId": packet["nativeFindings"]["incident"]["resourceId"],
        "records": [{"systemAlertId": ALERT, "extendedProperties": {
            "Custom Details": json.dumps({"ReportedAddress": ["synthetic-test-" + RUN], "FailedAttempts": ["5"]}),
            "Analytic Rule Ids": json.dumps([run.RULE_RESOURCE_ID.rsplit("/", 1)[-1]])}}],
    }
    return plan, packet, receipt, alert_evidence


def test_actual_packet_requires_native_run_correlation_and_all_plant_audit_health_records():
    plan, packet, receipt, alert_evidence = saved_packet()
    result = run.verify_packet(plan, packet, receipt, alert_evidence)
    assert (result["matchedRecords"], result["plantRecords"], result["auditRecords"], result["healthRecords"]) == (67, 31, 5, 31)
    packet["utilityIQ"]["evidence"]["process"].pop()
    receipt["packetSha256"] = hashlib.sha256(encoded(packet).encode()).hexdigest()
    with pytest.raises(ValueError, match="66 of 67"):
        run.verify_packet(plan, packet, receipt, alert_evidence)


def test_uncorrelated_native_detection_or_changed_plant_payload_cannot_pass():
    for change in ("native", "plant"):
        plan, packet, receipt, alert_evidence = saved_packet()
        if change == "native":
            packet["nativeFindings"]["alerts"] = [{"properties": {"systemAlertId": RUN}}]
        else:
            packet["utilityIQ"]["evidence"]["process"][0]["payload"]["ClResidual"] = 0.1
        receipt["packetSha256"] = hashlib.sha256(encoded(packet).encode()).hexdigest()
        with pytest.raises(ValueError):
            run.verify_packet(plan, packet, receipt, alert_evidence)


@pytest.mark.parametrize("change", ["marker", "query-only-marker", "rule", "incident", "workspace", "duplicate"])
def test_native_correlation_requires_exact_linked_alert_custom_details_not_serialized_substrings(change):
    plan, packet, receipt, evidence = saved_packet()
    properties = evidence["records"][0]["extendedProperties"]
    if change in ("marker", "query-only-marker"):
        properties["Custom Details"] = json.dumps({"ReportedAddress": ["unrelated"]})
        if change == "query-only-marker":
            properties["Query"] = "synthetic-test-" + RUN
    elif change == "rule":
        properties["Analytic Rule Ids"] = json.dumps([RUN])
    elif change == "incident":
        evidence["incidentResourceId"] += "-unrelated"
    elif change == "workspace":
        evidence["workspaceResourceId"] += "-unrelated"
    else:
        evidence["records"].append(deepcopy(evidence["records"][0]))
    with pytest.raises(ValueError):
        run.verify_packet(plan, packet, receipt, evidence)


def test_native_alert_query_reads_only_the_authoritative_incident_alert_ids(monkeypatch):
    _, packet, _, expected = saved_packet()
    table = {"name": "PrimaryResult",
             "columns": [{"name": "SystemAlertId"}, {"name": "ExtendedProperties"}],
             "rows": [[ALERT, json.dumps(expected["records"][0]["extendedProperties"])]]}
    calls = []

    class Connection:
        def __init__(self, host, **kwargs):
            assert host == run.MONITOR_HOST
        def connect(self):
            calls.append("private-connected")
        def request(self, method, path, *, body, headers):
            assert calls == ["private-connected", "token"]
            assert path == f"/v1/workspaces/{WORKSPACE}/query"
            query = json.loads(body)["query"]
            assert f'SystemAlertId in ("{ALERT}")' in query and RUN not in query
        def getresponse(self):
            return SimpleNamespace(status=200, read=lambda _: json.dumps({"tables": [table]}).encode())
        def close(self):
            calls.append("closed")

    def token(scope):
        assert scope == run.MONITOR_SCOPE
        calls.append("token")
        return SimpleNamespace(token="not-a-secret")

    monkeypatch.setattr(run, "PrivateConnection", Connection)
    cloud = SimpleNamespace(workspace=WORKSPACE, get_token=token)
    assert run.native_alert_evidence(cloud, packet["nativeFindings"]) == expected
    table["rows"].append(table["rows"][0])
    calls.clear()
    with pytest.raises(ValueError, match="Unique exact"):
        run.native_alert_evidence(cloud, packet["nativeFindings"])


def test_connectivity_only_resume_is_explicit_and_never_replays_upload_intent(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "ROOT", tmp_path)
    (tmp_path / ".local").mkdir()
    folder = tmp_path / ".local" / "actual-sentinel"
    journal = run.Journal(folder)
    journal.save(status="blocked-private-connectivity", error={"message": "VPN required"})
    assert run.SentinelExecution(folder / "execution.json").read()["readOnly"]
    with pytest.raises(ValueError, match="never replay"):
        run.Journal(folder)
    resumed = run.Journal(folder, resume_preflight=True)
    assert resumed.value["runId"] == journal.value["runId"] and resumed.value["status"] == "preflight"
    resumed.save(status="blocked-private-connectivity", plan={"records": []})
    with pytest.raises(ValueError, match="Only a pre-upload"):
        run.Journal(folder, resume_preflight=True)


def test_native_intake_ui_cannot_promote_incomplete_receipts_or_generate_sentinel_data(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "ROOT", tmp_path)
    (tmp_path / ".local").mkdir()
    journal = run.Journal(tmp_path / ".local" / "actual-sentinel")
    reader = run.SentinelExecution(journal.directory / "execution.json")
    app = create_app(SimpleNamespace(cloud=SimpleNamespace(), read=lambda: None), "http://127.0.0.1:8766",
                     sentinel_execution=reader)
    client = app.test_client()
    page = client.get("/", base_url="http://127.0.0.1:8766").get_data(as_text=True)
    token = re.search(r'id="harness-token"[^>]*value="([^"]+)"', page).group(1)
    assert client.get("/api/sentinel-execution", base_url="http://127.0.0.1:8766").status_code == 403
    result = client.get("/api/sentinel-execution", base_url="http://127.0.0.1:8766",
                        headers={"X-Harness-Token": token})
    assert result.status_code == 200 and result.json["mode"] == "actual-azure-intake"
    blocked = client.post("/api/run", json={"scenario": "sentinel", "previousRunId": None},
                          base_url="http://127.0.0.1:8766",
                          headers={"X-Harness-Token": token, "Origin": "http://127.0.0.1:8766"})
    assert blocked.status_code == 400
    journal.save(status="intake-passed", intakeVerified=True, caseIndexVerified=True,
                 contextVerification={"matchedRecords": 67})
    with pytest.raises(ValueError, match="incomplete native/data"):
        reader.read()


@pytest.mark.parametrize("failure", [None, "run", "execution", "incident", "message", "failed-job"])
def test_actual_job_and_queue_proof_must_correlate_with_the_native_playbook(monkeypatch, failure):
    execution = "job-swutgt-sentinel-dispatch-abc1234"
    submission = {"dispatchExecutionName": execution, "playbookRunId": "085852323183479123"}
    receipt = {
        "status": "queue-accepted", "messageId": "4daa3f0b-bded-412c-a147-858c2acb402e",
        "playbookRunId": submission["playbookRunId"], "dispatchExecutionName": execution,
        "incidentResourceId": run.SENTINEL_RESOURCE_ID + "/incidents/" + CASE,
    }
    if failure in ("run", "execution", "incident", "message"):
        receipt[{"run": "playbookRunId", "execution": "dispatchExecutionName",
                 "incident": "incidentResourceId", "message": "messageId"}[failure]] = "unrelated"
    monkeypatch.setattr(run.lifecycle, "blob_request", lambda *_: (200, json.dumps(receipt).encode()))
    class Azure:
        def get(self, identifier, version):
            assert identifier == run.lifecycle.DISPATCH + "/executions/" + execution
            return {"properties": {"status": "Failed" if failure == "failed-job" else "Succeeded"}}
    if failure:
        with pytest.raises(ValueError):
            run.delivery_proof(Azure(), {"storageAccount": "retained"}, CASE, submission["playbookRunId"], submission)
    else:
        proof = run.delivery_proof(Azure(), {"storageAccount": "retained"}, CASE, submission["playbookRunId"], submission)
        assert proof["queueDelivery"] == receipt and proof["execution"]["properties"]["status"] == "Succeeded"


def current_telemetry_journal(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "ROOT", tmp_path)
    (tmp_path / ".local").mkdir()
    journal = run.Journal(tmp_path / ".local" / "fresh-sentinel")
    journal.save(currentTelemetry={"enabled": True, "batches": []})
    return journal


def test_current_telemetry_is_opt_in_separate_real_clock_bounded_and_not_historical_replay(tmp_path, monkeypatch):
    journal = current_telemetry_journal(tmp_path, monkeypatch)
    plan, _, _, _ = saved_packet()
    original = deepcopy(plan)
    history_end = NOW + timedelta(minutes=5)
    uploads = []
    cloud = SimpleNamespace(upload=lambda current: uploads.append(deepcopy(current)))
    journal.save(currentTelemetry={"enabled": False, "batches": []})
    run.upload_current_telemetry(cloud, journal, plan, configuration(UTILITY), history_end + timedelta(seconds=30))
    assert not uploads
    journal.save(currentTelemetry={"enabled": True, "batches": []})
    for offset in (0, 29, 30, 149, 150):
        run.upload_current_telemetry(cloud, journal, plan, configuration(UTILITY), history_end + timedelta(seconds=offset))
    assert len(uploads) == 2 and plan == original
    assert len({row["EventId"] for current in uploads for row in current["records"]}) == 12
    assert len(journal.value["uploadedEventIds"]) == 0
    for index, current in enumerate(uploads):
        assert json.loads(
            (journal.directory / f"current-telemetry-{index}-submission.json").read_text())["plan"] == current
        assert all(row["Simulation"] is True and datetime.fromisoformat(row["ObservedAt"]) > history_end
                   for row in current["records"])
        assert {row["Kind"] for row in current["records"]} == {"process", "hmi-health"}
    for index in range(2, 13):
        run.upload_current_telemetry(cloud, journal, plan, configuration(UTILITY),
                                     history_end + timedelta(seconds=30 + 120 * index))
    assert len(uploads) == 13
    with pytest.raises(ValueError, match="Bounded current"):
        run.upload_current_telemetry(cloud, journal, plan, configuration(UTILITY),
                                     history_end + timedelta(seconds=30 + 120 * 13))
    assert len(uploads) == 13


def test_uncertain_current_telemetry_upload_retains_intent_and_cannot_replay(tmp_path, monkeypatch):
    journal = current_telemetry_journal(tmp_path, monkeypatch)
    plan, _, _, _ = saved_packet()
    calls = []
    def upload(current):
        calls.append(current)
        raise TimeoutError("uncertain submission")
    cloud = SimpleNamespace(upload=upload)
    instant = NOW + timedelta(minutes=6)
    with pytest.raises(TimeoutError, match="uncertain"):
        run.upload_current_telemetry(cloud, journal, plan, configuration(UTILITY), instant)
    assert len(calls) == 1 and not journal.value["currentTelemetry"]["batches"]
    with pytest.raises(FileExistsError):
        run.upload_current_telemetry(cloud, journal, plan, configuration(UTILITY), instant)
    assert len(calls) == 1
