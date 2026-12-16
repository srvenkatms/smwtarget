from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import re
import uuid
import time
from types import SimpleNamespace

import pytest
from azure.core.pipeline.transport import HttpResponse, HttpTransport
from azure.monitor.ingestion import LogsIngestionClient

from target.collector import event
from target.evidence import normalize
from target.plant import step
from test_evidence import WORKSPACE
from test_utility_configuration import configuration
from tools.accelerator_test.scenarios import fixture, normal_operation, validate_records, UTILITY
from tools.accelerator_test.installed_probe import verify_evidence
from tools.accelerator_test.server import Runs, create_app
from tools.accelerator_test import server
from tools.accelerator_test.cloud import Cloud as AzureCloud, IsolationWindowOccupied, require_empty_window

NOW = datetime(2026, 12, 16, 18, tzinfo=timezone.utc)
RUN = "22222222-2222-4222-8222-222222222222"


def plan():
    return normal_operation(RUN, NOW, configuration(UTILITY))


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


@pytest.mark.parametrize("families", [("process",), ("health",), ("process", "health")])
def test_occupied_lookback_reports_latest_expiry_without_deleting_or_admitting_records(families):
    windows = {family: {"records": [], "truncated": False} for family in ("process", "health")}
    for index, family in enumerate(families):
        windows[family]["records"] = [{"observedAt": (NOW - timedelta(minutes=5 - index)).isoformat()}]
    original = deepcopy(windows)
    with pytest.raises(IsolationWindowOccupied) as caught:
        require_empty_window(windows, NOW, 15)
    details = caught.value.details
    expected = NOW + timedelta(minutes=10 + len(families) - 1, seconds=1)
    assert details["retryAfter"] == expected.isoformat()
    assert details["lookbackMinutes"] == 15
    assert {item["source"] for item in details["sources"]} == set(families)
    assert details["checkedAt"] == NOW.isoformat() and windows == original


def test_empty_window_is_admitted_but_truncated_window_has_no_promised_retry_time():
    empty = {"records": [], "truncated": False}
    require_empty_window({"process": empty, "health": empty}, NOW, 15)
    with pytest.raises(IsolationWindowOccupied) as caught:
        require_empty_window({"health": {"records": [], "truncated": True}}, NOW, 15)
    assert caught.value.details["retryAfter"] is None
    assert caught.value.details["sources"][0]["truncated"] is True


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


def test_readiness_block_is_terminal_not_an_assessment_failure_and_never_automatically_retried(tmp_path, monkeypatch):
    cloud = Cloud()
    cloud.inspect = lambda: require_empty_window(
        {"health": {"records": [{"observedAt": NOW.isoformat()}], "truncated": False}}, NOW, 15)
    runs = run_inline(tmp_path, cloud)
    result = runs.read()
    assert result["stage"] == "blocked-readiness" and result["passed"] is None
    assert "plan" not in result and "assessment" not in result and "error" not in result
    assert cloud.uploads == cloud.assessments == []
    restored = Runs(cloud, tmp_path, wait_seconds=0)
    assert restored.read() == result and not restored.read().get("interrupted")
    assert cloud.uploads == cloud.assessments == []
    cloud.inspect = lambda: {"configurationVersion": 2, "policy": configuration(UTILITY)}
    monkeypatch.setattr(server.threading, "Thread", lambda target, daemon: SimpleNamespace(start=target))
    restored.start(RUN)
    assert restored.read()["runId"] != RUN and restored.read()["stage"] == "completed"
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


@pytest.mark.parametrize("damage", ["unexpected-process", "missing-health", "wrong-health-id", "stale-health",
                                   "source-error", "truncation", "extra-iq-gap"])
def test_gap_test_cannot_pass_for_a_different_or_unverified_evidence_failure(damage):
    request, joined, package = gap_context()
    if damage == "unexpected-process":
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
    else:
        package["gaps"].append({"source": "health", "code": "collection-error-in-window"})
    with pytest.raises(RuntimeError):
        verify_evidence(request, joined, package)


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
