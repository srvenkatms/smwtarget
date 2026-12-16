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
from tools.accelerator_test.scenarios import normal_operation, validate_records, UTILITY
from tools.accelerator_test.server import Runs, create_app
from tools.accelerator_test.cloud import Cloud as AzureCloud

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
        return {"expected": 6, "queryable": 6 if self.ingest else 0, "complete": self.ingest}

    def assess(self, value):
        self.assessments.append(value)
        return {"passed": self.passed, "result": {"outcome": "no-concern" if self.passed else "insufficient-evidence"}}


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


@pytest.mark.parametrize("failure", ["upload", "timeout", "wrong-outcome"])
def test_failed_or_uncertain_run_never_reuploads_or_claims_pass(tmp_path, failure):
    cloud = Cloud(ingest=failure != "timeout", fail_upload=failure == "upload", passed=failure != "wrong-outcome")
    runs = run_inline(tmp_path, cloud)
    assert not runs.read()["passed"]
    assert len(cloud.uploads) == 1
    assert len(cloud.assessments) == (1 if failure == "wrong-outcome" else 0)
    with pytest.raises(ValueError, match="already owns"):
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
    assert client.post("/api/run", json={"scenario": "normal"}, headers=headers, **base).status_code == 409
    assert client.get("/api/run", headers=headers, **base).json == original
    assert not cloud.uploads and not cloud.assessments
