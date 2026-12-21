from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from threading import Barrier, Lock
from types import SimpleNamespace
import uuid

import pytest

from target.evidence import UTILITY
from target.monitoring_state import WorkflowCapacity, WorkflowConflict, WorkflowUnavailable
from target.synthetic_data import PrivateSyntheticUploader, SyntheticData
from target.utility_admin import create_admin_app
from test_evidence import ACTOR, settings
from test_utility_configuration import configuration

NOW = datetime(2026, 12, 21, 12, tzinfo=timezone.utc)
CONFIG = {"endpoint": "https://dce-target-ya5d.westus3-1.ingest.monitor.azure.com",
          "ruleId": "dcr-" + "a" * 32, "configurationVersion": 3}


class Container:
    def __init__(self):
        self.document = None
        self.lock = Lock()
        self.version = 0
        self.lose_completion = False

    def operation(self, method, utility, body=None, etag=None):
        assert utility == UTILITY
        with self.lock:
            if method == "GET":
                if self.document is None:
                    raise KeyError()
                return deepcopy(self.document)
            if (method == "POST" and self.document is not None
                    or method == "PUT" and etag != self.document["_etag"]):
                raise WorkflowConflict("Stale journal")
            if self.lose_completion and body["runs"][-1]["status"] == "upload-accepted":
                raise WorkflowUnavailable("Connection lost after upload")
            self.version += 1
            self.document = {**deepcopy(body), "_etag": f'"{self.version}"'}
            return deepcopy(self.document)


def build(container=None):
    container = container or Container()
    policy = configuration(UTILITY)
    policy["assets"][0]["limits"].append({"tag": "ClResidual", "unit": "mg/L", "minimum": .2, "maximum": 3})
    configurations = SimpleNamespace(read_published=lambda utility, version: {
        "version": version, "contentSha256": "a" * 64, "configuration": deepcopy(policy)})
    uploads = []
    def upload(plan):
        assert container.document["runs"][-1]["status"] == "upload-outcome-unknown"
        uploads.append(deepcopy(plan))
    evidence = SimpleNamespace(_query=lambda query: [])
    service = SyntheticData(container, configurations, SimpleNamespace(upload=upload), evidence, 3,
                            clock=lambda: NOW)
    return service, container, uploads


def request(previous=None, scenario="normal"):
    return {"runId": str(uuid.uuid4()), "previousRunId": previous, "scenario": scenario, "confirmed": True}


@pytest.mark.parametrize("scenario,count", [("normal", 6), ("gap", 3), ("concern", 6)])
def test_durable_intent_and_exact_ingestion_readback_without_model_or_task(scenario, count):
    service, container, uploads = build()
    value = service.start(ACTOR, request(scenario=scenario))
    assert value["status"] == "upload-accepted" and "plan" not in value
    assert len(uploads) == 1 and len(uploads[0]["records"]) == count
    assert container.document["id"] == "synthetic-tests"
    assert service.read()["ingestion"] == {"expected": count, "queryable": 0, "complete": False}
    def rows(query):
        assert all(record["EventId"] in query for record in uploads[0]["records"])
        return [[r["EventId"], r["ObservedAt"], NOW.isoformat(), r["Source"], r["Kind"], r["Payload"], ""]
                for r in uploads[0]["records"]]
    service.evidence._query = rows
    result = service.read()
    assert result["ingestion"] == {"expected": count, "queryable": count, "complete": True}
    assert result["assessmentInvokedByGenerator"] is False
    assert len(uploads) == 1 and container.version == 2  # Reads cannot mutate or replay.
    corrupt = rows(" ".join(record["EventId"] for record in uploads[0]["records"]))
    corrupt[0][5] = '{"altered":true}'
    service.evidence._query = lambda query: corrupt
    with pytest.raises(WorkflowUnavailable, match="differs"):
        service.read()


def test_duplicate_stale_and_unconfirmed_submissions_never_upload():
    service, container, uploads = build()
    body = request()
    service.start(ACTOR, body)
    service.clock = lambda: NOW + timedelta(minutes=2)
    for rejected in (body, request(), {**request(body["runId"]), "confirmed": False},
                     {**request(body["runId"]), "endpoint": "attacker"},
                     {**request(body["runId"]), "scenario": "arbitrary"}):
        with pytest.raises((ValueError, WorkflowConflict)):
            service.start(ACTOR, rejected)
    assert len(uploads) == 1 and container.version == 2


def test_daily_cap_and_one_minute_spacing_count_durable_admissions():
    service, _, uploads = build()
    previous = service.start(ACTOR, request())["runId"]
    with pytest.raises(WorkflowCapacity):
        service.start(ACTOR, request(previous))
    for minute in range(1, 4):
        service.clock = lambda minute=minute: NOW + timedelta(minutes=minute)
        previous = service.start(ACTOR, request(previous))["runId"]
    service.clock = lambda: NOW + timedelta(hours=1)
    with pytest.raises(WorkflowCapacity):
        service.start(ACTOR, request(previous))
    assert len(uploads) == 4


@pytest.mark.parametrize("failure", ["upload", "completion"])
def test_restart_after_uncertain_upload_is_held_without_automatic_retry(failure):
    service, container, uploads = build()
    if failure == "upload":
        def fail(plan):
            uploads.append(plan)
            raise OSError("Uncertain transport")
        service.uploader.upload = fail
    else:
        container.lose_completion = True
    with pytest.raises(WorkflowUnavailable):
        service.start(ACTOR, request())
    restarted, _, replayed = build(container)
    with pytest.raises(WorkflowConflict, match="uncertain"):
        restarted.start(ACTOR, request(container.document["runs"][-1]["runId"]))
    assert len(uploads) == 1 and replayed == []
    assert restarted.read()["run"]["status"] == "upload-outcome-unknown"


def test_competing_instances_only_the_durable_cas_winner_uploads():
    container = Container()
    barrier = Barrier(2)
    original = container.operation
    def operation(method, *args, **kwargs):
        if method == "GET":
            barrier.wait(timeout=5)
        return original(method, *args, **kwargs)
    container.operation = operation
    first, _, uploads = build(container)
    second, _, uploads2 = build(container)
    def start(service):
        try:
            return service.start(ACTOR, request())["runId"]
        except WorkflowConflict:
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(start, (first, second)))
    assert len([result for result in results if result]) == 1
    assert len(uploads) + len(uploads2) == 1


@pytest.mark.parametrize("mutation", [
    {"endpoint": "https://example.test"}, {"endpoint": "http://dce-target-ya5d.westus3-1.ingest.monitor.azure.com"},
    {"endpoint": CONFIG["endpoint"] + "/path"}, {"ruleId": "arbitrary"},
    {"configurationVersion": True}, {"extra": "no"},
])
def test_ingestion_binding_rejects_unowned_or_unbounded_configuration(mutation):
    with pytest.raises(ValueError):
        PrivateSyntheticUploader({**CONFIG, **mutation}, None)


def test_ingestion_uses_one_pinned_private_connection_before_acquiring_token(monkeypatch):
    import target.synthetic_data as module
    events = []
    class Connection:
        def __init__(self, host, timeout):
            assert host == "dce-target-ya5d.westus3-1.ingest.monitor.azure.com"
        def connect(self): events.append("private-tls")
        def request(self, method, path, body, headers):
            assert method == "POST" and path.endswith("?api-version=2023-01-01")
            assert headers["Authorization"] == "Bearer scoped-token"
            assert json.loads(body) == [{"synthetic": True}]
            events.append("upload")
        def getresponse(self): return SimpleNamespace(status=204)
        def close(self): events.append("close")
    def token(scope):
        assert scope == "https://monitor.azure.com/.default"
        events.append("token")
        return SimpleNamespace(token="scoped-token")
    monkeypatch.setattr(module, "PrivateConnection", Connection)
    PrivateSyntheticUploader(CONFIG, SimpleNamespace(get_token=token)).upload({"records": [{"synthetic": True}]})
    assert events == ["private-tls", "token", "upload", "close"]


def test_private_connection_failure_never_acquires_token_or_uses_public_fallback(monkeypatch):
    import target.synthetic_data as module
    from target.evidence_query import SourceUnavailable
    events = []
    class Connection:
        def __init__(self, *args, **kwargs): pass
        def connect(self): raise SourceUnavailable("Public DNS answer")
        def close(self): events.append("closed")
    monkeypatch.setattr(module, "PrivateConnection", Connection)
    with pytest.raises(SourceUnavailable):
        PrivateSyntheticUploader(CONFIG, SimpleNamespace(
            get_token=lambda *args: pytest.fail("No token may be acquired"))).upload({"records": []})
    assert events == ["closed"]


def test_generator_api_requires_utility_permission_origin_and_explicit_json_confirmation(tmp_path):
    from target.utility_config import LocalConfigurationStore
    service, _, uploads = build()
    reader = SimpleNamespace(identity=lambda token, **kwargs: ACTOR if token == "valid" else None)
    grants = {ACTOR: {UTILITY: ["view", "test-generate"], "utility-other": ["view", "test-generate"]}}
    app = create_admin_app(settings(), LocalConfigurationStore(tmp_path / "admin.db"), grants,
                           reader=reader, synthetic_data=service)
    client = app.test_client()
    headers = {"Authorization": "Bearer valid", "Origin": settings().origin}
    path = f"/api/configuration/utilities/{UTILITY}/synthetic-data"
    def call(method, route=path, **kwargs):
        return client.open(route, method=method, base_url=settings().origin, **kwargs)
    assert call("GET").status_code == 403
    assert call("POST", headers={"Authorization": "Bearer valid"}, json=request()).status_code == 403
    assert call("POST", headers={**headers, "Origin": "https://attacker.test"}, json=request()).status_code == 403
    assert call("POST", route=path.replace(UTILITY, "utility-other"), headers=headers, json=request()).status_code == 403
    assert call("POST", route=path + "?endpoint=attacker", headers=headers, json=request()).status_code == 400
    assert call("POST", headers=headers, json={**request(), "confirmed": False}).status_code == 400
    assert uploads == []
    assert call("GET", headers=headers).json == {"utilityId": UTILITY, "run": None}
    assert call("POST", headers=headers, json=request()).status_code == 202
    assert call("GET", headers=headers).json["run"]["status"] == "upload-accepted"
    denied = create_admin_app(settings(), LocalConfigurationStore(tmp_path / "denied.db"),
                              {ACTOR: {UTILITY: ["view"]}}, reader=reader, synthetic_data=service).test_client()
    assert denied.get(path, base_url=settings().origin, headers=headers).status_code == 403
    assert len(uploads) == 1
    page = client.get("/", base_url=settings().origin).text
    assert "Generate test data" in page
    assert page.index("/static/synthetic_data.js") < page.index("/static/utility_admin.js")
    assert client.get("/admin-config", base_url=settings().origin).json["syntheticDataEnabled"] is True
    disabled = create_admin_app(settings(), LocalConfigurationStore(tmp_path / "off.db"),
                                grants, reader=reader).test_client()
    assert "Generate test data" not in disabled.get("/", base_url=settings().origin).text
    assert disabled.get(path, base_url=settings().origin, headers=headers).status_code == 403
