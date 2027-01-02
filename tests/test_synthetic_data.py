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
from test_evidence_api import portal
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
    absent = service.read()
    assert absent["ingestion"] == {"expected": count, "queryable": 0, "complete": False}
    assert absent["eventIds"] == []
    def rows(query):
        assert all(record["EventId"] in query for record in uploads[0]["records"])
        return [[r["EventId"], r["ObservedAt"], NOW.isoformat(), r["Source"], r["Kind"], r["Payload"], ""]
                for r in uploads[0]["records"]]
    service.evidence._query = rows
    result = service.read()
    assert result["ingestion"] == {"expected": count, "queryable": count, "complete": True}
    assert result["eventIds"] == sorted(r["EventId"] for r in uploads[0]["records"])
    service.evidence._query = lambda query: rows(query)[:1]
    partial = service.read()
    assert partial["eventIds"] == [uploads[0]["records"][0]["EventId"]]
    assert partial["ingestion"] == {"expected": count, "queryable": 1, "complete": False}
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
    assert call("GET", headers=headers).json == {"utilityId": UTILITY, "run": None, "runs": [], "latestRunId": None}
    assert call("POST", headers=headers, json=request()).status_code == 202
    assert call("GET", headers=headers).json["run"]["status"] == "upload-accepted"
    denied = create_admin_app(settings(), LocalConfigurationStore(tmp_path / "denied.db"),
                              {ACTOR: {UTILITY: ["view"]}}, reader=reader, synthetic_data=service).test_client()
    assert denied.get(path, base_url=settings().origin, headers=headers).status_code == 200
    assert denied.post(path, base_url=settings().origin, headers=headers, json=request()).status_code == 403
    assert len(uploads) == 1
    page = client.get("/", base_url=settings().origin).text
    assert "Azure test data" not in page and 'id="synthetic-data"' not in page
    assert "/static/synthetic_data.js" not in page
    simulation = client.get("/simulation", base_url=settings().origin).text
    assert "Generate utility test data" in simulation and "/static/simulation_data.js" in simulation
    assert 'aria-describedby="utility-generate-reason"' in simulation
    assert 'id="utility-receipt"' in simulation and "Browser-only simulation" in simulation
    technical = simulation.split('<details id="utility-technical">', 1)[1].split("</details>", 1)[0]
    assert '<pre id="utility-result">' in technical and "4 runs/day" in technical
    assert "Ingestion cannot be cancelled or recalled." in simulation.split('<details id="utility-technical">', 1)[0]
    assert "including consumption by already-enabled downstream policies." in simulation
    assert client.get("/admin-config", base_url=settings().origin).json["syntheticDataEnabled"] is True
    disabled = create_admin_app(settings(), LocalConfigurationStore(tmp_path / "off.db"),
                                grants, reader=reader).test_client()
    assert "Generate test data" not in disabled.get("/", base_url=settings().origin).text
    assert disabled.get(path, base_url=settings().origin, headers=headers).status_code == 403


def test_selected_run_never_substitutes_latest_and_paused_downstream_is_explicit():
    service, _, uploads = build()
    service.downstream = lambda: {"monitoringEnabled": False, "notificationsEnabled": False}
    first = service.start(ACTOR, request(scenario="gap"))
    service.clock = lambda: NOW + timedelta(minutes=2)
    second = service.start(ACTOR, request(first["runId"], scenario="concern"))
    result = service.read(first["runId"])
    assert result["run"]["scenario"] == "gap" and result["latestRunId"] == second["runId"]
    assert result["ingestion"]["expected"] == 3 and result["assessment"]["status"] == "blocked"
    assert result["notifications"]["status"] == "blocked"
    assert result["dashboard"]["status"] == "not-evaluated"
    assert len(result["runs"]) == 2 and len(uploads) == 2
    with pytest.raises(KeyError):
        service.read(str(uuid.uuid4()))
    with pytest.raises(ValueError):
        service.read("not-a-run")
    service.downstream = lambda: {"monitoringEnabled": True, "notificationsEnabled": True}
    assert service.read()["assessment"]["status"] == "not-evaluated"
    assert service.read()["notifications"]["status"] == "not-evaluated"


def test_shared_session_csrf_and_scoped_role_and_utility_are_independent(tmp_path):
    import jwt
    from werkzeug.middleware.dispatcher import DispatcherMiddleware
    from target.evidence_api import create_app
    from target.utility_config import LocalConfigurationStore
    from target.workspace_session import WorkspaceSession
    from test_workspace_session import Identity, Store, sign_in

    service, _, uploads = build()
    permissions = {ACTOR: {UTILITY: ["view", "test-generate"]}}
    def identity(token, **kwargs):
        assert kwargs == {"scope": "Configuration.Manage", "role": "Configuration.Administrator"}
        if token != "fixture-server-held-token":
            raise jwt.InvalidTokenError()
        return ACTOR
    admin = create_admin_app(settings(), LocalConfigurationStore(tmp_path / "session.db"), permissions,
                             reader=SimpleNamespace(identity=identity), synthetic_data=service,
                             base_path="/administration")
    root = create_app(settings(), None)
    root.wsgi_app = DispatcherMiddleware(root.wsgi_app, {"/administration": admin.wsgi_app})
    WorkspaceSession(settings(), Store(), "fixture-secret", clock=lambda: 1000,
                     client_factory=Identity).install(root)
    client = root.test_client()
    sign_in(SimpleNamespace(client=client), "/administration/simulation")
    path = f"/administration/api/configuration/utilities/{UTILITY}/synthetic-data"
    assert client.get(path, base_url=settings().origin).status_code == 200
    csrf = client.get("/auth/session", base_url=settings().origin).json["csrfToken"]
    for headers in ({}, {"Origin": settings().origin},
                    {"Origin": settings().origin, "X-WaterGuard-CSRF": "bad"},
                    {"Origin": "https://foreign.test", "X-WaterGuard-CSRF": csrf}):
        assert client.post(path, base_url=settings().origin, json=request(), headers=headers).status_code == 403
    headers = {"Origin": settings().origin, "X-WaterGuard-CSRF": csrf}
    assert client.post(path.replace(UTILITY, "utility-other"), base_url=settings().origin,
                       json=request(), headers=headers).status_code == 403
    body = request()
    assert client.post(path, base_url=settings().origin, json=body, headers=headers).status_code == 202
    assert client.post(path, base_url=settings().origin, json=body, headers=headers).status_code == 409
    assert client.get(path + "?runId=" + body["runId"], base_url=settings().origin).json["run"]["runId"] == body["runId"]
    assert client.get(path + "?runId=" + str(uuid.uuid4()), base_url=settings().origin).status_code == 404
    assert client.get(path + "?runId=" + body["runId"] + "&runId=" + body["runId"],
                      base_url=settings().origin).status_code == 400
    assert len(uploads) == 1
    rejected = root.test_client().get(path, base_url=settings().origin,
                                     headers={"Authorization": "Bearer evidence-reader-only"})
    assert rejected.status_code == 401


@pytest.mark.parametrize("scenario,count,outcome,concerns", [
    ("normal", 6, "no-concern", 0), ("gap", 3, "insufficient-evidence", 0),
    ("concern", 6, "potential-concern", 1),
])
def test_generated_contract_reaches_portal_and_real_persisted_signals_without_reader_execution(
        monkeypatch, scenario, count, outcome, concerns):
    """Local source transport and assessor doubles; actual normalizer/context/store/read models."""
    from target.evidence_api import create_app
    from target.evidence_query import MonitorEvidence
    from target.monitoring_runtime import MonitoringRuntime, RuntimeContext
    from target.monitoring_state import CosmosWorkflowStore
    from target.monitoring_workflow import APPROVED_RECIPIENT, MonitoringWorkflow
    from test_monitoring_context import NOW as now, sources
    from test_monitoring_contract import result
    from test_monitoring_runtime import configuration as runtime_configuration
    from test_monitoring_workflow import MemoryContainer
    from test_evidence import WORKSPACE
    from test_utility_configuration import APPROVER

    context, configurations, policy, control, _ = sources(monitoring=True)
    policy["monitoring"]["enabled"] = True
    policy["notifications"]["recipients"] = [APPROVED_RECIPIENT]
    policy["assets"][0]["limits"].append({"tag": "ClResidual", "unit": "mg/L", "minimum": .2, "maximum": 3})
    configurations.change(UTILITY, ACTOR, "save", 3, policy)
    configurations.change(UTILITY, APPROVER, "approve", 4)
    configurations.change(UTILITY, ACTOR, "publish", 5)
    uploads = []
    evidence = MonitorEvidence(WORKSPACE, None)
    def query(statement):
        rows = [[r["EventId"], r["ObservedAt"], now.isoformat(), r["Source"], r["Kind"], r["Payload"], ""]
                for plan in uploads for r in plan["records"]]
        if '| where Source == "plant" and Kind == "process"' in statement:
            return [row for row in rows if row[4] == "process"]
        return rows
    monkeypatch.setattr(evidence, "_query", query)
    monkeypatch.setattr("target.evidence_query.datetime", SimpleNamespace(now=lambda tz: now))
    context.evidence = evidence
    generator = SyntheticData(Container(), configurations, SimpleNamespace(upload=uploads.append), evidence, 2,
                              clock=lambda: now, downstream=lambda: {
                                  "monitoringEnabled": False, "notificationsEnabled": False})
    entry = generator.start(ACTOR, request(scenario=scenario))
    run_id = entry["runId"]
    assert generator.read(run_id)["ingestion"]["complete"] is True
    snapshot = evidence.synthetic_snapshot(run_id, 60)
    assert len(snapshot["records"]) == count
    assert all(record["payload"]["SyntheticRunId"] == run_id for record in snapshot["records"])
    assert all(record["payload"]["SyntheticScenario"] == scenario for record in snapshot["records"])
    assert snapshot["process"] is None if scenario == "gap" else snapshot["process"]["payload"]["ClResidual"] > 0

    calls = []
    def evaluate(joined):
        calls.append(deepcopy(joined))
        value = result(joined["evaluation"], policy, outcome)
        if scenario == "concern":
            value["evidenceIds"] = [item["id"] for item in joined["evaluation"]["observations"]
                                    if item["tag"] == "ClResidual"]
        return value
    state = CosmosWorkflowStore(MemoryContainer(), [UTILITY])
    workflow = MonitoringWorkflow(state, RuntimeContext(context, APPROVED_RECIPIENT),
                                  SimpleNamespace(evaluate=evaluate), utility=UTILITY,
                                  configuration_version=2, recipient=APPROVED_RECIPIENT, clock=lambda: now)
    runtime = MonitoringRuntime(runtime_configuration(configurationVersion=2),
                                "https://cosmos-target-fixture.documents.azure.com", None,
                                context, clock=lambda: now)
    runtime.workflow = workflow
    app = create_app(settings(), evidence, reader=SimpleNamespace(authorize=lambda token: [UTILITY]),
                     monitoring_runtime=runtime)
    client = app.test_client()
    paths = [f"/api/utilities/{UTILITY}/{kind}?windowMinutes=60&runId={run_id}"
             for kind in ("evidence", "signals")]
    headers = {"Authorization": "Bearer fixture"}
    for path in paths:
        assert client.get(path, base_url=settings().origin, headers=headers).status_code == 200
    assert calls == [] and state.read(UTILITY)["tasks"] == {}  # Readers cannot start evaluation.
    before = client.get(paths[1], base_url=settings().origin, headers=headers).json
    assert before["runAssessment"]["status"] == "not-evaluated"
    assert generator.read(run_id)["assessment"]["status"] == "blocked"
    # Explicit local-only worker exercise, never reached from either reader or generator.
    assert workflow.tick()["status"] == outcome
    persisted = state.read(UTILITY)
    after = client.get(paths[1], base_url=settings().origin, headers=headers).json
    assert len(after["concerns"]) == concerns
    assert after["worker"]["enabled"] is False
    assert state.read(UTILITY) == persisted
    assert len(calls) == (0 if scenario == "gap" else 1)
    if concerns:
        assert after["runAssessment"]["status"] == "persisted-concern"
        assert after["concerns"][0]["evidence"][0]["provenance"]["recordId"] in {
            r["EventId"] for r in uploads[0]["records"] if r["Kind"] == "process"}
        assert after["concerns"][0]["notificationStatus"] == "not-configured"
    assert len(uploads) == 1


def test_selected_portal_snapshot_rejects_foreign_run_rows_and_backend_failure(monkeypatch, portal):
    from target.evidence_api import create_app
    from target.evidence_query import MonitorEvidence, SourceUnavailable
    from test_evidence import WORKSPACE
    service, _, uploads = build()
    entry = service.start(ACTOR, request())
    evidence = MonitorEvidence(WORKSPACE, None)
    monkeypatch.setattr("target.evidence_query.datetime", SimpleNamespace(now=lambda tz: NOW))
    row = uploads[0]["records"][0]
    values = [row["EventId"], row["ObservedAt"], NOW.isoformat(), row["Source"], row["Kind"], row["Payload"], ""]
    evidence._query = lambda query: [values]
    assert evidence.synthetic_snapshot(entry["runId"], 60)["records"]
    payload = json.loads(values[5])
    payload["SyntheticRunId"] = str(uuid.uuid4())
    values[5] = json.dumps(payload)
    with pytest.raises(SourceUnavailable):
        evidence.synthetic_snapshot(entry["runId"], 60)
    client = create_app(settings(), evidence, reader=SimpleNamespace(authorize=lambda token: [UTILITY])).test_client()
    path = f"/api/utilities/{UTILITY}/evidence?runId={entry['runId']}"
    assert client.get(path, base_url=settings().origin).status_code == 503
    signed, token, provider = portal
    for suffix in ("evidence", "signals"):
        base = f"/api/utilities/{UTILITY}/{suffix}"
        assert signed.get(base + "?runId=bad", base_url=settings().origin,
                          headers={"Authorization": "Bearer " + token()}).status_code == 400
        assert signed.get(base + "?runId=" + entry["runId"] + "&runId=" + entry["runId"],
                          base_url=settings().origin, headers={"Authorization": "Bearer " + token()}).status_code == 400
        assert signed.get(base + "?runId=" + entry["runId"], base_url=settings().origin,
                          headers={"Authorization": "Bearer " + token({"roles": []})}).status_code == 401
