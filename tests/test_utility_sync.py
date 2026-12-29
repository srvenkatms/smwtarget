from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace
import uuid

import pytest

from target.evidence import UTILITY, normalize
from target.evidence_query import MonitorEvidence, SourceUnavailable, checked_historical_window, query_text
from target.monitoring_state import WorkflowConflict, WorkflowUnavailable
from target.synthetic_data import SyntheticData, fixture
from target.utility_config import configuration_context, validate_configuration
from target.utility_scope import UTILITY_SYNC
from test_evidence import ACTOR, WORKSPACE, settings
from test_evidence_api import portal

NOW = datetime(2026, 12, 29, 22, tzinfo=timezone.utc)
DRAFT = Path(__file__).parents[1] / "config" / "utility-sync.draft.json"


def policy(utility=UTILITY_SYNC):
    value = json.loads(DRAFT.read_text())
    value["utilityId"] = utility
    return value


def rows(plan):
    return [[r["EventId"], r["ObservedAt"], NOW.isoformat(), r["Source"], r["Kind"], r["Payload"], ""]
            for r in plan["records"]]


def test_new_context_requires_independent_review_and_does_not_claim_demo_sources():
    draft = validate_configuration(policy(), UTILITY_SYNC)
    context = configuration_context(draft)
    assert context["utilityId"] == UTILITY_SYNC and context["status"] == "review-required"
    assert context["approvedBy"] is None and context["approvalReference"] is None
    assert draft["playbooks"] == []
    assert "not demo OpenPLC" in next(a["label"] for a in draft["assets"] if a["id"] == "plc-01")
    with pytest.raises(ValueError):
        validate_configuration(draft, UTILITY)


def test_only_explicit_new_reader_scope_is_admitted_and_legacy_scope_is_preserved():
    original = settings()
    from dataclasses import replace
    new = replace(original, readers={ACTOR: [UTILITY], "role:Target.ApproverPublisher": [UTILITY, UTILITY_SYNC]})
    assert new.readers[ACTOR] == [UTILITY]
    for rejected in ([UTILITY_SYNC, UTILITY_SYNC], ["utility-other"], [], "utility-sync"):
        with pytest.raises(ValueError):
            replace(original, readers={ACTOR: rejected})


def test_distinct_utility_record_identity_prevents_relabelling_demo_even_for_same_run():
    run = str(uuid.uuid4())
    sync = fixture("normal", run, NOW - timedelta(seconds=1), policy(), labelled=True)
    demo = fixture("normal", run, NOW - timedelta(seconds=1), policy(UTILITY), labelled=True)
    assert not {r["EventId"] for r in sync["records"]} & {r["EventId"] for r in demo["records"]}
    assert all(normalize(row, WORKSPACE, NOW, utility=UTILITY_SYNC)["utilityId"] == UTILITY_SYNC for row in rows(sync))
    for row in rows(demo):
        with pytest.raises(ValueError, match="identity"):
            normalize(row, WORKSPACE, NOW, utility=UTILITY_SYNC)
    with pytest.raises(ValueError, match="labelled"):
        fixture("normal", run, NOW, policy())


def test_sync_queries_and_history_never_admit_demo_hosts_or_cross_utility_requests():
    provider = MonitorEvidence(WORKSPACE, None, utility=UTILITY_SYNC)
    calls = []
    plan = fixture("normal", str(uuid.uuid4()), NOW - timedelta(seconds=1), policy(), labelled=True)
    provider._query = lambda statement, **kwargs: calls.append(statement) or rows(plan)[:1]
    source = provider.process_window(UTILITY_SYNC, (NOW - timedelta(minutes=15)).isoformat(), NOW.isoformat())
    assert source["records"][0]["utilityId"] == UTILITY_SYNC
    assert 'UtilityId == "utility-sync"' in calls[0] and "utility-demo-001" not in calls[0]
    with pytest.raises(ValueError):
        provider.process_window(UTILITY, (NOW - timedelta(minutes=15)).isoformat(), NOW.isoformat())
    for family in ("hosts", "audit", "windows", "linux", "firewall", "vpn"):
        with pytest.raises(SourceUnavailable):
            query_text(family, 15, utility=UTILITY_SYNC)
    assert len(calls) == 1
    record = source["records"][0]
    history = {**source, "family": "process", "retrievedAt": NOW.isoformat(), "records": [record]}
    assert checked_historical_window(history, UTILITY_SYNC, WORKSPACE, "process",
                                     source["windowStart"], source["windowEnd"], NOW.isoformat()) == [record]
    with pytest.raises(SourceUnavailable):
        checked_historical_window(history, UTILITY, WORKSPACE, "process",
                                  source["windowStart"], source["windowEnd"], NOW.isoformat())


def test_independent_journal_partition_and_selected_run_readback_do_not_touch_demo():
    documents, calls, uploads = {UTILITY: {"unchanged": "existing history"}}, [], []

    def operation(method, utility, body=None, etag=None):
        calls.append((method, utility))
        if method == "GET":
            if utility not in documents:
                raise KeyError(utility)
            return deepcopy(documents[utility])
        documents[utility] = {**deepcopy(body), "_etag": "saved"}
        return deepcopy(documents[utility])

    configurations = SimpleNamespace(read_published=lambda utility, version: {
        "version": version, "contentSha256": "a" * 64, "configuration": policy(utility)})
    evidence = MonitorEvidence(WORKSPACE, None, utility=UTILITY_SYNC)
    service = SyntheticData(SimpleNamespace(operation=operation), configurations,
                            SimpleNamespace(upload=lambda plan: uploads.append(plan)), evidence, 1,
                            utility=UTILITY_SYNC, clock=lambda: NOW)
    body = {"runId": str(uuid.uuid4()), "previousRunId": None, "scenario": "normal", "confirmed": True}
    service.start(ACTOR, body)

    def query(statement):
        assert 'UtilityId == "utility-sync"' in statement
        return rows(uploads[0])

    evidence._query = query
    result = service.read(body["runId"])
    assert result["utilityId"] == UTILITY_SYNC and result["ingestion"]["complete"] is True
    assert result["assessmentInvokedByGenerator"] is False
    assert documents[UTILITY] == {"unchanged": "existing history"}
    assert all(utility == UTILITY_SYNC for _, utility in calls)
    with pytest.raises(WorkflowConflict):
        service.start(ACTOR, body)
    with pytest.raises(KeyError):
        service.read(str(uuid.uuid4()))
    assert len(uploads) == 1
    configurations.read_published = lambda utility, version: {
        "version": version, "contentSha256": "a" * 64, "configuration": policy(UTILITY)}
    with pytest.raises(WorkflowUnavailable, match="another utility"):
        service.start(ACTOR, {**body, "runId": str(uuid.uuid4())})


@pytest.mark.parametrize("portal", [{
    ACTOR: [UTILITY], "role:Target.ApproverPublisher": [UTILITY, UTILITY_SYNC],
}], indirect=True)
def test_native_reader_role_and_exact_utility_scope_guard_discovery_and_backend_dispatch(portal):
    client, token, _ = portal
    calls = []
    snapshot = {"utilityId": UTILITY_SYNC, "schemaVersion": "1", "windowMinutes": 15, "sourceErrors": [], "records": []}
    client.application.config["UTILITY_SYNC_SERVICES"] = {
        "evidence": SimpleNamespace(snapshot=lambda minutes: calls.append(minutes) or deepcopy(snapshot))}
    def get(path, changes=None):
        return client.get(path, base_url=settings().origin, headers={"Authorization": "Bearer " + token(changes)})
    assert get("/api/utilities").json["utilities"] == [{"utilityId": UTILITY, "displayName": UTILITY}]
    path = f"/api/utilities/{UTILITY_SYNC}/evidence?windowMinutes=15"
    assert get(path).status_code == 403 and calls == []
    assert get(path, {"roles": ["Target.ApproverPublisher"]}).status_code == 401 and calls == []
    claims = {"roles": ["Evidence.Reader", "Target.ApproverPublisher"]}
    assert get(path, claims).status_code == 200 and calls == [15]
    assigned = get("/api/utilities", claims).json["utilities"]
    assert assigned == [{"utilityId": UTILITY, "displayName": UTILITY},
                        {"utilityId": UTILITY_SYNC, "displayName": "Utility-Sync"}]
    snapshot["records"] = [{"utilityId": UTILITY}]
    assert get(path, claims).status_code == 503
    snapshot["records"] = []
    snapshot["utilityId"] = UTILITY
    assert get(path, claims).status_code == 503
    assert get("/api/utilities/utility-other/evidence", claims).status_code == 403


def test_sync_generation_uses_exact_service_and_distinct_per_utility_generate_permission():
    from target.utility_admin import create_admin_app
    from test_utility_configuration import APPROVER
    calls = []
    grants = {ACTOR: {UTILITY_SYNC: ["view"], UTILITY: ["view", "test-generate"]},
              APPROVER: {UTILITY_SYNC: ["view", "test-generate"]}}
    app = create_admin_app(settings(), None, grants, SimpleNamespace(identity=lambda token, **kwargs: token))
    app.config["SYNTHETIC_DATA"] = SimpleNamespace(start=lambda *args: pytest.fail("No demo submission"))
    app.config["UTILITY_SYNC_SYNTHETIC_DATA"] = SimpleNamespace(
        read=lambda selected: {"utilityId": UTILITY_SYNC, "run": None},
        start=lambda actor, body: calls.append((actor, body)) or {"runId": body["runId"]})
    client, origin = app.test_client(), settings().origin
    path = f"/api/configuration/utilities/{UTILITY_SYNC}/synthetic-data"
    value = {"runId": str(uuid.uuid4()), "previousRunId": None, "scenario": "normal", "confirmed": True}
    def request(actor, method="POST", target=path, *, with_origin=True):
        return client.open(target, method=method, base_url=origin,
                           headers={"Authorization": "Bearer " + actor, **({"Origin": origin} if with_origin else {})},
                           **({"json": value} if method == "POST" else {}))
    assert request(ACTOR, "GET").status_code == 200
    assert request(ACTOR).status_code == 403
    assert request(APPROVER, target=path.replace(UTILITY_SYNC, UTILITY)).status_code == 403
    assert request(APPROVER, with_origin=False).status_code == 403
    assert request(APPROVER, target=path + "?runId=" + value["runId"]).status_code == 400
    assert not calls
    assert request(APPROVER).status_code == 202
    assert calls == [(APPROVER, value)]
