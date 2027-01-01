from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from target import evidence_api
from target.configuration_cosmos import CosmosConfigurationStore
from target.evidence import UTILITY, normalize
from target.evidence_query import MonitorEvidence, SourceUnavailable
from target.iq import CosmosContext
from target.monitoring_context import MonitoringContext, PublishedConfigurationRequired
from target.monitoring_context import case_display_context
from target.monitoring_contract import validate_result
from target.monitoring_knowledge import KnowledgeNotApproved
from target.utility_config import configuration_digest
from test_configuration_cosmos import Container, mounted
from test_evidence import WORKSPACE, process_row, settings
from test_iq import context_item
from test_utility_configuration import ACTOR, APPROVER, configuration


NOW = datetime(2026, 12, 8, 18, 30, tzinfo=timezone.utc)


def test_case_display_context_uses_exact_scoped_setup_version_and_preserves_saved_labels():
    source, store, policy, _, _ = sources()
    case = "11111111-2222-4333-8444-555555555555"
    display = source.read_case_display_context(UTILITY, case, 1, ["tank-01"])
    assert display["utilityName"] == policy["displayName"]
    assert display["entities"][0]["label"] == policy["assets"][0]["label"]
    assert {item["entity"] for item in display["tagMappings"]} == {"tank-01"}
    changed = deepcopy(policy)
    changed["displayName"] = "New draft name"
    changed["assets"][0]["label"] = "New draft tank"
    store.change(UTILITY, ACTOR, "save", 3, changed)
    assert source.read_case_display_context(UTILITY, case, 1, ["tank-01"]) == display
    joined = source.read_signal_context(UTILITY, 1)
    saved = case_display_context(UTILITY, case, 1, ["tank-01"], joined["utilityIQ"])
    assert saved["source"] == "saved-case" and saved["utilityName"] is None
    assert saved["entities"][0]["label"] == joined["utilityIQ"]["context"]["entities"][0]["label"]
    absent = source.read_case_display_context(UTILITY, case, 1, ["hmi-absent"])
    assert absent["status"] == "partial" and absent["entities"] == []
    assert absent["missingAssetIds"] == ["hmi-absent"]
    with pytest.raises(ValueError):
        source.read_case_display_context("utility-other", case, 1, ["tank-01"])
    foreign = deepcopy(joined["utilityIQ"])
    foreign["utilityId"] = "utility-other"
    with pytest.raises(ValueError):
        case_display_context(UTILITY, case, 1, ["tank-01"], foreign)
    unmapped = deepcopy(joined["utilityIQ"])
    unmapped["context"]["tags"] = []
    unmapped["contentSha256"] = configuration_digest(unmapped["context"])
    unmapped["configurationSha256"] = joined["configuration"]["contentSha256"]
    display = case_display_context(UTILITY, case, 1, ["tank-01"], unmapped,
                                   published=joined["configuration"], source="published-version")
    assert display["status"] == "partial" and display["tagMappings"] == [] and display["mappingGaps"]


def sources(utility=UTILITY, *, reviewed=True, publish=True, procedures=False, monitoring=False):
    calls = []
    container = Container()
    store = CosmosConfigurationStore(
        container, [utility], publication_enabled=True, monitoring_supported=monitoring)
    policy = configuration(utility)
    if procedures:
        policy["playbooks"] = [{"documentId": "tank-procedure", "version": "1.0.0"}]
    store.change(utility, ACTOR, "create", 0, policy)
    if publish:
        store.change(utility, APPROVER, "approve", 1)
        store.change(utility, ACTOR, "publish", 2)
    document = json.loads((Path(__file__).resolve().parents[1] / "seed" / "context.json").read_text())
    document.update(utilityId=utility, validFrom=(NOW - timedelta(days=1)).isoformat(),
                    status="approved", approvedBy=APPROVER, approvalReference="fixture-review")
    stored = context_item(document)
    control = {"context": stored, "rows": [process_row(NOW - timedelta(seconds=10), NOW)],
               "truncated": False, "fail": False}
    def read_item(*, item, partition_key):
        calls.append(("context", item, partition_key))
        return deepcopy(control["context"])
    context_source = CosmosContext(SimpleNamespace(read_item=read_item), utility=utility)
    def process_window(selected_utility, start, end):
        calls.append(("process", selected_utility, start, end))
        if control["fail"]:
            raise SourceUnavailable("Fixture source outage")
        records = [normalize(row, WORKSPACE, NOW) for row in control["rows"]]
        for record in records:
            record["utilityId"] = utility  # Fixture-only second utility, not live-source onboarding.
        return {"utilityId": utility, "workspaceId": WORKSPACE, "windowStart": start,
                "windowEnd": end, "records": records, "truncated": control["truncated"],
                **control.get("response", {})}
    reviews = {utility: {"1.0.0": {
        "contentSha256": stored["sha256"], "reviewer": APPROVER, "approvalReference": "fixture-review"}}}
    provider = MonitoringContext(
        utility, WORKSPACE, store, context_source, SimpleNamespace(process_window=process_window),
        reviews=reviews if reviewed else {}, clock=lambda: NOW)
    return provider, store, policy, control, calls


def test_join_reads_exact_published_snapshot_context_and_chronological_cited_history():
    source, store, policy, control, calls = sources()
    older = process_row(NOW - timedelta(minutes=7), NOW - timedelta(minutes=6))
    control["rows"].append(older)
    body = source.read(UTILITY, 1)
    assert body["status"] == "ready" and body["gaps"] == []
    assert body["configuration"]["configuration"] == policy
    assert body["evaluation"]["configurationSha256"] == configuration_digest(policy)
    assert body["context"]["approvalVerified"] is True
    assert len(body["evaluation"]["observations"]) == 2
    observations = body["evaluation"]["observations"]
    assert {item["provenance"]["recordId"] for item in observations} == {row[0] for row in control["rows"]}
    assert observations[0]["observedAt"] > observations[1]["observedAt"]
    assert calls == [("context", "context-1.0.0", UTILITY),
                     ("process", UTILITY, (NOW - timedelta(minutes=15)).isoformat(), NOW.isoformat())]
    changed = deepcopy(policy)
    changed["assets"][0]["limits"][0]["minimum"] = 20
    store.change(UTILITY, ACTOR, "save", 3, changed)
    assert source.read(UTILITY, 1)["configuration"]["configuration"] == policy


def test_real_context_query_and_workflow_reconsider_late_rows_without_duplicate_assessment(monkeypatch):
    from target.monitoring_runtime import RuntimeContext
    from target.monitoring_state import CosmosWorkflowStore
    from target.monitoring_workflow import APPROVED_RECIPIENT, MonitoringWorkflow
    from test_monitoring_workflow import Assessor, MemoryContainer

    source, configurations, policy, control, _ = sources(monitoring=True)
    policy["monitoring"]["enabled"] = True
    policy["notifications"]["recipients"] = [APPROVED_RECIPIENT]
    configurations.change(UTILITY, ACTOR, "save", 3, policy)
    configurations.change(UTILITY, APPROVER, "approve", 4)
    configurations.change(UTILITY, ACTOR, "publish", 5)
    time, statements = [NOW], []
    source.clock = lambda: time[0]
    evidence = MonitorEvidence(WORKSPACE, None)
    def query(statement):
        statements.append(statement)
        return deepcopy(control["rows"])
    monkeypatch.setattr(evidence, "_query", query)
    source.evidence = evidence
    assessor = Assessor("no-concern")
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY])
    worker = MonitoringWorkflow(store, RuntimeContext(source, APPROVED_RECIPIENT), assessor,
                                utility=UTILITY, configuration_version=2,
                                recipient=APPROVED_RECIPIENT, clock=lambda: time[0])
    assert worker.tick()["status"] == "no-concern"
    time[0] += timedelta(minutes=1)
    assert worker.tick()["status"] == "no-new-evidence"
    control["rows"].append(process_row(NOW - timedelta(minutes=2), time[0]))
    time[0] += timedelta(minutes=1)
    response = worker.tick()
    assert response["status"] == "no-concern"
    assert store.read(UTILITY)["tasks"][response["taskId"]]["evidenceCounts"] == {
        "newObservations": 1, "reusedObservations": 1, "lateObservations": 1}
    time[0] += timedelta(minutes=1)
    assert worker.tick()["status"] == "no-new-evidence"
    assert len(assessor.calls) == 2 and len(statements) == 4
    assert len(assessor.calls[-1]["evaluation"]["observations"]) == 2
    assert store.read(UTILITY)["notifications"] == {}


def test_signal_enrichment_preserves_full_reviewed_iq_graph_and_does_not_read_current_telemetry():
    source, _, policy, control, calls = sources()
    body = source.read_signal_context(UTILITY, 1)
    iq = body["utilityIQ"]
    assert iq["utilityId"] == UTILITY and iq["workspaceId"] == WORKSPACE
    assert iq["source"] == "CosmosDB/target/context" and iq["approvalVerified"] is True
    assert iq["context"]["entities"] == control["context"]["entities"]
    assert iq["context"]["relationships"] == control["context"]["relationships"]
    assert iq["context"]["tags"] == control["context"]["tags"]
    assert iq["contentSha256"] == body["context"]["reference"]["contentSha256"]
    assert iq["configurationSha256"] == configuration_digest(policy)
    assert iq["knowledge"] == [] and iq["knowledgeStatus"] == "not-required"
    assert calls == [("context", "context-1.0.0", UTILITY)]
    assert "evaluation" not in body


def test_unreviewed_signal_enrichment_fails_instead_of_promoting_candidate_graph():
    source, _, _, _, calls = sources(reviewed=False)
    with pytest.raises(ValueError, match="reviewed Utility IQ"):
        source.read_signal_context(UTILITY, 1)
    assert calls == [("context", "context-1.0.0", UTILITY)]


def test_signal_enrichment_reports_missing_procedures_without_inventing_content():
    source, _, _, _, calls = sources(procedures=True)
    iq = source.read_signal_context(UTILITY, 1)["utilityIQ"]
    assert iq["knowledgeStatus"] == "unavailable"
    assert iq["knowledge"] == [{"documentId": "tank-procedure", "version": "1.0.0",
                                "status": "not-configured", "document": None}]
    assert iq["sourceErrors"] == ["knowledge-unavailable"]
    assert not any(call[0] == "process" for call in calls)


@pytest.mark.parametrize("approved", [True, False])
def test_signal_enrichment_reads_only_published_procedure_versions_and_excludes_unapproved_content(approved):
    source, _, _, _, calls = sources(procedures=True)
    reads = []
    def read(utility, document_id, version):
        reads.append((utility, document_id, version))
        return {"utilityId": utility, "documentId": document_id, "version": version,
                "approvalVerified": approved, "content": "Fixture procedure; not live operational instructions.",
                "contentSha256": "a" * 64}
    source.knowledge = SimpleNamespace(read=read)
    iq = source.read_signal_context(UTILITY, 1)["utilityIQ"]
    assert reads == [(UTILITY, "tank-procedure", "1.0.0")]
    assert iq["knowledgeStatus"] == ("complete" if approved else "unavailable")
    assert (iq["knowledge"][0]["document"] is not None) is approved
    assert not any(call[0] == "process" for call in calls)


def test_no_publication_or_foreign_utility_never_queries_other_sources():
    source, _, _, _, calls = sources(publish=False)
    with pytest.raises(PublishedConfigurationRequired):
        source.read(UTILITY, 1)
    assert calls == []
    with pytest.raises(ValueError, match="scope"):
        source.read("utility-02", 1)
    assert calls == []


def test_two_fixture_utilities_keep_identical_asset_names_and_different_limits_isolated():
    one, _, _, _, _ = sources("utility-01")
    two, store, policy, _, _ = sources("utility-02")
    policy["assets"][0]["limits"][0]["minimum"] = 20
    store.change("utility-02", ACTOR, "save", 3, policy)
    store.change("utility-02", APPROVER, "approve", 4)
    store.change("utility-02", ACTOR, "publish", 5)
    first, second = one.read("utility-01", 1), two.read("utility-02", 2)
    assert first["configuration"]["configuration"]["assets"][0]["limits"][0]["minimum"] == 10
    assert second["configuration"]["configuration"]["assets"][0]["limits"][0]["minimum"] == 20
    assert first["evaluation"]["observations"][0]["id"] != second["evaluation"]["observations"][0]["id"]
    with pytest.raises(ValueError):
        one.read("utility-02", 2)


def test_context_approval_claim_alone_cannot_promote_candidate_mappings():
    source, _, _, _, _ = sources(reviewed=False)
    body = source.read(UTILITY, 1)
    assert body["status"] == "partial" and body["context"]["approvalVerified"] is False
    assert body["evaluation"]["context"]["status"] == "unreviewed"
    assert body["evaluation"]["observations"] == []
    assert len(body["candidateReadings"]) == 1
    assert {item["code"] for item in body["gaps"]} == {"context-unreviewed", "reading-missing"}


@pytest.mark.parametrize("damage", ["hash", "review-pin", "foreign", "version"])
def test_changed_context_never_reuses_previous_review(damage):
    source, _, _, control, _ = sources()
    source.read(UTILITY, 1)
    if damage == "hash":
        control["context"]["sha256"] = "0" * 64
    else:
        document = {key: value for key, value in control["context"].items()
                    if key not in ("id", "sha256", "_etag")}
        if damage == "review-pin":
            document["entities"][0]["label"] = "Changed context"
        elif damage == "foreign":
            document["utilityId"] = "utility-02"
        else:
            document["version"] = "2.0.0"
        control["context"] = context_item(document)
    body = source.read(UTILITY, 1)
    assert body["evaluation"]["context"]["status"] == "missing"
    assert body["evaluation"]["observations"] == [] and body["candidateReadings"] == []
    assert "context-unavailable" in body["sourceErrors"]


@pytest.mark.parametrize("damage", ["foreign-utility", "workspace", "duplicate", "family", "times", "outage"])
def test_invalid_or_unavailable_evidence_is_explicit_not_a_healthy_default(damage):
    source, _, _, control, _ = sources()
    if damage == "foreign-utility":
        control["response"] = {"utilityId": "utility-02"}
    elif damage == "workspace":
        control["response"] = {"workspaceId": "00000000-0000-4000-8000-000000000000"}
    elif damage == "duplicate":
        control["rows"] *= 2
    elif damage == "family":
        row = control["rows"][0]
        row[4] = "collection-error"
        row[3] = "edge"
        row[5] = '{"source":"plant"}'
    elif damage == "times":
        control["rows"][0][1] = (NOW + timedelta(seconds=1)).isoformat()
    else:
        control["fail"] = True
    body = source.read(UTILITY, 1)
    assert body["status"] == "partial"
    assert body["evaluation"]["evidenceStatus"] == "unavailable"
    assert "evidence-unavailable" in body["sourceErrors"]
    assert body["evaluation"]["observations"] == []


def test_empty_stale_and_truncated_history_never_claim_complete_coverage():
    source, _, _, control, _ = sources()
    control["rows"] = []
    assert any(gap["code"] == "reading-missing" for gap in source.read(UTILITY, 1)["gaps"])
    control["rows"] = [process_row(NOW - timedelta(minutes=6), NOW)]
    assert any(gap["code"] == "reading-stale" for gap in source.read(UTILITY, 1)["gaps"])
    control.update(rows=[process_row(NOW - timedelta(seconds=10), NOW)], truncated=True)
    body = source.read(UTILITY, 1)
    assert body["coverage"]["processTruncated"] is True
    assert body["evaluation"]["evidenceStatus"] == "partial" and body["status"] == "partial"


def test_knowledge_is_version_scoped_and_unavailable_procedures_block_no_concern():
    source, _, policy, _, _ = sources(procedures=True)
    body = source.read(UTILITY, 1)
    assert body["knowledge"][0]["status"] == "not-configured"
    assert body["knowledgeStatus"] == "unavailable"
    assert "knowledge-unavailable" in {item["code"] for item in body["gaps"]}
    request = body["evaluation"]
    candidate = {**{key: request[key] for key in ("schemaVersion", "utilityId", "evaluationId",
                                                "configurationVersion", "configurationSha256")},
                 "outcome": "no-concern", "severity": "none", "summary": "Candidate assessment",
                 "evidenceIds": [request["observations"][0]["id"]], "gaps": body["gaps"]}
    with pytest.raises(ValueError, match="cannot imply"):
        validate_result(candidate, request, UTILITY, configuration=policy,
                        configuration_version=1, workspace=WORKSPACE)
    def read(utility, document_id, edition):
        raise KnowledgeNotApproved("Not reviewed")
    source.knowledge = SimpleNamespace(read=read)
    assert source.read(UTILITY, 1)["knowledge"][0]["status"] == "not-approved"


def test_api_is_read_only_scoped_and_disabled_without_explicit_provider(mounted):
    client, token, _ = mounted
    headers = {"Authorization": "Bearer " + token(scp="Evidence.Read", roles=["Evidence.Reader"])}
    base = "/api/utilities/" + UTILITY + "/iq/monitoring-context"
    origin = settings().origin
    assert client.get(base + "?configurationVersion=1", base_url=origin, headers=headers).status_code == 503
    source, _, _, _, _ = sources()
    client.application.config["MONITORING_CONTEXT_PROVIDER"] = source
    assert client.get(base + "?configurationVersion=1", base_url=origin, headers=headers).json["status"] == "ready"
    assert client.get(base + "?configurationVersion=1", base_url=origin).status_code == 401
    config_headers = {"Authorization": "Bearer " + token()}
    assert client.get(base + "?configurationVersion=1", base_url=origin, headers=config_headers).status_code == 401
    assert client.get(base.replace(UTILITY, "utility-01") + "?configurationVersion=1",
                      base_url=origin, headers=headers).status_code == 403
    assert client.post(base + "?configurationVersion=1", base_url=origin, headers=headers).status_code == 405
    for query in ("", "?configurationVersion=1&configurationVersion=2", "?configurationVersion=0",
                  "?configurationVersion=true", "?configurationVersion=1&windowMinutes=15"):
        assert client.get(base + query, base_url=origin, headers=headers).status_code == 400
    assert client.get(base + "?configurationVersion=2", base_url=origin, headers=headers).status_code == 409


def test_runtime_enablement_is_explicit_and_never_uses_configuration_grants_as_evidence_access(mounted, monkeypatch):
    _, _, _ = mounted
    monkeypatch.setenv("EVIDENCE_MONITORING_CONTEXT_ENABLED", "true")
    with pytest.raises(ValueError, match="published"):
        evidence_api.from_environment()
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_PUBLISHING", "true")
    with pytest.raises(ValueError, match="initial evidence utility"):
        evidence_api.from_environment()
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_EDITORS", json.dumps({ACTOR: {UTILITY: ["view", "edit"]}}))
    app = evidence_api.from_environment()
    source = app.config["MONITORING_CONTEXT_PROVIDER"]
    assert isinstance(source, MonitoringContext)
    from target.iq_read import UnifiedIQReader
    assert isinstance(app.config["IQ_READ_PROVIDER"], UnifiedIQReader)
    assert source.reviews == {} and source.knowledge is None
    assert app.config["IQ_READ_PROVIDER"].native is None
    monkeypatch.setenv("EVIDENCE_NATIVE_SECURITY", json.dumps({
        "workspaceName": "law-target-test", "analyticRuleIds": ["11111111-1111-4111-8111-111111111111"]}))
    from target.native_security import NativeSecurityEvidence
    assert isinstance(evidence_api.from_environment().config["IQ_READ_PROVIDER"].native, NativeSecurityEvidence)
    monkeypatch.setenv("EVIDENCE_MONITORING_CONTEXT_ENABLED", "false")
    monkeypatch.setenv("EVIDENCE_MONITORING_CONTEXT_REVIEWS", "{}")
    with pytest.raises(ValueError, match="explicit"):
        evidence_api.from_environment()


def test_private_process_adapter_queries_fixed_times_not_a_moving_relative_window():
    source = MonitorEvidence(WORKSPACE, None)
    queries = []
    row = process_row(NOW - timedelta(seconds=30), NOW)
    source._query = lambda statement: queries.append(statement) or [row]
    start = (NOW - timedelta(minutes=15)).isoformat()
    body = source.process_window(UTILITY, start, NOW.isoformat())
    assert body["records"][0]["provenance"]["recordId"] == row[0]
    assert "ago(15m)" not in queries[0] and "top 250" in queries[0]
    assert start in queries[0] and NOW.isoformat() in queries[0] and 'Kind == "process"' in queries[0]
    assert f'UtilityId == "{UTILITY}"' in queries[0] and "IngestedAt <=" in queries[0]
    with pytest.raises(ValueError):
        source.process_window("utility-02", start, NOW.isoformat())
    assert len(queries) == 1


def test_mapping_validity_and_observation_limit_are_explicit_not_silent_history_loss():
    source, store, policy, control, _ = sources()
    policy["assets"][0]["limits"].append(
        {"tag": "ClResidual", "unit": "mg/L", "minimum": 0.2, "maximum": 4})
    policy["assets"].append({"id": "pump-01", "label": "Pump", "type": "Pump",
                             "limits": [{"tag": "PumpState", "unit": "boolean", "minimum": 0, "maximum": 1}]})
    store.change(UTILITY, ACTOR, "save", 3, policy)
    store.change(UTILITY, APPROVER, "approve", 4)
    store.change(UTILITY, ACTOR, "publish", 5)
    control["rows"] = [process_row(NOW - timedelta(seconds=second), NOW) for second in range(1, 251)]
    control["truncated"] = True
    body = source.read(UTILITY, 2)
    assert len(body["evaluation"]["observations"]) == 512
    assert body["coverage"]["observationsTruncated"] is True and body["status"] == "partial"
    # A newly reviewed context may not retroactively label older samples as mapped.
    document = {key: value for key, value in control["context"].items()
                if key not in ("id", "sha256", "_etag")}
    document["validFrom"] = (NOW - timedelta(seconds=5)).isoformat()
    control["context"] = context_item(document)
    source.reviews["1.0.0"]["contentSha256"] = control["context"]["sha256"]
    body = source.read(UTILITY, 2)
    assert "readings-before-context-validity" in body["sourceErrors"]
    assert all(item["observedAt"] >= document["validFrom"] for item in body["evaluation"]["observations"])


def test_invalid_review_pins_cannot_expand_scope_or_claim_review_by_name():
    source, store, _, _, _ = sources()
    with pytest.raises(ValueError, match="scope|utility"):
        MonitoringContext(UTILITY, WORKSPACE, store, source.contexts, source.evidence,
                          reviews={"utility-02": {}})
    with pytest.raises(ValueError):
        MonitoringContext(UTILITY, WORKSPACE, store, source.contexts, source.evidence,
                          reviews={UTILITY: {"1.0.0": {
                              "contentSha256": "a" * 64, "reviewer": "admin",
                              "approvalReference": "not-an-authorized-identity"}}})
