"""Offline unified-reader contracts, not live Azure or agent acceptance."""
from copy import deepcopy
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from target.evidence import UTILITY
from target.evidence_query import MonitorEvidence, SourceUnavailable
from target.iq import AssetNotFound, ContextUnavailable
from target.iq_read import IQReadRequestError, SOURCE_FAMILIES, UnifiedIQReader
from target.monitoring_context import PublishedConfigurationRequired
from target.utility_config import configuration_digest, encoded
from test_cyber_impact import HistoricalEvidence
from test_evidence import process_row, settings
from test_evidence_api import get, portal
from test_iq import context_item
from test_monitoring_context import NOW, WORKSPACE, sources
from test_utility_configuration import ACTOR, APPROVER


def setup_reader(**kwargs):
    context, store, policy, control, calls = sources(**kwargs)
    evidence = HistoricalEvidence()
    for family in ("windows", "linux", "firewall", "vpn"):
        evidence.add_security(family)
    reader = UnifiedIQReader(context, evidence, clock=lambda: NOW)
    return reader, store, policy, control, calls


def read(reader, **changes):
    value = {
        "utility": UTILITY, "configuration_version": 1, "asset_ids": ["tank-01"],
        "families": list(SOURCE_FAMILIES[:7]),
        "start": (NOW - timedelta(minutes=15)).isoformat(), "end": NOW.isoformat(),
    }
    return reader.read(**{**value, **changes})


def path(**changes):
    query = {
        "configurationVersion": "1", "assetIds": "tank-01",
        "sourceFamilies": "process,audit,health,windows,linux,firewall,vpn",
        "windowStart": (NOW - timedelta(minutes=15)).isoformat(), "windowEnd": NOW.isoformat(),
    }
    return f"/api/utilities/{UTILITY}/iq/read?" + urlencode({**query, **changes})


def test_combines_reviewed_context_configuration_and_all_supported_feeds_without_writes():
    reader, store, policy, control, calls = setup_reader()
    before = store.read(UTILITY)
    body = read(reader)
    assert body["status"] == "available" and body["gaps"] == body["sourceErrors"] == []
    assert body["configuration"]["version"] == 1
    assert body["configuration"]["contentSha256"] == configuration_digest(policy)
    assert body["context"]["contentSha256"] == control["context"]["sha256"]
    assert body["context"]["approvalVerified"] is True
    assert body["context"]["activeVersionVerified"] is False
    assert body["context"]["entities"] == [
        asset for asset in control["context"]["entities"] if asset["id"] == "tank-01"]
    assert body["context"]["relationships"] == []
    assert [(tag["entity"], tag["name"]) for tag in body["context"]["tagMappings"]] == [
        ("tank-01", "TankLevelPct")]
    assert set(body["evidence"]) == set(SOURCE_FAMILIES[:7])
    assert len(body["observations"]) == 16
    assert all(item["assetId"] == "tank-01" and item["simulation"] is True for item in body["observations"])
    process_ids = {row["eventId"] for row in body["evidence"]["process"]}
    assert all(item["eventId"] in process_ids and item["provenance"]["recordId"] == item["eventId"]
               for item in body["observations"])
    assert all(not item["completeHistoryVerified"] for item in body["coverage"])
    assert body["association"]["physicalSecurityAssetMapping"] == "unverified"
    assert body["association"]["cyberCausation"] == "not-established"
    assert "operator@example.test" not in encoded(body) and "notifications" not in body["configuration"]
    assert body["contentSha256"] == configuration_digest(
        {key: value for key, value in body.items() if key != "contentSha256"})
    assert store.read(UTILITY) == before
    assert {call[1] for call in reader.evidence.calls} == set(SOURCE_FAMILIES[:7])
    assert calls == [("context", "context-1.0.0", UTILITY)]


def test_reads_only_requested_families_with_one_absolute_window_and_retrieval_cutoff():
    reader, _, _, _, _ = setup_reader()
    body = read(reader, families=["process", "windows"],
                start=(NOW - timedelta(minutes=12)).isoformat(),
                end=(NOW - timedelta(minutes=2)).isoformat())
    # The fixture includes rows outside this narrower window; no invalid subset is admitted.
    assert body["sourceErrors"] == ["process-unavailable"]
    assert body["evidence"]["process"] == [] and body["evidence"]["windows"]
    assert {call[1] for call in reader.evidence.calls} == {"process", "windows"}
    assert all(call[2:] == ((NOW - timedelta(minutes=12)).isoformat(),
                           (NOW - timedelta(minutes=2)).isoformat(), NOW.isoformat())
               for call in reader.evidence.calls)
    assert set(body["evidence"]) == {"process", "windows"}


def test_unified_read_uses_the_existing_fixed_private_historical_query_adapter():
    reader, _, _, control, _ = setup_reader()
    control["rows"] = [process_row(NOW - timedelta(minutes=7), NOW)]
    queries = []
    provider = MonitorEvidence(WORKSPACE, None)
    def query(statement, *, timespan):
        queries.append((statement, timespan))
        return control["rows"]
    provider._query = query
    reader.evidence = provider
    body = read(reader, families=["process"], start=(NOW - timedelta(minutes=12)).isoformat(),
                end=(NOW - timedelta(minutes=2)).isoformat())
    assert len(body["observations"]) == 1 and body["status"] == "available"
    assert body["evidence"]["process"][0]["delivery"] == "delayed"
    assert body["observations"][0]["ingestedAt"] > body["request"]["windowEnd"]
    assert body["coverage"][0]["latestAgeAtWindowEndSeconds"] == 300
    statement, timespan = queries[0]
    assert timespan == "P30D"
    assert 'Source == "plant" and Kind == "process"' in statement
    assert f'UtilityId == "{UTILITY}"' in statement
    assert "IngestedAt <=" in statement and NOW.isoformat() in statement
    assert (NOW - timedelta(minutes=12)).isoformat() in statement
    assert (NOW - timedelta(minutes=2)).isoformat() in statement
    assert "top 250" in statement and "ago(15m)" not in statement


@pytest.mark.parametrize("changes", [
    {"utility": "another-utility"}, {"configuration_version": True}, {"configuration_version": 0},
    {"asset_ids": []}, {"asset_ids": ["tank-01", "tank-01"]}, {"asset_ids": ["tank-01' | take 1"]},
    {"asset_ids": ["asset-" + str(i) for i in range(17)]}, {"asset_ids": [None]},
    {"families": []}, {"families": ["process", "process"]}, {"families": ["SecurityAlert | take 1"]},
    {"families": [None]}, {"start": "2026-12-08T17:00:00"}, {"start": "2026-12-08T17:00:00+01:00"},
    {"start": (NOW - timedelta(minutes=71)).isoformat()},
    {"start": (NOW - timedelta(days=31)).isoformat()},
    {"end": (NOW + timedelta(seconds=1)).isoformat()}, {"start": NOW.isoformat()},
])
def test_invalid_read_selection_never_accesses_any_backend(changes):
    reader, _, _, _, calls = setup_reader()
    with pytest.raises(IQReadRequestError):
        read(reader, **changes)
    assert reader.evidence.calls == calls == []


@pytest.mark.parametrize("asset", ["missing-asset", "plc-01"])
def test_assets_must_be_in_published_configuration_not_merely_the_context_graph(asset):
    reader, _, _, _, _ = setup_reader()
    with pytest.raises(AssetNotFound):
        read(reader, asset_ids=[asset])
    assert reader.evidence.calls == []


def test_draft_and_unreviewed_context_cannot_supply_trusted_inputs():
    reader, _, _, _, calls = setup_reader(publish=False)
    with pytest.raises(PublishedConfigurationRequired):
        read(reader)
    assert calls == reader.evidence.calls == []
    reader, _, _, _, _ = setup_reader(reviewed=False)
    with pytest.raises(ContextUnavailable, match="reviewed Utility IQ"):
        read(reader)
    assert reader.evidence.calls == []


def test_draft_changes_cannot_replace_the_explicit_published_version():
    reader, store, policy, _, _ = setup_reader()
    policy["assets"][0]["limits"][0]["minimum"] = 20
    store.change(UTILITY, ACTOR, "save", 3, policy)
    assert read(reader, families=["process"])["configuration"]["assets"][0]["limits"][0]["minimum"] == 10
    store.change(UTILITY, APPROVER, "approve", 4)
    store.change(UTILITY, ACTOR, "publish", 5)
    assert read(reader, configuration_version=2, families=["process"])["configuration"]["assets"][0]["limits"][0]["minimum"] == 20
    assert read(reader, families=["process"])["configuration"]["assets"][0]["limits"][0]["minimum"] == 10


@pytest.mark.parametrize("damage", ["workspace", "configuration-hash", "context-hash"])
def test_changed_reviewed_bindings_fail_before_querying_evidence(damage):
    reader, _, _, _, _ = setup_reader()
    joined = reader.context.read_signal_context(UTILITY, 1)
    if damage == "workspace":
        joined["utilityIQ"]["workspaceId"] = "00000000-0000-4000-8000-000000000001"
    elif damage == "configuration-hash":
        joined["configuration"]["contentSha256"] = "0" * 64
    else:
        joined["utilityIQ"]["contentSha256"] = "0" * 64
    reader.context.read_signal_context = lambda *args: joined
    with pytest.raises(ContextUnavailable, match="differs"):
        read(reader)
    assert reader.evidence.calls == []


@pytest.mark.parametrize("damage", ["workspace", "family", "window", "cutoff", "provenance", "event-id-type",
                                   "utility", "payload", "resource", "duplicate"])
def test_corrupt_source_discards_the_whole_family_but_preserves_other_sources(damage):
    reader, _, _, _, _ = setup_reader()
    original = reader.evidence.historical_window
    def damaged(utility, family, start, end, retrieved_at):
        source = original(utility, family, start, end, retrieved_at)
        if family != "process":
            return source
        if damage == "workspace":
            source["workspaceId"] = "00000000-0000-4000-8000-000000000001"
        elif damage == "family":
            source["family"] = "audit"
        elif damage == "window":
            source["windowStart"] = (NOW - timedelta(minutes=16)).isoformat()
        elif damage == "cutoff":
            source["retrievedAt"] = (NOW + timedelta(seconds=1)).isoformat()
        elif damage == "provenance":
            source["records"][0]["provenance"]["recordId"] = source["records"][1]["eventId"]
        elif damage == "event-id-type":
            source["records"][0]["eventId"] = 1
        elif damage == "utility":
            source["records"][0]["utilityId"] = "other-utility"
        elif damage == "payload":
            source["records"][0]["payload"]["TankLevelPct"] = float("nan")
        elif damage == "resource":
            source["records"][0]["sourceAssetId"] = "other-plc"
        else:
            source["records"].append(deepcopy(source["records"][0]))
        return source
    reader.evidence.historical_window = damaged
    body = read(reader, families=["process", "windows"])
    assert body["status"] == "partial" and body["sourceErrors"] == ["process-unavailable"]
    assert body["evidence"]["process"] == body["observations"] == []
    assert len(body["evidence"]["windows"]) == 1
    assert next(item for item in body["coverage"] if item["source"] == "process")["returnedRecords"] is None


def test_ambiguous_cross_family_citations_discard_both_families_not_just_the_second():
    reader, _, _, _, _ = setup_reader()
    audit = reader.evidence.records["audit"][0]
    audit["eventId"] = audit["provenance"]["recordId"] = reader.evidence.records["process"][0]["eventId"]
    body = read(reader, families=["process", "audit", "health"])
    assert body["sourceErrors"] == ["audit-ambiguous-citations", "process-ambiguous-citations"]
    assert body["evidence"]["audit"] == body["evidence"]["process"] == body["observations"] == []
    assert body["evidence"]["health"]
    assert all(item["status"] == "invalid" for item in body["coverage"] if item["source"] != "health")


def test_collection_errors_and_missing_selected_measurement_mappings_remain_explicit():
    reader, _, _, _, _ = setup_reader()
    reader.evidence.records["health"].append(
        HistoricalEvidence.record("collection-error", "edge", NOW, {"source": "plant"}))
    body = read(reader, families=["health"])
    assert {"source": "health", "code": "collection-error-in-window"} in body["gaps"]
    assert body["status"] == "partial"
    reader, store, policy, _, _ = setup_reader()
    policy["assets"][0]["limits"] = []
    store.change(UTILITY, ACTOR, "save", 3, policy)
    store.change(UTILITY, APPROVER, "approve", 4)
    store.change(UTILITY, ACTOR, "publish", 5)
    body = read(reader, configuration_version=2, families=["process"])
    assert body["evidence"]["process"] and body["observations"] == []
    assert {"source": "process", "code": "no-selected-reviewed-tag-mappings"} in body["gaps"]


def test_denied_source_and_empty_source_are_distinct_and_neither_means_healthy():
    reader, _, _, _, _ = setup_reader()
    original = reader.evidence.historical_window
    reader.evidence.records["audit"] = []
    def denied(utility, family, *args):
        if family == "windows":
            raise SourceUnavailable("Fixture authorization denial", status_code=403)
        return original(utility, family, *args)
    reader.evidence.historical_window = denied
    body = read(reader, families=["process", "windows", "audit"])
    coverage = {item["source"]: item for item in body["coverage"]}
    assert body["evidence"]["process"] and body["observations"]
    assert coverage["windows"]["status"] == "unauthorized" and coverage["windows"]["returnedRecords"] is None
    assert coverage["audit"]["status"] == "no-records-in-window" and coverage["audit"]["returnedRecords"] == 0
    assert body["sourceErrors"] == ["windows-unauthorized"] and body["status"] == "partial"


def test_native_security_requests_are_explicitly_unconnected_not_fabricated_findings():
    reader, _, _, _, _ = setup_reader()
    body = read(reader, families=["process", "sentinel", "defender"])
    assert {call[1] for call in reader.evidence.calls} == {"process"}
    assert body["sourceErrors"] == ["defender-not-configured", "sentinel-not-configured"]
    assert body["evidence"]["defender"] == body["evidence"]["sentinel"] == []
    assert all(item["status"] == "not-configured" for item in body["coverage"] if item["source"] != "process")
    assert body["observations"] and body["status"] == "partial"


def test_owned_arm_ids_are_compared_case_insensitively_without_replacing_provenance():
    reader, _, _, _, _ = setup_reader()
    for family in ("windows", "firewall"):
        reader.evidence.records[family][0]["sourceAssetId"] = reader.evidence.records[family][0]["sourceAssetId"].lower()
    body = read(reader, families=["windows", "firewall"])
    assert body["sourceErrors"] == [] and body["status"] == "available"
    for family in ("windows", "firewall"):
        assert body["evidence"][family] == reader.evidence.records[family]


def test_truncated_stale_and_pre_context_records_remain_visible_gaps():
    reader, _, _, control, _ = setup_reader()
    document = {key: value for key, value in control["context"].items()
                if key not in ("id", "sha256", "_etag")}
    document["validFrom"] = (NOW - timedelta(minutes=5)).isoformat()
    control["context"] = context_item(document)
    reader.context.reviews["1.0.0"]["contentSha256"] = control["context"]["sha256"]
    body = read(reader, families=["process"])
    assert len(body["evidence"]["process"]) == 16 and len(body["observations"]) == 6
    assert {"source": "process", "code": "readings-before-context-validity"} in body["gaps"]
    reader, _, _, _, _ = setup_reader()
    reader.evidence.records["process"] = reader.evidence.records["process"][:2]
    reader.evidence.damage = "truncated"
    body = read(reader, families=["process"])
    assert {"source": "process", "code": "truncated"} in body["gaps"]
    assert {"source": "process", "code": "readings-stale-at-window-end"} in body["gaps"]
    assert body["coverage"][0]["latestAgeAtWindowEndSeconds"] == 14 * 60


def test_unavailable_approved_procedures_are_not_replaced_with_candidate_or_sample_text():
    reader, _, _, _, _ = setup_reader(procedures=True)
    body = read(reader, families=["process"])
    assert body["knowledgeStatus"] == "unavailable"
    assert body["knowledge"][0]["document"] is None
    assert body["sourceErrors"] == ["knowledge-unavailable"]
    assert {"source": "knowledge", "code": "knowledge-unavailable"} in body["gaps"]


def test_only_version_pinned_approved_knowledge_and_its_original_source_are_supplied():
    reader, _, _, _, _ = setup_reader(procedures=True)
    calls = []
    document = {
        "utilityId": UTILITY, "documentId": "tank-procedure", "version": "1.0.0",
        "approvalVerified": True, "contentSha256": "a" * 64,
        "content": "Fixture-only approved procedure, not live operational instructions.",
        "source": {"service": "AzureBlob", "blob": "approved-knowledge/fixture.json", "versionId": "fixture-version"},
    }
    reader.context.knowledge = SimpleNamespace(
        read=lambda *args: calls.append(args) or deepcopy(document))
    body = read(reader, families=["process"])
    assert calls == [(UTILITY, "tank-procedure", "1.0.0")]
    assert body["knowledgeStatus"] == "complete" and body["knowledge"][0]["document"] == document
    assert body["status"] == "available"


def test_real_response_byte_budget_rejects_large_valid_records_without_silent_truncation():
    reader, _, _, _, _ = setup_reader()
    template = reader.evidence.records["windows"][0]
    reader.evidence.records["windows"] = []
    for index in range(250):
        record = deepcopy(template)
        record["eventId"] = record["provenance"]["recordId"] = f"{index:064x}"
        record["payload"]["message"] = "x" * 4096
        reader.evidence.records["windows"].append(record)
    with pytest.raises(ContextUnavailable, match="1,000,000 bytes"):
        read(reader, families=["windows"])
    for record in reader.evidence.records["windows"]:
        record["payload"]["message"] = "fixture"
    body = read(reader, families=["windows"])
    assert len(encoded(body).encode("utf-8")) <= 1_000_000
    assert len(body["evidence"]["windows"]) == 250
    assert body["coverage"][0]["truncated"] is True


def test_api_keeps_signed_reader_assignment_origin_and_read_only_boundaries(portal):
    client, token, _ = portal
    reader, _, _, _, calls = setup_reader()
    client.application.config["IQ_READ_PROVIDER"] = reader
    assert client.get(path(), base_url=settings().origin).status_code == 401
    assert get(client, token({"roles": []}), path()).status_code == 401
    assert get(client, token(), path().replace(UTILITY, "another-utility")).status_code == 403
    assert client.get(path(), base_url=settings().origin, headers={
        "Authorization": "Bearer " + token(), "Origin": "https://untrusted.invalid"}).status_code == 403
    assert client.post(path(), base_url=settings().origin,
                       headers={"Authorization": "Bearer " + token()}).status_code == 405
    assert calls == reader.evidence.calls == []
    result = get(client, token(), path())
    assert result.status_code == 200 and result.json["status"] == "available"
    assert result.headers["Cache-Control"] == "no-store"
    assert client.application.config["MONITORING_RUNTIME"] is None


@pytest.mark.parametrize("suffix", [
    "", "?configurationVersion=1", "?configurationVersion=1&configurationVersion=2",
])
def test_api_requires_complete_nonduplicated_explicit_selection_before_reading(portal, suffix):
    client, token, _ = portal
    client.application.config["IQ_READ_PROVIDER"] = SimpleNamespace(
        read=lambda *args: pytest.fail("Malformed selection must not query sources"))
    assert get(client, token(), f"/api/utilities/{UTILITY}/iq/read" + suffix).status_code == 400


@pytest.mark.parametrize("changes", [
    {"configurationVersion": "01"}, {"configurationVersion": "2147483648"},
    {"configurationVersion": "true"}, {"assetIds": "tank-01,tank-01"},
    {"sourceFamilies": "process,"}, {"query": "SecurityAlert | take 1"},
    {"windowEnd": "2026-12-08T18:30:00"},
])
def test_api_rejects_arbitrary_queries_and_invalid_parameters_before_reading(portal, changes):
    client, token, _ = portal
    client.application.config["IQ_READ_PROVIDER"] = SimpleNamespace(
        read=lambda *args: pytest.fail("Malformed selection must not query sources"))
    assert get(client, token(), path(**changes)).status_code == 400


def test_api_disabled_unpublished_and_partial_reads_have_explicit_status_codes(portal):
    client, token, _ = portal
    assert get(client, token(), path()).status_code == 503
    reader, _, _, _, _ = setup_reader()
    client.application.config["IQ_READ_PROVIDER"] = reader
    assert get(client, token(), path(configurationVersion="2")).status_code == 409
    assert get(client, token(), path(assetIds="missing-asset")).status_code == 404
    partial = get(client, token(), path(sourceFamilies="process,sentinel"))
    assert partial.status_code == 503 and partial.json["status"] == "partial"
    assert partial.json["sourceErrors"] == ["sentinel-not-configured"]
    assert partial.json["evidence"]["process"]
    reader.evidence.records["audit"] = []
    empty = get(client, token(), path(sourceFamilies="audit"))
    assert empty.status_code == 200 and empty.json["status"] == "partial"
    assert empty.json["coverage"][0]["status"] == "no-records-in-window"


def test_http_response_budget_measures_actual_json_including_serialization_overhead(portal):
    client, token, _ = portal
    reader, _, _, _, _ = setup_reader()
    body = read(reader, families=["process"])
    body["fixturePadding"] = ""
    with client.application.app_context():
        length = len(client.application.json.response(body).get_data())
    body["fixturePadding"] = "x" * (1_000_000 - length)
    client.application.config["IQ_READ_PROVIDER"] = SimpleNamespace(read=lambda *args: body)
    result = get(client, token(), path(sourceFamilies="process"))
    assert result.status_code == 200 and len(result.data) == 1_000_000
    body["fixturePadding"] += "x"
    rejected = get(client, token(), path(sourceFamilies="process"))
    assert rejected.status_code == 413 and "narrow the window" in rejected.json["error"]
