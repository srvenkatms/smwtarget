from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from target.evidence import UTILITY
from target.evidence_query import MonitorEvidence, SourceUnavailable
from target.iq import AssetNotFound, ContextUnavailable, CosmosContext, UtilityIQ
from test_evidence import WORKSPACE, process_row


def context_item(document=None):
    if document is None:
        document = json.loads((Path(__file__).resolve().parents[1] / "seed" / "context.json").read_text())
        document["validFrom"] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    digest = hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    return {"id": f"context-{document['version']}", **document, "sha256": digest, "_etag": "fixture-only"}


def sources(item=None, rows=None, failed=()):
    calls = []
    stored = context_item() if item is None else item
    def read_item(*, item, partition_key):
        calls.append(("cosmos-point-read", item, partition_key))
        return deepcopy(stored)
    monitor = MonitorEvidence(WORKSPACE, None)
    def query(family, minutes):
        calls.append(("kql-family", family, minutes))
        if family in failed:
            raise SourceUnavailable("Fixture source outage")
        return (rows or []) if family == "process" else []
    monitor.query = query
    provider = UtilityIQ(CosmosContext(SimpleNamespace(read_item=read_item)), monitor, WORKSPACE)
    return provider, calls


def test_cosmos_point_read_and_all_fixed_kql_families_form_cited_chronological_asset_history():
    now = datetime.now(timezone.utc)
    newer = process_row(now - timedelta(seconds=10), now)
    older = process_row(now - timedelta(minutes=7), now)
    provider, calls = sources(rows=[newer, older])
    body = provider.asset("tank-01", "1.0.0", 15)
    assert calls == [("cosmos-point-read", "context-1.0.0", UTILITY)] + [
        ("kql-family", family, 15) for family in ("process", "audit", "health", "hosts")]
    assert body["asset"]["id"] == "tank-01"
    assert body["relationships"] == [{"source": "pump-01", "type": "fills", "target": "tank-01"}]
    assert len(body["history"]) == 4 and len(body["citations"]) == 2
    assert {point["tag"] for point in body["history"]} == {"TankLevelPct", "ClResidual"}
    assert [point["observedAt"] for point in body["history"]] == [older[1]] * 2 + [newer[1]] * 2
    assert body["history"][0]["delivery"] == "delayed"
    assert all(point["simulation"] and point["mappingStatus"] == "review-required" for point in body["history"])
    assert all("payload" not in reference for reference in body["citations"])
    assert all(point["provenance"]["recordId"] == point["eventId"] for point in body["history"])
    assert body["context"]["approvalVerified"] is False
    assert body["context"]["activeVersionVerified"] is False
    assert all("top 250" in query and "ago(15m)" in query for query in body["queryPlan"]["kql"].values())


@pytest.mark.parametrize("damage", ["hash", "foreign-utility", "version", "future", "register", "label"])
def test_invalid_cosmos_context_fails_before_evidence_query(damage):
    item = context_item()
    if damage == "hash":
        item["sha256"] = "0" * 64
    elif damage == "foreign-utility":
        item["utilityId"] = "other"
    elif damage == "version":
        item["version"] = "2.0.0"
    elif damage == "future":
        item["validFrom"] = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    elif damage == "register":
        item["tags"][0]["register"] = 1
    else:
        item["entities"][0]["label"] = "x" * 201
    if damage != "hash":
        item["sha256"] = context_item({key: value for key, value in item.items()
                                     if key not in ("id", "sha256", "_etag")})["sha256"]
    provider, calls = sources(item=item)
    with pytest.raises(ValueError):
        provider.asset("tank-01", "1.0.0", 15)
    assert all(call[0] == "cosmos-point-read" for call in calls)


@pytest.mark.parametrize("asset,version,minutes", [
    ("tank-01", "latest", 15), ("tank-01", "1.0.0' OR true", 15),
    ("../tank-01", "1.0.0", 15), ("tank-01", "1.0.0", 61), ("tank-01", "1.0.0", True),
])
def test_invalid_lookup_rejected_before_any_store_read(asset, version, minutes):
    provider, calls = sources()
    with pytest.raises(ValueError):
        provider.asset(asset, version, minutes)
    assert calls == []


def test_missing_asset_does_not_query_monitor_or_invent_inventory():
    provider, calls = sources()
    with pytest.raises(AssetNotFound):
        provider.asset("other-tank", "1.0.0", 15)
    assert len(calls) == 1


def test_partial_source_failure_and_empty_history_do_not_become_healthy():
    provider, _ = sources(failed=("process",))
    body = provider.asset("tank-01", "1.0.0", 15)
    assert body["status"] == "partial" and body["sourceErrors"] == ["process"] and body["history"] == []
    provider, _ = sources()
    empty = provider.asset("tank-01", "1.0.0", 15)
    assert empty["status"] == "queried" and empty["history"] == []
    assert "healthy" not in json.dumps(empty)


def test_claimed_approval_is_not_authority_and_prevalidity_samples_are_not_effective_mappings():
    now = datetime.now(timezone.utc)
    item = context_item()
    document = {key: value for key, value in item.items() if key not in ("id", "sha256", "_etag")}
    document.update(status="approved", approvedBy="unverified-claim", approvalReference="unverified-reference",
                    validFrom=(now - timedelta(seconds=10)).isoformat())
    provider, _ = sources(item=context_item(document), rows=[process_row(now - timedelta(minutes=1), now)])
    body = provider.asset("tank-01", "1.0.0", 15)
    assert body["context"]["submittedReviewState"] == "approved"
    assert body["context"]["approvalVerified"] is False
    assert body["relationshipApprovalVerified"] is False
    assert all(point["mappingStatus"] == "outside-context-validity" for point in body["history"])


def test_duplicate_source_reference_fails_instead_of_duplicating_history():
    now = datetime.now(timezone.utc)
    row = process_row(now, now)
    provider, _ = sources(rows=[row])
    original = provider.evidence_source.snapshot
    def duplicated(minutes):
        body = original(minutes)
        body["records"].append(deepcopy(body["records"][0]))
        return body
    provider.evidence_source.snapshot = duplicated
    with pytest.raises(ContextUnavailable, match="Ambiguous"):
        provider.asset("tank-01", "1.0.0", 15)
