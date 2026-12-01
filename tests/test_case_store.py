from copy import deepcopy
import hashlib
import json
from pathlib import Path
from unittest.mock import create_autospec

from azure.core.exceptions import AzureError
from azure.cosmos import ContainerProxy
from azure.cosmos.exceptions import CosmosResourceExistsError
import pytest

from target.case_store import CaseConflict, CaseStorageUnavailable, CosmosDraftStore
from target.evidence import UTILITY, normalize
from test_case_handoff import CASE, NOW, WORKSPACE, request_body
from test_evidence import process_row


def container():
    proxy = create_autospec(ContainerProxy, instance=True)
    proxy.create_item.side_effect = lambda *, body: {**deepcopy(body), "_etag": "fixture", "_ts": 1}
    return proxy


def test_create_is_one_sdk_item_with_minimized_packet_and_hash_bound_creation_audit(request_body):
    proxy = container()
    receipt = CosmosDraftStore(proxy, WORKSPACE).create(request_body, NOW)
    item = proxy.create_item.call_args.kwargs["body"]
    packet = json.loads(item["packetJson"])
    proxy.create_item.assert_called_once()
    assert item["id"] == f"case-draft-{CASE}" and item["utilityId"] == UTILITY
    assert item["creationAudit"]["draftContentSha256"] == packet["contentSha256"]
    assert item["creationAudit"]["actorId"] is None
    assert item["creationAudit"]["reviewAuthority"] == "unavailable"
    assert item["admission"] == {"runtimeWritePolicy": "unavailable", "retentionPolicy": "unresolved"}
    assert "ttl" not in item and "fixture-only-person" not in json.dumps(item)
    assert "payload" not in packet["draft"]["citations"][0]
    body = {key: value for key, value in item.items() if key != "envelopeSha256"}
    assert item["envelopeSha256"] == hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    assert receipt["envelopeSha256"] == item["envelopeSha256"] and receipt["storageOutcome"] == "created"
    for method in ("upsert_item", "replace_item", "delete_item", "read_item", "query_items"):
        getattr(proxy, method).assert_not_called()


def test_version_two_uses_existing_impact_builder_without_approval_or_raw_payload(request_body):
    request_body["records"] = [normalize(process_row(NOW, NOW), WORKSPACE, NOW)]
    context = json.loads((Path(__file__).resolve().parents[1] / "seed" / "context.json").read_text())
    proxy = container()
    CosmosDraftStore(proxy, WORKSPACE).create(request_body, NOW, context)
    draft = json.loads(proxy.create_item.call_args.kwargs["body"]["packetJson"])["draft"]
    assert draft["schemaVersion"] == "2" and draft["state"] == "draft"
    assessment = draft["utilityImpactAssessment"]
    assert len(assessment["observations"]) == 2 and assessment["confirmedUtilityImpact"] is False
    assert assessment["context"]["approvalVerified"] is False
    assert "payload" not in draft["citations"][0]


@pytest.mark.parametrize("damage", ["workspace", "approval", "actor", "retention", "packet", "empty", "foreign-record"])
def test_unsupported_scope_authority_policy_or_packet_input_never_writes(request_body, damage):
    if damage == "workspace":
        request_body["workspaceId"] = CASE
    elif damage in ("approval", "actor", "retention"):
        request_body[damage] = "unapproved-input"
    elif damage == "packet":
        request_body = {"contentSha256": "0" * 64, "draft": {}}
    elif damage == "empty":
        request_body["records"] = []
    else:
        request_body["records"][0]["utilityId"] = "another-utility"
    proxy = container()
    with pytest.raises(ValueError):
        CosmosDraftStore(proxy, WORKSPACE).create(request_body, NOW)
    proxy.create_item.assert_not_called()


def test_same_id_collision_never_overwrites_or_returns_existing_as_success(request_body):
    proxy = container()
    stored = {}
    def create(*, body):
        if body["id"] in stored:
            raise CosmosResourceExistsError(status_code=409, message="fixture collision")
        stored[body["id"]] = deepcopy(body)
        return deepcopy(body)
    proxy.create_item.side_effect = create
    store = CosmosDraftStore(proxy, WORKSPACE)
    store.create(request_body, NOW)
    original = deepcopy(stored)
    for changed in (False, True):
        if changed:
            request_body["summary"] += " changed"
        with pytest.raises(CaseConflict):
            store.create(request_body, NOW)
        assert stored == original
    proxy.upsert_item.assert_not_called()
    proxy.replace_item.assert_not_called()
    proxy.read_item.assert_not_called()


@pytest.mark.parametrize("failure", [
    "transport", "mutated-response", "unknown-field", "missing-response", "numeric-boolean", "non-json",
])
def test_uncertain_or_corrupt_creation_is_not_a_success_receipt(request_body, failure):
    proxy = container()
    def create(*, body):
        if failure == "transport":
            raise AzureError("fixture uncertain create")
        if failure == "missing-response":
            return None
        if failure == "unknown-field":
            return {**body, "unexpectedAuthority": "approved"}
        if failure == "numeric-boolean":
            packet = json.loads(body["packetJson"])
            packet["draft"]["sourceAuthenticityVerified"] = 0
            body["packetJson"] = json.dumps(packet, sort_keys=True, separators=(",", ":"), allow_nan=False)
            return body
        if failure == "non-json":
            return {**body, "bad": {object()}}
        body["creationAudit"]["actorAuthority"] = "approved"
        return body
    proxy.create_item.side_effect = create
    with pytest.raises(CaseStorageUnavailable):
        CosmosDraftStore(proxy, WORKSPACE).create(request_body, NOW)
    proxy.create_item.assert_called_once()
    proxy.read_item.assert_not_called()


def test_canonical_packet_text_preserves_numeric_hash_through_document_normalization(request_body):
    row = process_row(NOW, NOW)
    values = json.loads(row[5])
    values.update(TankLevelPct=10.0, ClResidual=4.0)
    row[5] = json.dumps(values)
    request_body["records"] = [normalize(row, WORKSPACE, NOW)]
    context = json.loads((Path(__file__).resolve().parents[1] / "seed" / "context.json").read_text())
    proxy = container()
    def normalized_create(*, body):
        def normalize_numbers(value):
            if isinstance(value, float) and value.is_integer():
                return int(value)
            if isinstance(value, dict):
                return {key: normalize_numbers(item) for key, item in value.items()}
            if isinstance(value, list):
                return [normalize_numbers(item) for item in value]
            return value
        return normalize_numbers(deepcopy(body))
    proxy.create_item.side_effect = normalized_create
    receipt = CosmosDraftStore(proxy, WORKSPACE).create(request_body, NOW, context)
    packet = json.loads(proxy.create_item.call_args.kwargs["body"]["packetJson"])
    assert all(type(item["value"]) is float for item in packet["draft"]["utilityImpactAssessment"]["observations"])
    assert hashlib.sha256(json.dumps(packet["draft"], sort_keys=True, separators=(",", ":"),
                                    allow_nan=False).encode()).hexdigest() == receipt["draftContentSha256"]
