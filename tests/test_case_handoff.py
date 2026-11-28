from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json

import pytest

from target.case_handoff import MAX_INPUT_BYTES, build_draft, main
from target.evidence import VM_IDS, normalize

NOW = datetime(2026, 11, 27, 1, tzinfo=timezone.utc)
WORKSPACE = "11111111-1111-4111-8111-111111111111"
CASE = "22222222-2222-4222-8222-222222222222"
EVENT = "33333333-3333-4333-8333-333333333333"


@pytest.fixture
def request_body():
    observed = (NOW - timedelta(minutes=7)).isoformat()
    record = normalize([EVENT, observed, NOW.isoformat(), "hmi", "hmi-audit", json.dumps({
        "actor": "fixture-only-person", "session": "fixture-session", "path": "/setpoint",
        "method": "POST", "result": "intent", "source": "10.250.0.2",
        "requestId": EVENT, "action": {"tag": "ClDoseSetpoint", "value": 1.3},
    }), ""], WORKSPACE, NOW)
    return {"caseId": CASE, "workspaceId": WORKSPACE, "title": "Fixture-only draft",
            "summary": "Test data, not a genuine investigation or approved impact assessment.",
            "records": [record]}


def test_draft_minimizes_evidence_and_binds_exact_unreviewed_content(request_body):
    packet = build_draft(request_body, NOW)
    body = packet["draft"]
    item = body["citations"][0]
    assert item["provenance"] == request_body["records"][0]["provenance"]
    assert item["freshness"] == "stale" and item["delivery"] == "delayed"
    assert "payload" not in item and "fixture-only-person" not in json.dumps(body)
    assert body["state"] == "draft" and body["humanReview"] == "required"
    assert body["sourceAuthenticityVerified"] is False
    assert body["perceptionFindingVerified"] is False
    assert body["externalSharingAuthorized"] is False and body["delivery"] == "not-performed"
    expected = hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    assert packet["contentSha256"] == expected
    request_body["summary"] += " Changed."
    assert build_draft(request_body, NOW)["contentSha256"] != expected


@pytest.mark.parametrize("mutation", [
    "utility", "workspace", "asset", "record-id", "table", "finding", "approval",
    "empty", "duplicate", "oversized", "future", "spoofed-field", "invalid-kind",
])
def test_draft_rejects_missing_or_foreign_provenance_and_unsupported_claims(request_body, mutation):
    record = request_body["records"][0]
    if mutation == "utility":
        record["utilityId"] = "another-utility"
    elif mutation == "workspace":
        record["provenance"]["workspaceId"] = CASE
    elif mutation == "asset":
        record["sourceAssetId"] = "unreviewed-asset"
    elif mutation == "record-id":
        record["provenance"]["recordId"] = CASE
    elif mutation == "table":
        record["provenance"]["table"] = "unapproved-table"
    elif mutation == "finding":
        record["kind"] = "perception-finding"
    elif mutation == "approval":
        request_body["approved"] = True
    elif mutation == "empty":
        request_body["records"] = []
    elif mutation == "duplicate":
        request_body["records"].append(deepcopy(record))
    elif mutation == "oversized":
        request_body["records"] *= 101
    elif mutation == "future":
        record["observedAt"] = (NOW + timedelta(minutes=2)).isoformat()
    elif mutation == "spoofed-field":
        record["genuineFindingVerified"] = True
    else:
        record["kind"] = []
    with pytest.raises(ValueError):
        build_draft(request_body, NOW)


def test_recomputed_freshness_does_not_trust_supplied_health_claims(request_body):
    record = request_body["records"][0]
    record.update(freshness="fresh", delivery="timely")
    item = build_draft(request_body, NOW)["draft"]["citations"][0]
    assert item["freshness"] == "stale" and item["delivery"] == "delayed"


def test_owned_host_citation_keeps_original_locator_without_raw_host_payload(request_body):
    request_body["records"] = [normalize([
        "a" * 64, NOW.isoformat(), NOW.isoformat(), "operator", "windows-event",
        '{"eventId":4624}', VM_IDS["operator"],
    ], WORKSPACE, NOW)]
    item = build_draft(request_body, NOW)["draft"]["citations"][0]
    assert item["provenance"]["table"] == "Event" and item["provenance"]["recordId"] == "a" * 64
    assert item["sourceAssetId"] == VM_IDS["operator"] and "payload" not in item


def test_cli_saves_offline_draft_and_refuses_to_overwrite_existing_content(request_body, tmp_path):
    source, destination = tmp_path / "input.json", tmp_path / "draft.json"
    source.write_text(json.dumps(request_body))
    main(["--input", str(source), "--output", str(destination)])
    saved = destination.read_bytes()
    assert json.loads(saved)["draft"]["state"] == "draft"
    with pytest.raises(SystemExit):
        main(["--input", str(source), "--output", str(destination)])
    assert destination.read_bytes() == saved


def test_cli_rejects_duplicate_json_fields_before_writing(tmp_path):
    source, destination = tmp_path / "input.json", tmp_path / "draft.json"
    source.write_text('{"caseId":"first","caseId":"second"}')
    with pytest.raises(SystemExit):
        main(["--input", str(source), "--output", str(destination)])
    assert not destination.exists()


def test_cli_enforces_actual_input_byte_limit_before_writing(tmp_path):
    source, destination = tmp_path / "input.json", tmp_path / "draft.json"
    source.write_bytes(b" " * (MAX_INPUT_BYTES + 1))
    with pytest.raises(SystemExit):
        main(["--input", str(source), "--output", str(destination)])
    assert not destination.exists()
