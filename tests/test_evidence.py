from datetime import datetime, timedelta, timezone
import json
import uuid

import pytest

from target.evidence import METRICS, PortalSettings, UTILITY, VM_IDS, normalize, response

NOW = datetime(2026, 11, 27, 1, tzinfo=timezone.utc)
WORKSPACE = "11111111-1111-4111-8111-111111111111"
ACTOR = "22222222-2222-4222-8222-222222222222"


def process_row(observed=NOW, ingested=NOW):
    values = dict.fromkeys(METRICS, 0.0)
    values.update(TankLevelPct=62.4, ClResidual=1.22, ClDoseSetpoint=1.2, DoseRate=1.2, PumpState=1)
    return [str(uuid.uuid4()), observed.isoformat(), ingested.isoformat(),
            "plant", "process", json.dumps(values), ""]


def settings():
    return PortalSettings(
        "33333333-3333-4333-8333-333333333333",
        "44444444-4444-4444-8444-444444444444",
        WORKSPACE, "https://portal.platform.swutgt.internal", {ACTOR: [UTILITY]})


def test_snapshot_preserves_provenance_timestamps_and_simulation_without_inventing_findings():
    record = normalize(process_row(), WORKSPACE, NOW)
    body = response([record], WORKSPACE, 15, NOW, set())
    assert body["process"]["payload"]["ClResidual"] == 1.22
    assert record["sourceKind"] == "SimulatedProcess"
    assert record["provenance"] == {"service": "AzureMonitor", "workspaceId": WORKSPACE,
                                     "table": "TargetEvidence_CL", "recordId": record["eventId"]}
    assert record["replayStatus"] == "unknown"
    assert body["health"][0]["status"] == "fresh"
    assert body["health"][1]["status"] == "no-records-in-window"
    assert {c["source"]: c["status"] for c in body["coverage"]}["Perception"] == "unavailable"
    assert body["assetContext"]["status"] == "review-required"


def test_stale_delayed_and_failed_collection_are_not_live_or_healthy():
    row = process_row(NOW - timedelta(minutes=7), NOW)
    record = normalize(row, WORKSPACE, NOW)
    assert record["freshness"] == "stale" and record["delivery"] == "delayed"
    fresh = normalize(process_row(NOW - timedelta(seconds=10)), WORKSPACE, NOW)
    error = normalize([str(uuid.uuid4()), NOW.isoformat(), NOW.isoformat(), "edge",
                       "collection-error", '{"source":"plant"}', ""], WORKSPACE, NOW)
    body = response([fresh, error], WORKSPACE, 15, NOW, set())
    assert body["health"][0]["status"] == "collection-error"
    assert response([], WORKSPACE, 15, NOW, {"process"})["health"][0]["status"] == "unavailable"


@pytest.mark.parametrize("mutation", ["missing-tag", "nan", "boolean", "invalid-mode", "wrong-source", "future", "no-timezone"])
def test_process_contract_rejects_corruption(mutation):
    row = process_row()
    payload = json.loads(row[5])
    if mutation == "missing-tag":
        del payload["ClResidual"]
    elif mutation == "nan":
        payload["ClResidual"] = float("nan")
    elif mutation == "boolean":
        payload["TankLevelPct"] = True
    elif mutation == "invalid-mode":
        payload["Mode"] = .5
    elif mutation == "wrong-source":
        row[3] = "other-utility"
    elif mutation == "future":
        row[1] = (NOW + timedelta(minutes=2)).isoformat()
    else:
        row[1] = "2026-11-27T01:00:00"
    row[5] = json.dumps(payload)
    with pytest.raises(ValueError):
        normalize(row, WORKSPACE, NOW)


def test_hmi_audit_is_genuine_application_evidence_not_native_identity_evidence():
    payload = {"actor": "named-human", "session": "session-reference", "path": "/setpoint",
               "method": "POST", "result": "intent", "source": "10.250.0.2",
               "requestId": str(uuid.uuid4()), "action": {"tag": "ClDoseSetpoint", "value": 1.3}}
    row = [str(uuid.uuid4()), NOW.isoformat(), NOW.isoformat(), "hmi", "hmi-audit", json.dumps(payload), ""]
    record = normalize(row, WORKSPACE, NOW)
    assert record["sourceKind"] == "HmiAudit"
    assert record["payload"]["result"] == "intent"
    payload["password"] = "must-not-be-accepted"
    row[5] = json.dumps(payload)
    with pytest.raises(ValueError, match="shape"):
        normalize(row, WORKSPACE, NOW)


def test_native_resource_scope_is_checked_independently_of_payload():
    row = ["a" * 64, NOW.isoformat(), NOW.isoformat(), "operator", "windows-event",
           '{"eventId":4624}', VM_IDS["operator"]]
    assert normalize(row, WORKSPACE, NOW)["sourceKind"] == "AzureMonitorHost"
    row[6] = VM_IDS["plant"]
    with pytest.raises(ValueError, match="scope"):
        normalize(row, WORKSPACE, NOW)


def test_non_string_cloud_identifiers_are_explicit_contract_failures():
    row = process_row()
    row[0] = 42
    with pytest.raises(ValueError, match="shape"):
        normalize(row, WORKSPACE, NOW)


@pytest.mark.parametrize("field,value", [
    ("origin", "http://localhost"), ("origin", "https://public.example.com"),
    ("readers", {}), ("readers", {ACTOR: ["other-utility"]}),
    ("readers", {"role:Target.Approver": [UTILITY]}),
    ("readers", {"role:Target.ApproverPublisher": ["other-utility"]}),
])
def test_deployment_config_rejects_public_origin_or_unscoped_readers(field, value):
    values = vars(settings()).copy()
    values[field] = value
    with pytest.raises(ValueError):
        PortalSettings(**values)


def test_publisher_evidence_binding_preserves_explicit_reader_scope():
    readers = {**settings().readers, "role:Target.ApproverPublisher": [UTILITY]}
    assert PortalSettings(**{**vars(settings()), "readers": readers}).readers == readers
