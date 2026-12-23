import base64
from copy import deepcopy
from datetime import datetime, timezone
import json
from types import SimpleNamespace

import pytest

from target import sentinel_worker as s

CASE = "2eb89109-2d72-4aeb-a751-7929fb245e7b"
ALERT = "155927e1-9c64-4ab1-955d-a5a2ada5e933"
NOW = datetime(2026, 12, 17, 22, 30, tzinfo=timezone.utc)


def message(**changes):
    value = {"schemaVersion": "1", "utilityId": "utility-demo-001",
             "incidentResourceId": s.SENTINEL_RESOURCE_ID + "/incidents/" + CASE,
             "playbookRunId": "085852323183479123"}
    value.update(changes)
    return {"MessageId": "4daa3f0b-bded-412c-a147-858c2acb402e", "PopReceipt": "opaque+receipt=",
            "DequeueCount": "1", "MessageText": base64.b64encode(json.dumps(value).encode()).decode()}


class Storage:
    def __init__(self):
        self.blobs, self.acknowledged, self.next, self.monitoring = {}, [], None, []

    def create(self, name, value):
        return deepcopy(self.blobs.setdefault(name, deepcopy(value)))

    def acknowledge(self, msg):
        self.acknowledged.append(msg["MessageId"])

    def receive(self):
        return self.next

    def send_monitoring(self, reference):
        self.monitoring.append(deepcopy(reference))
        return "01807c0c-6ba9-4584-a991-85379e80ab47"

    def failed_attempts(self, msg):
        prefix = f"failures/{msg['MessageId']}/"
        self.create(prefix + msg["DequeueCount"] + ".json", {"failedReceive": msg["DequeueCount"]})
        return sum(name.startswith(prefix) for name in self.blobs)


class Index:
    def __init__(self):
        self.saved = {}

    def save(self, case_id, key, receipt):
        assert self.saved.setdefault((case_id, key), deepcopy(receipt)) == receipt


def worker():
    storage, index = Storage(), Index()
    native = {
        "incident": {"incidentId": CASE, "sourceVersion": '"native-etag"'},
        "alerts": [{"id": ALERT}], "entities": [],
        "activityStart": "2026-12-17T22:00:00+00:00",
        "activityEnd": "2026-12-17T22:00:20+00:00",
    }
    calls = []

    def read(*args):
        calls.append(args)
        return {"sourceErrors": [], "context": {"approvalVerified": True},
                "request": {"start": args[-2], "end": args[-1]},
                "evidence": {"process": [{"eventId": "plant-record"}], "audit": [], "health": []}}

    context = SimpleNamespace(read_binding=lambda *_: {"configuration": {
        "contentSha256": "a" * 64, "configuration": {"assets": [{"id": "tank-01"}]}}})
    result = s.SentinelWorker(storage, SimpleNamespace(read=lambda _: deepcopy(native)),
                             SimpleNamespace(context=context, read=read), index, {
                                 "configurationVersion": 3, "configurationSha256": "a" * 64,
                                 "settleSeconds": 120,
                             }, clock=lambda: NOW)
    return result, storage, index, calls


@pytest.mark.parametrize("changes", [
    {"utilityId": "other"}, {"schemaVersion": "2"},
    {"incidentResourceId": "https://attacker.example/incidents/" + CASE},
    {"incidentResourceId": s.SENTINEL_RESOURCE_ID + "/incidents/" + CASE + "/alerts"},
    {"playbookRunId": "../another"}, {"unexpected": True},
])
def test_dispatch_rejects_scope_and_injected_fields(changes):
    with pytest.raises(ValueError):
        s.decode_message(message(**changes)["MessageText"])


@pytest.mark.parametrize("value", ["not-base64!", "", "x" * 16001])
def test_dispatch_rejects_invalid_and_oversized_encoding(value):
    with pytest.raises(ValueError):
        s.decode_message(value)


def test_native_findings_and_plant_iq_are_saved_before_acknowledgement():
    runtime, storage, index, calls = worker()
    receipt = runtime.process(message())
    assert len(index.saved) == 1
    assert calls[0][-2:] == ("2026-12-17T21:50:00+00:00", "2026-12-17T22:05:20+00:00")
    packet = next(value for name, value in storage.blobs.items() if name.startswith("packets/"))
    assert packet["nativeFindings"]["incident"]["incidentId"] == CASE
    assert packet["utilityIQ"]["evidence"]["process"][0]["eventId"] == "plant-record"
    assert packet["status"] == "awaiting-native-review"
    assert receipt["requiresHumanReview"] and receipt["modelInvoked"] is False
    assert storage.acknowledged == [message()["MessageId"]]


def test_duplicate_delivery_keeps_original_packet_and_case_index():
    runtime, storage, index, _ = worker()
    first = runtime.process(message())
    second = runtime.process(message(playbookRunId="different-native-run"))
    assert first == second
    assert len(storage.blobs) == 3 and len(index.saved) == 1
    assert storage.monitoring[0] == storage.monitoring[1]
    assert second["playbookRunId"] == "085852323183479123"


def test_after_window_and_ingestion_allowance_are_not_short_circuited():
    runtime, storage, index, calls = worker()
    runtime.clock = lambda: datetime(2026, 12, 17, 22, 7, tzinfo=timezone.utc)
    with pytest.raises(s.Deferred):
        runtime.process(message())
    assert not calls and not index.saved and not storage.blobs and not storage.acknowledged


def test_policy_hash_mismatch_cannot_save_or_acknowledge_work():
    runtime, storage, index, calls = worker()
    runtime.configuration["configurationSha256"] = "b" * 64
    with pytest.raises(ValueError, match="Published policy"):
        runtime.process(message())
    assert not calls and not storage.blobs and not index.saved and not storage.acknowledged


def test_partial_iq_source_does_not_become_successful_receipt():
    runtime, storage, index, _ = worker()
    runtime.iq.read = lambda *_: {"sourceErrors": ["process-unavailable"], "context": {"approvalVerified": True}}
    with pytest.raises(s.IntakeUnavailable):
        runtime.process(message())
    assert not index.saved and not storage.acknowledged


def test_index_failure_retains_queue_and_immutable_packet_for_safe_redelivery():
    runtime, storage, index, _ = worker()
    original = index.save
    index.save = lambda *_: (_ for _ in ()).throw(s.IntakeUnavailable("index unavailable"))
    with pytest.raises(s.IntakeUnavailable):
        runtime.process(message())
    assert len(storage.blobs) == 2 and not storage.acknowledged
    index.save = original
    assert runtime.process(message())["status"] == "iq-evidence-saved"
    assert len(storage.blobs) == 3 and len(index.saved) == 1


def test_monitoring_handoff_follows_packet_receipt_and_case_index_before_intake_ack():
    runtime, storage, index, _ = worker()
    def send(reference):
        assert len(index.saved) == 1 and not storage.acknowledged
        assert reference["packetBlob"].removeprefix(s.CONTAINER + "/") in storage.blobs
        assert reference["packetBlob"].replace(s.CONTAINER + "/packets/", "receipts/") in storage.blobs
        assert any(name.startswith("monitoring-outbox/") for name in storage.blobs)
        storage.monitoring.append(reference)
    storage.send_monitoring = send
    runtime.process(message())
    assert len(storage.monitoring) == len(storage.acknowledged) == 1


def test_monitoring_queue_failure_is_retried_without_replacing_saved_packet_or_index():
    runtime, storage, index, _ = worker()
    send = storage.send_monitoring
    storage.send_monitoring = lambda _: (_ for _ in ()).throw(s.IntakeUnavailable("queue unavailable"))
    with pytest.raises(s.IntakeUnavailable, match="queue unavailable"):
        runtime.process(message())
    original = deepcopy(storage.blobs)
    assert len(index.saved) == 1 and not storage.acknowledged
    storage.send_monitoring = send
    runtime.process(message())
    assert storage.blobs == original and len(index.saved) == 1
    assert len(storage.monitoring) == len(storage.acknowledged) == 1


def test_poison_message_is_archived_as_failure_not_silently_discarded():
    runtime, storage, _, _ = worker()
    for count in range(1, 6):
        storage.next = {**message(utilityId="unowned"), "DequeueCount": str(count)}
        with pytest.raises(ValueError):
            runtime.tick()
    held = next(value for key, value in storage.blobs.items() if key.startswith("quarantine/"))
    assert held["status"] == "held-for-operator"
    assert len(storage.acknowledged) == 1


def test_deferred_message_is_not_quarantined_even_after_many_receives():
    runtime, storage, _, _ = worker()
    runtime.clock = lambda: datetime(2026, 12, 17, 22, 1, tzinfo=timezone.utc)
    storage.next = {**message(), "DequeueCount": "9"}
    assert runtime.tick() is None
    assert not storage.blobs and not storage.acknowledged
    runtime.clock = lambda: NOW
    runtime.native.read = lambda _: (_ for _ in ()).throw(s.IntakeUnavailable("temporary outage"))
    storage.next["DequeueCount"] = "10"
    with pytest.raises(s.IntakeUnavailable):
        runtime.tick()
    assert len(storage.blobs) == 1
    assert not storage.acknowledged and not any(name.startswith("quarantine/") for name in storage.blobs)


def test_native_failure_history_counts_failures_not_deferred_queue_receives():
    storage = s.PrivateStorage("sttgtyrdoxikwabeak", None)
    msg = {**message(), "DequeueCount": "10"}
    name = f"failures/{msg['MessageId']}/10.json"
    saved = []
    storage.create = lambda key, value: saved.append((key, value))
    storage.request = lambda *_: (200, (
        "<EnumerationResults><Blobs><Blob><Name>" + name
        + "</Name></Blob></Blobs><NextMarker /></EnumerationResults>").encode())
    assert storage.failed_attempts(msg) == 1
    assert saved == [(name, {"messageId": msg["MessageId"], "failedReceive": "10"})]


def native_source():
    source = s.FullSentinelSource(None, clock=lambda: NOW)
    source.metadata = SimpleNamespace(read=lambda _: {"incidentId": CASE, "sourceVersion": '"version"'})
    alert = {
        "id": s.SENTINEL_RESOURCE_ID + "/Entities/" + ALERT,
        "type": "Microsoft.SecurityInsights/Entities", "kind": "SecurityAlert",
        "properties": {"systemAlertId": ALERT, "startTimeUtc": "2026-12-17T22:00:00Z",
                       "endTimeUtc": "2026-12-17T22:00:20Z"},
    }
    data = {"alerts": {"value": [alert]}, "entities": {"entities": [], "metaData": []}}
    source._request = lambda _, family: deepcopy(data[family])
    return source, data


def test_native_enrichment_preserves_actual_alerts_and_empty_entity_coverage():
    source, data = native_source()
    result = source.read(CASE)
    assert result["alerts"] == data["alerts"]["value"] and result["entities"] == []
    assert result["activityEnd"] == "2026-12-17T22:00:20+00:00"


@pytest.mark.parametrize("family,changes", [
    ("alerts", {"nextLink": "https://other.example/"}),
    ("entities", {"nextLink": "https://other.example/"}),
    ("alerts", {"value": []}),
])
def test_native_enrichment_refuses_partial_or_empty_alert_results(family, changes):
    source, data = native_source()
    data[family].update(changes)
    with pytest.raises(ValueError):
        source.read(CASE)


def test_native_version_change_cannot_mix_incident_and_alert_snapshots():
    source, _ = native_source()
    versions = iter([{"sourceVersion": '"one"'}, {"sourceVersion": '"two"'}])
    source.metadata.read = lambda _: next(versions)
    with pytest.raises(s.IntakeUnavailable, match="changed"):
        source.read(CASE)


def test_private_storage_does_not_acquire_token_if_private_address_check_fails(monkeypatch):
    calls = []

    class Connection:
        def __init__(self, *_args, **_kwargs):
            pass

        def connect(self):
            raise s.SourceUnavailable("public DNS")

        def close(self):
            pass

    monkeypatch.setattr(s, "PrivateConnection", Connection)
    storage = s.PrivateStorage("sttgtyrdoxikwabeak", SimpleNamespace(get_token=lambda *_: calls.append("token")))
    with pytest.raises(s.SourceUnavailable):
        storage.request("blob", "GET", "/sentinel-iq/receipts/example.json")
    assert calls == []


def test_immutable_packet_is_never_overwritten_on_conflict():
    storage = s.PrivateStorage("sttgtyrdoxikwabeak", None)
    calls = []

    def request(service, method, path, **kwargs):
        calls.append((service, method, kwargs))
        return (412, b"") if method == "PUT" else (200, b'{"saved":"original"}')

    storage.request = request
    assert storage.create("packets/test.json", {"saved": "new"}) == {"saved": "original"}
    assert calls[0][2]["headers"] == {"If-None-Match": "*"}
    assert [item[1] for item in calls] == ["PUT", "GET"]


def test_runtime_binding_requires_actual_reviewed_policy_and_is_idempotent():
    policy = {"id": "test-reviewed-configuration"}
    digest = s.configuration_digest(policy)
    joined = {"context": {"approvalVerified": True}, "configuration": {
        "version": 3, "contentSha256": digest, "configuration": policy}}
    context = SimpleNamespace(read_binding=lambda *_: deepcopy(joined))
    storage = Storage()
    cfg = {"configurationVersion": 3, "configurationSha256": digest}
    first = s.publish_runtime_binding(storage, context, cfg)
    assert first["policy"] == policy
    assert s.publish_runtime_binding(storage, context, cfg) == first
    joined["context"]["approvalVerified"] = False
    with pytest.raises(ValueError, match="reviewed"):
        s.publish_runtime_binding(storage, context, cfg)
