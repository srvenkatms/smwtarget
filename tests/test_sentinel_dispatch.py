import base64
from copy import deepcopy
from datetime import datetime, timezone
import json
from types import SimpleNamespace

import pytest

from target import sentinel_dispatch as d
from target.cyber_incident import SENTINEL_RESOURCE_ID, SentinelIncidentUnavailable

CASE = "2eb89109-2d72-4aeb-a751-7929fb245e7b"
OPERATION = "b9e936ad-46c5-4941-bdc9-cb9fbb0d65cf"
EXECUTION = "job-swutgt-sentinel-dispatch-abc1234"


def setup():
    body = {"schemaVersion": "1", "utilityId": "utility-demo-001",
            "incidentResourceId": SENTINEL_RESOURCE_ID + "/incidents/" + CASE, "playbookRunId": "085852323183479123"}
    class Storage:
        def __init__(self):
            self.values, self.messages = {}, []
            self.fail_queue = False

        def create(self, case, name, value):
            assert case == CASE
            if name in self.values:
                raise d.IntakeUnavailable("Existing reservation; inspect before retry")
            self.values[name] = deepcopy(value)

        def send(self, message):
            self.messages.append(message)
            if self.fail_queue:
                raise OSError("Uncertain queue transport")
            return {"status": "queue-accepted", "messageId": OPERATION}

    storage, sent = Storage(), []
    def send(entry):
        assert storage.values["reservation"]["status"] == "reserved-no-automatic-resend"
        sent.append(deepcopy(entry))
        return {"status": "submitted", "operationId": OPERATION, "serviceStatus": "Running"}
    sender = SimpleNamespace(host="acs-swutgt-test.communication.azure.com", send_cyber=send)
    source = SimpleNamespace(read=lambda case: {
        "resourceId": body["incidentResourceId"], "sourceVersion": '"native-version"',
        "severity": "medium", "title": "Target lab: repeated failed local HMI sign-ins"})
    dispatcher = d.SentinelDispatcher(storage, source, sender, execution_name=EXECUTION,
                                      clock=lambda: datetime(2026, 12, 18, tzinfo=timezone.utc))
    return dispatcher, storage, sent, body


def dispatch(dispatcher, body):
    return dispatcher.dispatch(base64.b64encode(json.dumps(body).encode()).decode("ascii"))


def test_native_delivery_reserves_email_before_send_and_retains_independent_queue_and_submission_proof():
    dispatcher, storage, sent, body = setup()
    result = dispatch(dispatcher, body)
    assert storage.messages == [body]
    assert storage.values["dispatch"]["dispatchExecutionName"] == EXECUTION
    assert storage.values["submission"]["status"] == "submitted-not-recipient-delivery"
    assert storage.values["submission"]["operationLocation"].endswith(OPERATION + "?api-version=2023-03-31")
    assert sent[0]["kind"] == "cybersecurity-initial" and "sourceKind" not in sent[0]
    assert "No compromise" in sent[0]["summary"] and result["recipientReceiptVerified"] is False


def test_dispatch_summary_passes_the_actual_email_sender_validation(monkeypatch):
    dispatcher, storage, _, body = setup()
    sender = d.AcsEmailSender(
        "https://acs-swutgt-test.communication.azure.com", None,
        sender_address="DoNotReply@11111111-1111-4111-8111-111111111111.azurecomm.net",
        recipient=d.RECIPIENT)
    requests = []

    def request(method, path, operation, value):
        assert storage.values["reservation"]["status"] == "reserved-no-automatic-resend"
        requests.append(value)
        return {"status": "submitted", "operationId": operation, "serviceStatus": "Running"}

    monkeypatch.setattr(sender, "_request", request)
    dispatcher.sender = sender
    dispatch(dispatcher, body)
    assert len(requests) == 1
    assert body["incidentResourceId"] in requests[0]["content"]["plainText"]
    assert storage.values["submission"]["status"] == "submitted-not-recipient-delivery"


@pytest.mark.parametrize("failure", ["native-unavailable", "different-native", "missing-version", "extra-payload"])
def test_unverified_native_incident_or_invalid_contract_has_no_notification_or_queue_side_effects(failure):
    dispatcher, storage, sent, body = setup()
    if failure == "extra-payload":
        body["image"] = "attacker/image"
    elif failure == "native-unavailable":
        dispatcher.source.read = lambda _: (_ for _ in ()).throw(SentinelIncidentUnavailable("unavailable"))
    else:
        incident = dispatcher.source.read(CASE)
        incident["resourceId" if failure == "different-native" else "sourceVersion"] = None
        dispatcher.source.read = lambda _: incident
    with pytest.raises((ValueError, SentinelIncidentUnavailable)):
        dispatch(dispatcher, body)
    assert not storage.messages and not storage.values and not sent


def test_queue_uncertainty_does_not_suppress_initial_notification_or_claim_job_success():
    dispatcher, storage, sent, body = setup()
    storage.fail_queue = True
    with pytest.raises(d.IntakeUnavailable, match="queue"):
        dispatch(dispatcher, body)
    assert len(sent) == 1 and storage.values["submission"]["status"] == "submitted-not-recipient-delivery"
    assert "dispatch" not in storage.values


@pytest.mark.parametrize("outcome", ["failed", "unknown"])
def test_unknown_or_failed_email_is_retained_and_never_automatically_resent(outcome):
    dispatcher, storage, sent, body = setup()
    def send(entry):
        sent.append(entry)
        return {"status": outcome, "operationId": OPERATION}
    dispatcher.sender.send_cyber = send
    with pytest.raises(d.IntakeUnavailable, match="notification"):
        dispatch(dispatcher, body)
    assert storage.values["submission"]["status"] == outcome
    assert storage.values["submission"]["serviceStatus"] is None
    assert storage.values["dispatch"]["status"] == "queue-accepted"
    with pytest.raises(d.IntakeUnavailable, match="notification"):
        dispatch(dispatcher, body)
    assert len(sent) == 1


def test_existing_reservation_cannot_resend_even_when_submission_receipt_is_missing():
    dispatcher, storage, sent, body = setup()
    storage.values["reservation"] = {"status": "uncertain-previous-send"}
    with pytest.raises(d.IntakeUnavailable, match="notification"):
        dispatch(dispatcher, body)
    assert not sent and storage.values["dispatch"]["status"] == "queue-accepted"


def test_delivery_transport_preserves_worker_boundary_and_validates_actual_queue_acceptance(monkeypatch):
    storage = d.DeliveryStorage("sttgtyrdoxikwabeak", None)
    calls = []
    def request(service, path, body, content_type):
        calls.append((service, path, body))
        return 201, f"<QueueMessagesList><QueueMessage><MessageId>{OPERATION}</MessageId></QueueMessage></QueueMessagesList>".encode()
    monkeypatch.setattr(storage, "request", request)
    _, _, _, body = setup()
    assert storage.send(body) == {"status": "queue-accepted", "messageId": OPERATION}
    assert calls[0][:2] == ("queue", "/sentinel-dispatch/messages?messagettl=-1")
    encoded = d.fromstring(calls[0][2]).findtext("MessageText")
    assert json.loads(base64.b64decode(encoded)) == body
    monkeypatch.undo()
    with pytest.raises(ValueError, match="Only bounded"):
        storage.request("blob", "/sentinel-iq/forbidden.json", b"{}", "application/json")
    monkeypatch.setattr(storage, "request", lambda *_: (201, b"<QueueMessagesList/>"))
    with pytest.raises(d.IntakeUnavailable, match="could not be verified"):
        storage.send(body)
