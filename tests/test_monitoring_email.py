import json
from types import SimpleNamespace

import pytest

from target.evidence import UTILITY
from target.monitoring_email import AcsEmailSender, RECIPIENT

ENDPOINT = "https://acs-swutgt-fixture.communication.azure.com"
SENDER = "DoNotReply@fixture.azurecomm.net"


def sender(monkeypatch, *, status=202, state="Running", damage=None):
    calls = []
    control = {}
    def request(method, path, body=None, headers=None):
        control["id"] = headers["Operation-Id"]
        calls.append((method, path, json.loads(body) if body else None))
        if damage == "timeout":
            raise TimeoutError("Fixture unknown send")
    def read(bound):
        if damage == "oversized":
            return b"x" * 16001
        return json.dumps({"id": "foreign" if damage == "foreign" else control["id"], "status": state}).encode()
    transport = SimpleNamespace(connect=lambda: calls.append("TLS"), request=request,
        getresponse=lambda: SimpleNamespace(status=status, read=read), close=lambda: calls.append("close"))
    monkeypatch.setattr("target.monitoring_email.http.client.HTTPSConnection", lambda *a, **k: transport)
    credential = SimpleNamespace(get_token=lambda scope: calls.append(scope) or SimpleNamespace(token="fixture"))
    return AcsEmailSender(ENDPOINT, credential, sender_address=SENDER, recipient=RECIPIENT), calls


def submit(client, **changes):
    return client.submit(**{"notification_id": "notification-1", "concern_id": "concern-1",
        "utility": UTILITY, "recipient": RECIPIENT, "summary": "Fixture concern; human review required.",
        "severity": "medium", **changes})


def test_submission_uses_managed_identity_exact_recipient_and_stable_operation_never_delivered(monkeypatch):
    client, calls = sender(monkeypatch)
    result = submit(client)
    assert result["status"] == "submitted"
    assert calls[:2] == ["TLS", "https://communication.azure.com/.default"]
    method, path, body = calls[2]
    assert (method, path) == ("POST", "/emails:send?api-version=2023-03-31")
    assert body["recipients"] == {"to": [{"address": RECIPIENT}]}
    assert "html" not in body["content"] and "Preliminary" in body["content"]["plainText"]
    assert submit(client)["operationId"] == result["operationId"]


@pytest.mark.parametrize("changes", [{"recipient": "other@example.com"}, {"utility": "utility-02"},
                                      {"severity": "none"}])
def test_foreign_recipient_scope_or_nonconcern_cannot_send(monkeypatch, changes):
    client, calls = sender(monkeypatch)
    with pytest.raises(ValueError):
        submit(client, **changes)
    assert calls == []


@pytest.mark.parametrize("damage", ["timeout", "oversized", "foreign"])
def test_ambiguous_submission_is_held_unknown_not_retried_or_called_delivered(monkeypatch, damage):
    client, calls = sender(monkeypatch, damage=damage)
    assert submit(client)["status"] == "unknown"
    assert len([c for c in calls if isinstance(c, tuple)]) == 1


def test_service_send_success_is_not_recipient_delivery(monkeypatch):
    client, _ = sender(monkeypatch, status=200, state="Succeeded")
    assert client.status("00000000-0000-4000-8000-000000000001") == {
        "status": "submitted", "operationId": "00000000-0000-4000-8000-000000000001", "serviceStatus": "Succeeded"}


def test_server_owned_uuid_ids_are_not_mistaken_for_utility_identifiers(monkeypatch):
    client, _ = sender(monkeypatch)
    assert submit(client, notification_id="00000000-0000-4000-8000-000000000001",
                  concern_id="00000000-0000-4000-8000-000000000002")["status"] == "submitted"


def test_durable_sender_adapter_preserves_actual_severity_and_cited_observation(monkeypatch):
    client, calls = sender(monkeypatch)
    entry = {"messageId": "notification-1", "concernId": "concern-1", "utilityId": UTILITY,
             "recipient": RECIPIENT, "status": "sending", "severity": "high", "summary": "Fixture trend needs review.",
             "references": [{"assetId": "tank-01", "tag": "TankLevelPct", "observedAt": "2026-12-08T21:00:00Z",
                             "provenance": {"table": "TargetEvidence_CL", "recordId": "fixture-observation"}}]}
    result = client.send(entry)
    assert set(result) == {"status", "operationId"} and result["status"] == "submitted"
    body = calls[2][2]
    assert "high" in body["content"]["subject"] and "Severity: high" in body["content"]["plainText"]
    assert "fixture-observation" in body["content"]["plainText"] and "further assessment pending" in body["content"]["plainText"]


@pytest.mark.parametrize("endpoint,address,recipient", [
    (ENDPOINT.replace("https", "http"), SENDER, RECIPIENT),
    (ENDPOINT + "?sig=secret", SENDER, RECIPIENT), (ENDPOINT, "other@example.com", RECIPIENT),
    (ENDPOINT, SENDER, "other@example.com"),
])
def test_sender_credentials_and_destination_cannot_be_redirected(endpoint, address, recipient):
    with pytest.raises(ValueError):
        AcsEmailSender(endpoint, None, sender_address=address, recipient=recipient)
