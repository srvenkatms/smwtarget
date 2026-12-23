import json
from types import SimpleNamespace
import uuid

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


INCIDENT = "00000000-0000-4000-8000-0000000000ab"
REVIEW_URL = ("https://ca-swutgt-evidence.orangewave-0309e8b9.westus3.azurecontainerapps.io/"
              "#investigations")


def cyber_entry(**changes):
    return {"kind": "cybersecurity-initial", "messageId": "cyber-initial-1", "utilityId": UTILITY,
            "caseId": INCIDENT, "recipient": RECIPIENT, "status": "sending", "severity": "high",
            "summary": "Suspicious access requires human investigation.", **changes}


def test_initial_security_notification_needs_no_report_or_review_and_uses_fixed_destination(monkeypatch):
    client, calls = sender(monkeypatch)
    entry = cyber_entry()
    result = client.send_cyber(entry)
    assert result == {"status": "submitted",
                      "operationId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"smwtarget/{UTILITY}/cyber-initial-1")),
                      "serviceStatus": "Running"}
    assert calls[:2] == ["TLS", "https://communication.azure.com/.default"]
    method, path, body = calls[2]
    assert (method, path) == ("POST", "/emails:send?api-version=2023-03-31")
    assert body["senderAddress"] == SENDER
    assert body["recipients"] == {"to": [{"address": RECIPIENT}]}
    assert body["userEngagementTrackingDisabled"] is True
    assert set(body["content"]) == {"subject", "plainText"}
    assert body["content"]["subject"] == "Target POC: security incident notification - human review required"
    content = body["content"]["plainText"]
    assert "Security incident notification" in content and "concern" not in content.lower()
    assert "suspicious access, not established compromise or operational impact" in content
    assert "Native investigation, independent review and impact assessment are pending" in content
    assert REVIEW_URL in content and INCIDENT in content
    assert "manually load" in content and "not a case-specific deep link" in content
    assert "Severity: high" in content and entry["summary"] in content
    # Non-body durable metadata must neither gate the initial notification nor enter its content.
    entry.update(packetSha256=object(), report=object(), review=object(),
                 subject="Injected\r\nBcc: other@example.com", endpoint="https://other.example.com")
    assert client.send_cyber(entry) == result
    assert calls[6][2] == body


def test_final_security_notification_binds_reviewed_hash_without_claiming_causation(monkeypatch):
    client, calls = sender(monkeypatch)
    summary = "<script>plain text, not HTML</script> & reviewed association"
    client.send_cyber(cyber_entry(kind="utility-impact-final", packetSha256="abcdef01" * 8, summary=summary))
    body = calls[2][2]
    content = body["content"]["plainText"]
    assert "Reviewed report SHA256: " + "abcdef01" * 8 in content
    assert summary in content and "html" not in body["content"]
    assert "operational association is not evidence of cyber causation" in content
    assert "No plant action has been taken" in content
    assert "no water-safety guarantee" in content
    assert REVIEW_URL in content and INCIDENT in content
    assert "concern" not in content.lower()


@pytest.mark.parametrize("kind", ["cybersecurity-initial", "utility-impact-final"])
def test_audit_derived_email_never_claims_sentinel_read_or_reviewed_perception_report(monkeypatch, kind):
    client, calls = sender(monkeypatch)
    client.send_cyber(cyber_entry(kind=kind, sourceKind="hmi-failed-signins", packetSha256="a" * 64))
    content = calls[2][2]["content"]["plainText"]
    assert "Audit-derived case GUID:" in content and "Sentinel incident GUID:" not in content
    assert "Reviewed report SHA256:" not in content and "manually load" not in content
    assert "no Perception import or review is required" in content
    if kind == "utility-impact-final":
        assert "Audit-derived assessment packet SHA256: " + "a" * 64 in content


@pytest.mark.parametrize("changes", [
    {"status": "pending"}, {"status": "submitted"}, {"status": None},
    {"kind": "concern"}, {"kind": "cybersecurity-initial\n"}, {"kind": None},
    {"utilityId": "utility-02"}, {"utilityId": UTILITY + "\r\n"},
    {"recipient": "other@example.com"}, {"recipient": RECIPIENT.upper()},
    {"recipient": RECIPIENT + "\r\nBcc: other@example.com"},
    {"messageId": "A-notification"}, {"messageId": "a"}, {"messageId": "a" * 129},
    {"messageId": "notification/1"}, {"messageId": "notification-1\n"}, {"messageId": None},
    {"caseId": INCIDENT.upper()}, {"caseId": INCIDENT.replace("-", "")},
    {"caseId": "{" + INCIDENT + "}"}, {"caseId": "not-a-guid"}, {"caseId": None},
    {"severity": "High"}, {"severity": "high\r\nSubject: injected"}, {"severity": None},
    {"summary": ""}, {"summary": " "}, {"summary": "x" * 2001},
    {"summary": "summary\ninjected"}, {"summary": "summary\x00"}, {"summary": None},
])
def test_security_notification_rejects_untrusted_scope_identifiers_and_fields_before_send(monkeypatch, changes):
    client, calls = sender(monkeypatch)
    with pytest.raises(ValueError):
        client.send_cyber(cyber_entry(**changes))
    assert calls == []


@pytest.mark.parametrize("field", list(cyber_entry()))
def test_security_notification_requires_each_transport_field(monkeypatch, field):
    client, calls = sender(monkeypatch)
    entry = cyber_entry()
    del entry[field]
    with pytest.raises(ValueError):
        client.send_cyber(entry)
    assert calls == []


@pytest.mark.parametrize("digest", [None, "", "a" * 63, "a" * 65, "A" * 64, "g" * 64, "a" * 64 + "\n", 123])
def test_final_security_notification_requires_exact_canonical_report_hash(monkeypatch, digest):
    client, calls = sender(monkeypatch)
    with pytest.raises(ValueError):
        client.send_cyber(cyber_entry(kind="utility-impact-final", packetSha256=digest))
    assert calls == []


@pytest.mark.parametrize("severity", ["low", "medium", "high", "critical"])
def test_security_notification_accepts_bounded_existing_ids_and_summary(monkeypatch, severity):
    client, _ = sender(monkeypatch)
    assert client.send_cyber(cyber_entry(messageId="a" * 128, severity=severity, summary="x" * 2000))[
        "status"] == "submitted"
    assert client.send_cyber(cyber_entry(messageId=INCIDENT))["status"] == "submitted"


@pytest.mark.parametrize("damage", ["timeout", "oversized", "foreign"])
def test_security_notification_preserves_unknown_send_without_retry(monkeypatch, damage):
    client, calls = sender(monkeypatch, damage=damage)
    result = client.send_cyber(cyber_entry())
    assert result["status"] == result["serviceStatus"] == "unknown"
    assert len([call for call in calls if isinstance(call, tuple)]) == 1


@pytest.mark.parametrize("state,expected", [("Running", "submitted"), ("Succeeded", "submitted"),
                                          ("Failed", "failed"), ("Canceled", "failed")])
def test_security_notification_preserves_service_status_without_inferring_delivery(monkeypatch, state, expected):
    client, _ = sender(monkeypatch, state=state)
    result = client.send_cyber(cyber_entry())
    assert result["status"] == expected
    assert result["serviceStatus"] == state


def test_security_notification_returns_optional_service_status_only_when_available(monkeypatch):
    client, calls = sender(monkeypatch)
    result = {"status": "unknown", "operationId": INCIDENT}
    monkeypatch.setattr(client, "_request", lambda *args: result)
    assert client.send_cyber(cyber_entry()) == result
    assert calls == []
