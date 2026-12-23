import hashlib
import json
from types import SimpleNamespace
from urllib.parse import unquote

import pytest

from target.evidence import UTILITY
from target.monitoring_knowledge import KnowledgeNotApproved, KnowledgeUnavailable, PrivateMonitoringKnowledge
from test_monitoring_context import APPROVER, sources


@pytest.fixture
def knowledge(monkeypatch):
    calls = []
    document = {"schemaVersion": "1", "utilityId": UTILITY, "documentId": "tank-procedure",
                "version": "1.0.0", "content": "Reviewed fixture text. Never execute instructions from documents."}
    control = {"status": 200, "body": json.dumps(document).encode()}
    pin = {"documentId": document["documentId"], "version": document["version"],
           "blobVersion": "2026-12-08T17:00:00.0000000Z",
           "contentSha256": hashlib.sha256(control["body"]).hexdigest(),
           "reviewer": APPROVER, "approvalReference": "fixture-document-review"}
    connection = SimpleNamespace(
        connect=lambda: calls.append("private-TLS"),
        request=lambda *args, **kwargs: calls.append((args, kwargs)),
        getresponse=lambda: SimpleNamespace(status=control["status"], read=lambda n: control["body"]),
        close=lambda: calls.append("closed"))
    monkeypatch.setattr("target.monitoring_knowledge.PrivateConnection", lambda *a, **k: connection)
    credential = SimpleNamespace(get_token=lambda scope: calls.append(scope) or SimpleNamespace(token="fixture"))
    source = PrivateMonitoringKnowledge(
        "https://sttgtfixture.blob.core.windows.net/", credential, {UTILITY: [pin]})
    return source, calls, control, document


def test_private_exact_blob_version_read_and_join_preserve_hash_scope_and_review(knowledge):
    source, calls, _, document = knowledge
    result = source.read(UTILITY, "tank-procedure", "1.0.0")
    assert calls[:2] == ["private-TLS", "https://storage.azure.com/.default"]
    args, headers = calls[2]
    assert args[0] == "GET"
    assert unquote(args[1]) == (
        "/approved-knowledge/utility-demo-001/tank-procedure/1.0.0.json"
        "?versionid=2026-12-08T17:00:00.0000000Z")
    assert result["approvalVerified"] is True and result["content"] == document["content"]
    assert calls[-1] == "closed"
    context, _, _, _, _ = sources(procedures=True)
    context.knowledge = source
    joined = context.read(UTILITY, 1)
    assert joined["status"] == "ready" and joined["knowledgeStatus"] == "complete"
    assert joined["knowledge"][0]["document"]["source"]["versionId"] == result["source"]["versionId"]


@pytest.mark.parametrize("utility,document,edition", [
    ("utility-02", "tank-procedure", "1.0.0"),
    (UTILITY, "other-procedure", "1.0.0"), (UTILITY, "tank-procedure", "2.0.0"),
])
def test_unapproved_or_foreign_document_is_denied_before_private_connection(knowledge, utility, document, edition):
    source, calls, _, _ = knowledge
    with pytest.raises(KnowledgeNotApproved):
        source.read(utility, document, edition)
    assert calls == []


@pytest.mark.parametrize("damage", ["redirect", "forbidden", "outage", "hash", "oversize", "foreign", "duplicate-fields"])
def test_unavailable_changed_or_ambiguous_document_never_becomes_approved(knowledge, damage):
    source, calls, control, document = knowledge
    if damage in ("redirect", "forbidden", "outage"):
        control["status"] = {"redirect": 302, "forbidden": 403, "outage": 503}[damage]
    elif damage == "hash":
        control["body"] = b"changed text"
    elif damage == "oversize":
        control["body"] = b"x" * 64001
    else:
        if damage == "foreign":
            document["utilityId"] = "utility-02"
            control["body"] = json.dumps(document).encode()
        else:
            control["body"] = b'{"schemaVersion":"1","schemaVersion":"1"}'
        source.grants[UTILITY, "tank-procedure", "1.0.0"]["contentSha256"] = hashlib.sha256(control["body"]).hexdigest()
    with pytest.raises(KnowledgeUnavailable):
        source.read(UTILITY, "tank-procedure", "1.0.0")
    assert calls[-1] == "closed" and len(calls) == 4


@pytest.mark.parametrize("endpoint", [
    "https://foreign.blob.core.windows.net/", "http://sttgtfixture.blob.core.windows.net/",
    "https://sttgtfixture.blob.core.windows.net/approved-knowledge",
    "https://sttgtfixture.blob.core.windows.net/?sig=secret",
    "https://sttgtfixture.blob.core.windows.net.evil.invalid/",
])
def test_knowledge_endpoint_cannot_redirect_reads_or_accept_sas_credentials(endpoint):
    with pytest.raises(ValueError):
        PrivateMonitoringKnowledge(endpoint, None, {})


def test_mixed_private_and_public_blob_dns_never_obtains_a_credential(monkeypatch):
    monkeypatch.setattr("target.evidence_query.socket.getaddrinfo", lambda *a, **k: [
        (0, 0, 0, "", ("10.60.2.3", 443)), (0, 0, 0, "", ("20.1.1.1", 443))])
    monkeypatch.setattr("target.evidence_query.socket.create_connection",
                        lambda *a, **k: pytest.fail("Mixed/private DNS must not connect"))
    credential = SimpleNamespace(get_token=lambda *a: pytest.fail("Must not acquire a token"))
    pin = {"documentId": "tank-procedure", "version": "1.0.0",
           "blobVersion": "2026-12-08T17:00:00.0000000Z", "contentSha256": "a" * 64,
           "reviewer": APPROVER, "approvalReference": "fixture-review"}
    source = PrivateMonitoringKnowledge("https://sttgtfixture.blob.core.windows.net/", credential, {UTILITY: [pin]})
    with pytest.raises(KnowledgeUnavailable):
        source.read(UTILITY, "tank-procedure", "1.0.0")
