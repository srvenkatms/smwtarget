import json
from types import SimpleNamespace
from urllib.parse import unquote

import pytest

from target.evidence import UTILITY
from target.iq import ContextUnavailable
from target.iq_transport import PrivateContextContainer, SCOPE

ENDPOINT = "https://cosmos-target-fixture.documents.azure.com:443/"


@pytest.fixture
def transport(monkeypatch):
    calls = []
    control = {"status": 200, "body": b'{"id":"context-1.0.0"}'}
    connection = SimpleNamespace(
        connect=lambda: calls.append("private-TLS"),
        request=lambda *a, **kw: calls.append((a, kw)),
        getresponse=lambda: SimpleNamespace(status=control["status"], read=lambda limit: control["body"]),
        close=lambda: calls.append("closed"),
    )
    monkeypatch.setattr("target.iq_transport.PrivateConnection", lambda *a, **kw: connection)
    credential = SimpleNamespace(get_token=lambda scope: calls.append(scope) or SimpleNamespace(token="fixture&token"))
    return PrivateContextContainer(ENDPOINT, "1.0.0", credential), calls, control


def test_context_point_read_pins_tls_before_token_and_does_not_query(transport):
    container, calls, _ = transport
    assert container.read_item("context-1.0.0", UTILITY) == {"id": "context-1.0.0"}
    assert calls[:2] == ["private-TLS", SCOPE] and calls[-1] == "closed"
    args, kwargs = calls[2]
    assert args == ("GET", "/dbs/target/colls/context/docs/context-1.0.0")
    headers = kwargs["headers"]
    assert unquote(headers["Authorization"]) == "type=aad&ver=1.0&sig=fixture&token"
    assert json.loads(headers["x-ms-documentdb-partitionkey"]) == [UTILITY]
    assert "x-ms-date" in headers and headers["x-ms-version"] == "2020-07-15"


@pytest.mark.parametrize("item,partition", [
    ("context-2.0.0", UTILITY), ("context-1.0.0", "other"), ("../cases", UTILITY),
])
def test_unadmitted_item_or_partition_never_connects(transport, item, partition):
    container, calls, _ = transport
    with pytest.raises(ContextUnavailable):
        container.read_item(item, partition)
    assert calls == []


@pytest.mark.parametrize("status", [301, 302, 403, 404, 429, 503])
def test_failed_read_never_redirects_retries_or_falls_back(transport, status):
    container, calls, control = transport
    control["status"] = status
    with pytest.raises(ContextUnavailable, match=f"HTTP {status}"):
        container.read_item("context-1.0.0", UTILITY)
    assert calls[-1] == "closed" and len(calls) == 4


@pytest.mark.parametrize("body", [b"x" * 128_001, b'{"id":NaN}', b'{"id":1,"id":2}', b"not-json"],
                         ids=["oversize", "nonfinite", "duplicate", "invalid-json"])
def test_unbounded_or_ambiguous_response_is_not_a_context(transport, body):
    container, calls, control = transport
    control["body"] = body
    with pytest.raises(ValueError):
        container.read_item("context-1.0.0", UTILITY)
    assert calls[-1] == "closed"


@pytest.mark.parametrize("endpoint", [
    "http://cosmos-target-fixture.documents.azure.com/",
    "https://foreign.documents.azure.com/",
    "https://cosmos-target-fixture.documents.azure.com.evil.invalid/",
    ENDPOINT + "?redirect=1", ENDPOINT + "dbs/other", ENDPOINT + "#fragment",
    "https://user@cosmos-target-fixture.documents.azure.com/",
    "https://cosmos-target-fixture.documents.azure.com:8443/",
])
def test_nonaccount_or_unreviewed_endpoint_is_rejected(endpoint):
    with pytest.raises(ValueError):
        PrivateContextContainer(endpoint, "1.0.0", None)


def test_public_or_mixed_cosmos_dns_never_obtains_or_sends_token(monkeypatch):
    monkeypatch.setattr("target.evidence_query.socket.getaddrinfo", lambda *a, **kw: [
        (0, 0, 0, "", ("10.60.2.4", 443)), (0, 0, 0, "", ("20.1.1.1", 443))])
    monkeypatch.setattr("target.evidence_query.socket.create_connection",
                        lambda *a, **kw: pytest.fail("Public/mixed DNS must not connect"))
    credential = SimpleNamespace(get_token=lambda *a: pytest.fail("Must not obtain token"))
    with pytest.raises(ContextUnavailable, match="no public"):
        PrivateContextContainer(ENDPOINT, "1.0.0", credential).read_item("context-1.0.0", UTILITY)


@pytest.mark.parametrize("endpoint,version,valid", [
    ("", "", True), (ENDPOINT, "1.0.0", True),
    (ENDPOINT, "", False), ("", "1.0.0", False), (ENDPOINT, "2.0.0", False),
])
def test_runtime_factory_requires_complete_explicit_version_binding(monkeypatch, endpoint, version, valid):
    from target import evidence_api
    from test_evidence import settings
    settings_value = settings()
    for name, value in {
        "EVIDENCE_API_AUDIENCE": settings_value.audience, "EVIDENCE_SPA_CLIENT_ID": settings_value.client_id,
        "EVIDENCE_WORKSPACE_ID": settings_value.workspace, "EVIDENCE_PORTAL_ORIGIN": settings_value.origin,
        "EVIDENCE_READERS": json.dumps(settings_value.readers),
        "EVIDENCE_IQ_COSMOS_ENDPOINT": endpoint, "EVIDENCE_IQ_CONTEXT_VERSION": version,
    }.items():
        monkeypatch.setenv(name, value)
    identity = object()
    monkeypatch.setattr(evidence_api, "ManagedIdentityCredential", lambda: identity)
    monkeypatch.setattr(evidence_api, "create_app", lambda *args, **kwargs: (args, kwargs))
    if not valid:
        with pytest.raises(ValueError):
            evidence_api.from_environment()
    else:
        args, kwargs = evidence_api.from_environment()
        iq = kwargs["iq_provider"]
        assert (iq is not None) == bool(endpoint)
        if iq:
            assert iq.evidence_source is args[1]
            assert iq.context_source.container.credential is identity
            assert iq.context_source.container.version == "1.0.0"
