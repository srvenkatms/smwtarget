from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from target.evidence import UTILITY, TENANT, response
from target.evidence_api import EntraReader, ISSUER, create_app
from test_evidence import ACTOR, WORKSPACE, settings


@pytest.fixture
def portal():
    config = settings()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    reader = EntraReader(config)
    reader.keys = SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=key.public_key()))
    provider = SimpleNamespace(snapshot=lambda minutes: response(
        [], WORKSPACE, minutes, datetime.now(timezone.utc), set()))
    app = create_app(config, provider, reader)
    now = datetime.now(timezone.utc)
    claims = {"iss": ISSUER, "aud": config.audience, "tid": TENANT, "oid": ACTOR,
              "azp": config.client_id, "ver": "2.0", "scp": "Evidence.Read", "roles": ["Evidence.Reader"],
              "iat": now, "nbf": now - timedelta(seconds=1), "exp": now + timedelta(minutes=5)}
    def token(change=None):
        return jwt.encode({**claims, **(change or {})}, key, algorithm="RS256")
    return app.test_client(), token, provider


def get(client, token, path=f"/api/utilities/{UTILITY}/evidence", **kwargs):
    return client.get(path, base_url=settings().origin, headers={"Authorization": "Bearer " + token}, **kwargs)


def test_valid_signed_scoped_reader_can_read_but_cannot_write_or_cross_scope(portal):
    client, token, _ = portal
    assert get(client, token()).status_code == 200
    assert get(client, token(), "/api/utilities/other-utility/evidence").status_code == 403
    assert client.post(f"/api/utilities/{UTILITY}/evidence", base_url=settings().origin).status_code == 405
    assert get(client, token(), "/setpoint").status_code == 404
    assert client.get("/", base_url=settings().origin).status_code == 200
    assert client.get("/", base_url="http://portal.platform.swutgt.internal").status_code == 403
    assert client.get("/", base_url="https://other.swutgt.internal").status_code == 403


@pytest.mark.parametrize("change", [
    {"tid": "another-tenant"}, {"iss": "https://untrusted.invalid"},
    {"aud": "other-app"}, {"oid": "55555555-5555-4555-8555-555555555555"},
    {"azp": "other-client"}, {"roles": []}, {"scp": ""},
    {"idtyp": "app"}, {"exp": datetime(2000, 1, 1, tzinfo=timezone.utc)},
    {"nbf": datetime.now(timezone.utc) + timedelta(hours=1)},
    {"scp": ["Evidence.Read"]}, {"oid": None},
])
def test_identity_role_scope_and_expiry_rejected_before_query(portal, change):
    client, token, provider = portal
    provider.snapshot = lambda minutes: pytest.fail("Unauthorized requests must not query cloud data")
    assert get(client, token(change)).status_code == 401


def test_forged_signature_and_unsigned_tokens_are_rejected(portal):
    client, token, _ = portal
    claims = jwt.decode(token(), options={"verify_signature": False})
    foreign_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert get(client, jwt.encode(claims, foreign_key, algorithm="RS256")).status_code == 401
    assert get(client, jwt.encode(claims, key="", algorithm="none")).status_code == 401
    assert get(client, "").status_code == 401


@pytest.mark.parametrize("query", ["windowMinutes=0", "windowMinutes=61", "windowMinutes=1.5",
                                   "windowMinutes=15&windowMinutes=60", "query=Heartbeat", "utilityId=other"])
def test_unbounded_or_arbitrary_query_rejected(portal, query):
    client, token, provider = portal
    provider.snapshot = lambda minutes: pytest.fail("Invalid input must not query cloud data")
    assert get(client, token(), f"/api/utilities/{UTILITY}/evidence?{query}").status_code == 400


def test_partial_results_remain_visible_but_use_failure_status(portal):
    client, token, provider = portal
    provider.snapshot = lambda minutes: response([], WORKSPACE, minutes, datetime.now(timezone.utc), {"hosts"})
    result = get(client, token())
    assert result.status_code == 503
    assert result.json["status"] == "partial"
    assert result.json["sourceErrors"] == ["hosts"]
    assert result.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in result.headers["Content-Security-Policy"]


def test_unavailable_signing_key_service_is_explicit_not_an_authentication_success(portal, monkeypatch):
    client, token, _ = portal
    def unavailable(*args):
        raise jwt.PyJWKClientConnectionError("fixture outage")
    monkeypatch.setattr(EntraReader, "authorize", unavailable)
    assert get(client, token()).status_code == 503
