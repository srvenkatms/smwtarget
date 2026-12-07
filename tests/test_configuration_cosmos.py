from copy import deepcopy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import json

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from target import evidence_api
from target.evidence import TENANT, UTILITY, response
from target.configuration_cosmos import (
    ConfigurationUnavailable, CosmosConfigurationStore, PrivateConfigurationContainer,
)
from target.utility_config import ConfigurationConflict
from target.utility_admin import create_admin_app
from test_utility_configuration import configuration, ACTOR, APPROVER
from test_evidence import settings


class Container:
    def __init__(self):
        self.documents, self.operations = {}, []

    def operation(self, method, utility, body=None, etag=None):
        self.operations.append((method, utility, deepcopy(body), etag))
        if method == "GET":
            if utility not in self.documents:
                raise KeyError(utility)
            return deepcopy(self.documents[utility])
        if method == "POST" and utility in self.documents:
            raise ConfigurationConflict("Already exists")
        if method == "PUT" and self.documents[utility]["_etag"] != etag:
            raise ConfigurationConflict("ETag differs")
        item = {**deepcopy(body), "_etag": f'"etag-{body["revision"]}"'}
        self.documents[utility] = item
        return deepcopy(item)


@pytest.fixture
def cloud():
    container = Container()
    return CosmosConfigurationStore(container, ["utility-01", "utility-02"]), container


def test_cloud_drafts_persist_independently_and_reject_stale_writes(cloud):
    store, container = cloud
    with pytest.raises(KeyError):
        store.read("utility-01")
    one = store.change("utility-01", ACTOR, "create", 0, configuration())
    two = configuration("utility-02")
    two["assets"][0]["limits"][0]["minimum"] = 20
    store.change("utility-02", ACTOR, "create", 0, two)
    assert one["publicationScope"] == "cloud-draft" and one["approved"] is False
    assert store.read("utility-02")["draft"] == two
    changed = configuration()
    changed["displayName"] = "Changed name"
    saved = store.change("utility-01", ACTOR, "save", 1, changed)
    assert saved["revision"] == 2 and saved["draft"] == changed
    assert container.operations[-1][3] == '"etag-1"'
    assert [entry["action"] for entry in saved["audit"]] == ["save", "create"]
    assert store.read("utility-02")["revision"] == 1
    assert CosmosConfigurationStore(container, ["utility-01"]).read("utility-01") == saved
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", ACTOR, "save", 1, changed)
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", ACTOR, "create", 0, changed)


def test_cloud_slice_cannot_enable_monitoring_or_publish(cloud):
    store, container = cloud
    value = configuration()
    value["monitoring"]["enabled"] = True
    with pytest.raises(ValueError, match="disabled"):
        store.change("utility-01", ACTOR, "create", 0, value)
    for action in ("approve", "publish", "restore"):
        with pytest.raises(ValueError, match="inactive drafts"):
            store.change("utility-01", APPROVER, action, 0)
    with pytest.raises(ValueError, match="storage scope"):
        store.read("utility-03")
    assert container.operations == []


def test_invalid_or_mismatched_cosmos_data_never_becomes_a_draft(cloud):
    store, container = cloud
    store.change("utility-01", ACTOR, "create", 0, configuration())
    container.documents["utility-01"]["utilityId"] = "utility-02"
    with pytest.raises(ConfigurationUnavailable):
        store.read("utility-01")


def test_changed_write_response_reports_uncertain_outcome_not_success(cloud, monkeypatch):
    store, container = cloud
    operation = container.operation
    def altered(*args):
        result = operation(*args)
        result["revision"] = 42
        return result
    monkeypatch.setattr(container, "operation", altered)
    with pytest.raises(ConfigurationUnavailable, match="differs"):
        store.change("utility-01", ACTOR, "create", 0, configuration())
    assert container.documents["utility-01"]["revision"] == 1


@pytest.fixture
def transport(monkeypatch):
    calls = []
    control = {"status": 200, "body": b'{"id":"configuration"}'}
    connection = SimpleNamespace(
        connect=lambda: calls.append("private-TLS"),
        request=lambda *args, **kwargs: calls.append((args, kwargs)),
        getresponse=lambda: SimpleNamespace(status=control["status"], read=lambda n: control["body"]),
        close=lambda: calls.append("closed"),
    )
    monkeypatch.setattr("target.configuration_cosmos.PrivateConnection", lambda *a, **k: connection)
    credential = SimpleNamespace(get_token=lambda scope: calls.append(scope) or SimpleNamespace(token="fixture"))
    return PrivateConfigurationContainer("https://cosmos-target-fixture.documents.azure.com/", credential), calls, control


def test_transport_pins_private_tls_and_partition_before_point_operations(transport):
    container, calls, control = transport
    container.operation("GET", "utility-01")
    assert calls[:2] == ["private-TLS", "https://cosmos.azure.com/.default"]
    args, kwargs = calls[2]
    assert args == ("GET", "/dbs/target/colls/utility-configuration/docs/configuration")
    assert json.loads(kwargs["headers"]["x-ms-documentdb-partitionkey"]) == ["utility-01"]
    assert calls[-1] == "closed"
    control["status"] = 200
    container.operation("PUT", "utility-01", {"id": "configuration", "utilityId": "utility-01"}, '"abc-123"')
    assert calls[-2][1]["headers"]["If-Match"] == '"abc-123"'


@pytest.mark.parametrize("status", [301, 302, 401, 403, 429, 500, 503])
def test_failed_transport_never_redirects_or_retries(transport, status):
    container, calls, control = transport
    control["status"] = status
    with pytest.raises(ConfigurationUnavailable):
        container.operation("GET", "utility-01")
    assert len(calls) == 4 and calls[-1] == "closed"


@pytest.mark.parametrize("status,error", [(404, KeyError), (409, ConfigurationConflict), (412, ConfigurationConflict)])
def test_absent_and_concurrent_conflict_are_distinct_from_unavailable(transport, status, error):
    container, calls, control = transport
    control["status"] = status
    with pytest.raises(error):
        container.operation("GET", "utility-01")


@pytest.mark.parametrize("body", [b'{"id":NaN}', b'{"id":1,"id":2}', b"x" * 180001],
                         ids=["nonfinite", "duplicate-fields", "oversize"])
def test_invalid_response_is_not_empty_success(transport, body):
    container, _, control = transport
    control["body"] = body
    with pytest.raises(ConfigurationUnavailable):
        container.operation("GET", "utility-01")


def test_unscoped_or_unconditional_write_never_connects(transport):
    container, calls, _ = transport
    with pytest.raises(ValueError):
        container.operation("DELETE", "utility-01")
    with pytest.raises(ValueError):
        container.operation("PUT", "utility-01", {"id": "configuration", "utilityId": "utility-01"})
    with pytest.raises(ValueError):
        container.operation("POST", "utility-01", {"id": "configuration", "utilityId": "utility-02"})
    assert calls == []


def test_cloud_admin_uses_new_scope_and_disables_publish_route(cloud):
    store, _ = cloud
    calls = []
    def identity(token, **kwargs):
        calls.append(kwargs)
        return ACTOR
    client = create_admin_app(
        settings(), store, {ACTOR: {"utility-01": ["view", "edit", "approve", "publish"]}},
        reader=SimpleNamespace(identity=identity), cloud_drafts=True, base_path="/administration").test_client()
    headers = {"Authorization": "Bearer fixture", "Origin": settings().origin}
    result = client.post("/api/configuration/utilities/utility-01/create", base_url=settings().origin,
                         headers=headers, json={"expectedRevision": 0, "configuration": configuration()})
    assert result.status_code == 200 and result.json["publicationScope"] == "cloud-draft"
    assert calls[-1] == {"scope": "Configuration.Manage", "role": "Configuration.Administrator"}
    assert client.post("/api/configuration/utilities/utility-01/publish", base_url=settings().origin,
                       headers=headers, json={"expectedRevision": 1}).status_code == 405
    config = client.get("/admin-config", base_url=settings().origin).json
    assert config["redirectUri"] == settings().origin + "/administration/"
    assert config["actions"] == ["create", "save"]
    page = client.get("/", base_url=settings().origin)
    assert b"/administration/static/utility_admin.js" in page.data


@pytest.fixture
def mounted(monkeypatch):
    config, container = settings(), Container()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    reader = evidence_api.EntraReader(config)
    reader.keys = SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=key.public_key()))
    monkeypatch.setattr(evidence_api, "settings_from_environment", lambda: config)
    monkeypatch.setattr(evidence_api, "EntraReader", lambda settings: reader)
    monkeypatch.setattr("target.utility_admin.EntraReader", lambda settings: reader)
    monkeypatch.setattr(evidence_api, "ManagedIdentityCredential", lambda: object())
    provider = SimpleNamespace(snapshot=lambda minutes: response(
        [], config.workspace, minutes, datetime.now(timezone.utc), set()))
    monkeypatch.setattr(evidence_api, "MonitorEvidence", lambda *args: provider)
    monkeypatch.setattr("target.configuration_cosmos.PrivateConfigurationContainer", lambda *args: container)
    monkeypatch.setenv("EVIDENCE_IQ_COSMOS_ENDPOINT", "https://cosmos-target-fixture.documents.azure.com/")
    monkeypatch.setenv("EVIDENCE_IQ_CONTEXT_VERSION", "1.0.0")
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_EDITORS", json.dumps({
        ACTOR: {"utility-01": ["view", "edit"], "utility-02": ["view", "edit"]},
    }))
    now = datetime.now(timezone.utc)
    def token(**changes):
        claims = {"iss": evidence_api.ISSUER, "aud": config.audience, "tid": TENANT, "oid": ACTOR,
                  "azp": config.client_id, "ver": "2.0", "scp": "Configuration.Manage",
                  "roles": ["Configuration.Administrator"], "iat": now,
                  "nbf": now - timedelta(seconds=1), "exp": now + timedelta(minutes=5)}
        return jwt.encode({**claims, **changes}, key, algorithm="RS256")
    return evidence_api.from_environment().test_client(), token, container


def test_mounted_cloud_ui_preserves_reader_and_separates_signed_write_authority(mounted):
    client, token, container = mounted
    origin = settings().origin
    page = client.get("/", base_url=origin)
    assert page.status_code == 200 and b'href="/administration/"' in page.data
    assert client.get("/administration/static/utility_admin.js", base_url=origin).status_code == 200
    config = client.get("/administration/admin-config", base_url=origin).json
    assert config["basePath"] == "/administration" and config["publicationScope"] == "cloud-draft"
    path = "/administration/api/configuration/utilities/utility-01/create"
    headers = {"Authorization": "Bearer " + token(scp="Evidence.Read", roles=["Evidence.Reader"]),
               "Origin": origin}
    body = {"expectedRevision": 0, "configuration": configuration()}
    assert client.post(path, base_url=origin, headers=headers, json=body).status_code == 401
    assert container.operations == []
    assert client.get(f"/api/utilities/{UTILITY}/evidence", base_url=origin,
                      headers=headers).status_code == 200
    headers["Authorization"] = "Bearer " + token()
    assert client.get(f"/api/utilities/{UTILITY}/evidence", base_url=origin,
                      headers=headers).status_code == 401
    assert client.post(path, base_url=origin, headers=headers, json=body).status_code == 200
    detail = client.get(path.removesuffix("/create"), base_url=origin, headers=headers)
    assert detail.json["draft"] == configuration() and detail.json["runtimeActivation"] == "not-connected"
    foreign = path.replace("utility-01", "utility-03")
    assert client.post(foreign, base_url=origin, headers=headers, json=body).status_code == 403
    assert len(container.documents) == 1


def test_cloud_mount_is_opt_in_and_expanded_grants_fail_startup(mounted, monkeypatch):
    monkeypatch.delenv("EVIDENCE_CONFIGURATION_EDITORS")
    client = evidence_api.from_environment().test_client()
    assert client.get("/administration/", base_url=settings().origin).status_code == 404
    assert b'href="/administration/"' not in client.get("/", base_url=settings().origin).data
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_EDITORS", json.dumps({
        ACTOR: {"utility-01": ["view", "edit", "publish"]},
    }))
    with pytest.raises(ValueError, match="view/edit"):
        evidence_api.from_environment()
