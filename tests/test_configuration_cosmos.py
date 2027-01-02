from copy import deepcopy
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from types import SimpleNamespace
from pathlib import Path
import json

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from target import evidence_api
from target.evidence import TENANT, UTILITY, response
from target.configuration_cosmos import (
    ConfigurationUnavailable, CosmosConfigurationStore, PrivateConfigurationContainer,
)
from target.utility_config import ConfigurationConflict, ConfigurationDenied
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


def test_monitoring_policy_support_still_requires_independent_review_publication_and_separate_activation():
    container = Container()
    store = CosmosConfigurationStore(
        container, ["utility-01"], publication_enabled=True, monitoring_supported=True)
    policy = configuration()
    policy["monitoring"]["enabled"] = True
    store.change("utility-01", ACTOR, "create", 0, policy)
    with pytest.raises(ConfigurationDenied):
        store.change("utility-01", ACTOR, "approve", 1)
    store.change("utility-01", APPROVER, "approve", 1)
    published = store.change("utility-01", ACTOR, "publish", 2)
    assert store.read_published("utility-01", 1)["configuration"]["monitoring"]["enabled"] is True
    assert published["runtimeActivation"] == "not-connected"
    with pytest.raises(ConfigurationUnavailable):
        CosmosConfigurationStore(container, ["utility-01"], publication_enabled=True).read("utility-01")
    with pytest.raises(ValueError, match="publication"):
        CosmosConfigurationStore(container, ["utility-01"], monitoring_supported=True)


def test_combined_context_requires_explicit_independent_attestation_and_is_atomic_with_settings():
    container = Container()
    store = CosmosConfigurationStore(container, ["utility-01"], publication_enabled=True)
    policy = configuration()
    policy["plantContext"] = {"validFrom": "2026-12-01T00:00:00Z", "provenance": "Fixture source checked"}
    store.change("utility-01", ACTOR, "create", 0, policy)
    with pytest.raises(ConfigurationDenied, match="different"):
        store.change("utility-01", ACTOR, "approve", 1, context_reviewed=True)
    with pytest.raises(ConfigurationDenied, match="Explicit review"):
        store.change("utility-01", APPROVER, "approve", 1)
    store.change("utility-01", APPROVER, "approve", 1, context_reviewed=True)
    store.change("utility-01", ACTOR, "publish", 2)
    original = store.read_published("utility-01", 1)
    assert original["contextReviewed"] is True and original["configuration"] == policy
    changed = deepcopy(policy)
    changed["plantContext"]["provenance"] = "Changed fixture source - new review required"
    store.change("utility-01", ACTOR, "save", 3, changed)
    assert store.read_published("utility-01", 1) == original
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", ACTOR, "publish", 4)
    container.documents["utility-01"]["versions"][0]["contextReviewed"] = False
    with pytest.raises(ConfigurationUnavailable):
        store.read_published("utility-01", 1)


def test_combined_context_cloud_api_requires_the_extra_review_confirmation():
    store = CosmosConfigurationStore(Container(), ["utility-01"], publication_enabled=True)
    reader = SimpleNamespace(identity=lambda token, **_: token)
    grants = {actor: {"utility-01": ["view", "edit", "approve", "publish"]} for actor in (ACTOR, APPROVER)}
    client = create_admin_app(settings(), store, grants, reader=reader,
                              cloud_drafts=True, cloud_publication=True).test_client()
    def post(actor, action, body):
        return client.post(f"/api/configuration/utilities/utility-01/{action}", base_url=settings().origin,
                           headers={"Authorization": f"Bearer {actor}", "Origin": settings().origin}, json=body)
    policy = configuration()
    policy["plantContext"] = {"validFrom": "2026-12-01T00:00:00Z", "provenance": "Fixture source checked"}
    assert post(ACTOR, "create", {"expectedRevision": 0, "configuration": policy}).status_code == 200
    assert post(APPROVER, "approve", {"expectedRevision": 1}).status_code == 403
    assert post(APPROVER, "approve", {"expectedRevision": 1, "contextReviewed": False}).status_code == 400
    assert post(APPROVER, "approve", {"expectedRevision": 1, "contextReviewed": True}).status_code == 200
    assert post(ACTOR, "publish", {"expectedRevision": 2}).status_code == 200
    assert client.get("/admin-config", base_url=settings().origin).json["combinedContextPublication"] is True


@pytest.mark.parametrize("actor", ["cf90ed60-a38b-4dab-a33b-d4456b20800a",
                                  "9b9790d6-f4e2-4726-90d7-68b2eecce546"])
def test_requested_demo_group_members_can_self_approve_and_publish_with_truthful_lineage(actor):
    from target.authorization import assigned_permissions
    grants = json.loads((Path(__file__).resolve().parents[1] / "config" / "demo-configuration-editors.json").read_text())
    store = CosmosConfigurationStore(Container(), ["utility-demo-001"], publication_enabled=True)
    client = create_admin_app(settings(), store, grants,
        reader=SimpleNamespace(assigned_identity=lambda token, grants:
                               (token, assigned_permissions(token, ["Target.ApproverPublisher"], grants))),
        cloud_drafts=True, cloud_publication=True).test_client()
    def post(action, body):
        return client.post(f"/api/configuration/utilities/utility-demo-001/{action}",
            base_url=settings().origin,
            headers={"Authorization": f"Bearer {actor}", "Origin": settings().origin}, json=body)
    policy = configuration("utility-demo-001")
    policy["plantContext"] = {"validFrom": "2026-12-01T00:00:00Z", "provenance": "Fixture candidate mapping reference"}
    assert post("create", {"expectedRevision": 0, "configuration": policy}).status_code == 200
    assert post("approve", {"expectedRevision": 1}).status_code == 403
    reviewed = post("approve", {"expectedRevision": 1, "contextReviewed": True})
    assert reviewed.status_code == 200
    assert reviewed.json["approvalMode"] == "role-authorized-self-approval"
    assert reviewed.json["draftAuthor"] == reviewed.json["approvedBy"] == actor
    assert reviewed.json["audit"][0]["action"] == "approve-own"
    assert post("publish", {"expectedRevision": 2}).status_code == 200
    published = store.read_published("utility-demo-001", 1)
    assert published["author"] == published["approver"] == published["publishedBy"] == actor
    assert published["approvalMode"] == "role-authorized-self-approval" and published["contextReviewed"] is True
    assert store.read("utility-demo-001")["runtimeActivation"] == "not-connected"
    assert all("approve-own-poc" not in permissions for utilities in grants.values()
               for utility, permissions in utilities.items() if utility != "utility-demo-001")


def test_self_approval_cannot_be_requested_by_the_client_without_server_assignment():
    store = CosmosConfigurationStore(Container(), ["utility-01"], publication_enabled=True)
    client = create_admin_app(settings(), store,
        {ACTOR: {"utility-01": ["view", "edit", "approve", "publish"]}},
        reader=SimpleNamespace(identity=lambda token, **_: token),
        cloud_drafts=True, cloud_publication=True).test_client()
    def post(action, body):
        return client.post(f"/api/configuration/utilities/utility-01/{action}", base_url=settings().origin,
            headers={"Authorization": f"Bearer {ACTOR}", "Origin": settings().origin}, json=body)
    assert post("create", {"expectedRevision": 0, "configuration": configuration()}).status_code == 200
    assert post("approve", {"expectedRevision": 1}).status_code == 403
    for spoof in ({"approvalMode": "poc-self-approval"}, {"allow_poc_self_approval": True}):
        assert post("approve", {"expectedRevision": 1, **spoof}).status_code == 400
    assert store.read("utility-01")["approved"] is False


@pytest.mark.parametrize("damage", ["missing-mode", "unrecognized-mode", "different-reviewer"])
def test_poc_self_approval_restore_requires_review_and_history_never_masquerades_as_independent(damage):
    container = Container()
    store = CosmosConfigurationStore(container, ["utility-01"], publication_enabled=True)
    store.change("utility-01", ACTOR, "create", 0, configuration())
    store.change("utility-01", ACTOR, "approve", 1, allow_poc_self_approval=True)
    store.change("utility-01", ACTOR, "publish", 2)
    original = store.read_published("utility-01", 1)
    restored = store.change("utility-01", ACTOR, "restore", 3, original["configuration"])
    assert restored["approved"] is False and "approvalMode" not in restored
    assert store.read_published("utility-01", 1) == original
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", ACTOR, "publish", 4)
    item = container.documents["utility-01"]["versions"][0]
    if damage == "missing-mode":
        del item["approvalMode"]
    elif damage == "unrecognized-mode":
        item["approvalMode"] = "independent"
    else:
        item["approver"] = APPROVER
    with pytest.raises(ConfigurationUnavailable):
        store.read_published("utility-01", 1)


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
    monkeypatch.setattr("target.configuration_cosmos.PrivateConfigurationContainer", lambda *args, **kwargs: container)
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
    setup = client.get("/administration/", base_url=origin)
    assert b'href="/administration/simulation"' in setup.data
    simulation = client.get("/administration/simulation", base_url=origin)
    assert simulation.status_code == 200 and b"DEMO ANIMATION + SEPARATE REAL UTILITY TEST" in simulation.data
    assert b"Play, Next and Reset are browser-only." in simulation.data
    class Elements(HTMLParser):
        def __init__(self, content):
            super().__init__()
            self.nodes = {}
            self.feed(content)

        def handle_starttag(self, tag, attributes):
            attrs = dict(attributes)
            if attrs.get("id"):
                self.nodes[attrs["id"]] = (tag, attrs)

    nodes = Elements(simulation.get_data(as_text=True)).nodes
    tag, generate = nodes["utility-generate"]
    assert tag == "button" and "disabled" in generate
    assert generate["aria-describedby"] == "utility-generate-reason"
    assert nodes["utility-generate-reason"][1]["aria-live"] == "polite"
    assert "connect-src 'self'" in simulation.headers["Content-Security-Policy"]
    assert "'unsafe-inline'" not in simulation.headers["Content-Security-Policy"]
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


@pytest.fixture
def versioned(cloud):
    _, container = cloud
    return CosmosConfigurationStore(
        container, ["utility-01", "utility-02"], publication_enabled=True), container


def test_legacy_draft_upgrade_independent_approval_and_immutable_publication(cloud, versioned):
    drafts, container = cloud
    store, _ = versioned
    original = configuration()
    drafts.change("utility-01", ACTOR, "create", 0, original)
    before = deepcopy(container.documents)
    assert store.read("utility-01")["publicationScope"] == "cloud-configuration"
    assert container.documents == before  # A read does not migrate stored drafts.
    with pytest.raises(ConfigurationDenied):
        store.change("utility-01", ACTOR, "approve", 1)
    approved = store.change("utility-01", APPROVER, "approve", 1)
    assert approved["approved"] and approved["approvedBy"] == APPROVER
    assert container.documents["utility-01"]["schemaVersion"] == "2"
    published = store.change("utility-01", ACTOR, "publish", 2)
    assert published["publishedVersion"] == 1 and published["published"] == original
    assert not published["approved"] and published["draftMatchesPublished"]
    snapshot = deepcopy(container.documents["utility-01"]["versions"])
    changed = configuration()
    changed["displayName"] = "Unpublished edit"
    changed["assets"][0]["limits"][0]["minimum"] = 20
    saved = store.change("utility-01", ACTOR, "save", 3, changed)
    assert saved["published"] == original and saved["publishedVersion"] == 1
    assert not saved["draftMatchesPublished"] and not saved["approved"]
    assert container.documents["utility-01"]["versions"] == snapshot
    assert store.read_version("utility-01", 1) == original
    with pytest.raises(KeyError):
        store.read_version("utility-02", 1)
    with pytest.raises(ValueError, match="storage scope"):
        store.read_version("utility-03", 1)
    with pytest.raises(ConfigurationUnavailable):
        drafts.read("utility-01")


def test_edits_invalidate_approval_and_restoration_requires_new_review(versioned):
    store, _ = versioned
    original = configuration()
    store.change("utility-01", ACTOR, "create", 0, original)
    store.change("utility-01", APPROVER, "approve", 1)
    changed = configuration()
    changed["displayName"] = "Updated utility"
    store.change("utility-01", ACTOR, "save", 2, changed)
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", ACTOR, "publish", 2)
    with pytest.raises(ConfigurationConflict, match="approved"):
        store.change("utility-01", ACTOR, "publish", 3)
    store.change("utility-01", APPROVER, "approve", 3)
    store.change("utility-01", ACTOR, "publish", 4)
    changed["displayName"] = "Second published version"
    store.change("utility-01", ACTOR, "save", 5, changed)
    store.change("utility-01", APPROVER, "approve", 6)
    store.change("utility-01", ACTOR, "publish", 7)
    restored = store.change("utility-01", ACTOR, "restore", 8, store.read_version("utility-01", 1))
    assert restored["draft"]["displayName"] == "Updated utility"
    assert restored["published"]["displayName"] == "Second published version"
    assert not restored["approved"]
    store.change("utility-01", APPROVER, "approve", 9)
    published = store.change("utility-01", ACTOR, "publish", 10)
    assert published["publishedVersion"] == 3
    assert store.read_version("utility-01", 2)["displayName"] == "Second published version"


def test_concurrent_publication_commits_one_version_atomically(versioned, monkeypatch):
    store, container = versioned
    store.change("utility-01", ACTOR, "create", 0, configuration())
    store.change("utility-01", APPROVER, "approve", 1)
    operation = container.operation
    competing = True
    def race(method, utility, body=None, etag=None):
        nonlocal competing
        if method == "PUT" and competing:
            competing = False
            store.change(utility, ACTOR, "publish", 2)
        return operation(method, utility, body, etag)
    monkeypatch.setattr(container, "operation", race)
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", ACTOR, "publish", 2)
    current = store.read("utility-01")
    assert current["publishedVersion"] == 1 and current["revision"] == 3
    assert len(current["history"]) == 1
    assert [entry["action"] for entry in current["audit"]].count("publish") == 1


@pytest.mark.parametrize("corrupt", ["approval", "version", "foreign", "actor"])
def test_corrupt_review_or_published_content_fails_closed(versioned, corrupt):
    store, container = versioned
    store.change("utility-01", ACTOR, "create", 0, configuration())
    store.change("utility-01", APPROVER, "approve", 1)
    document = container.documents["utility-01"]
    if corrupt == "approval":
        document["approval"]["digest"] = "changed"
    else:
        store.change("utility-01", ACTOR, "publish", 2)
        document = container.documents["utility-01"]
        if corrupt == "version":
            document["versions"][0]["configuration"]["displayName"] = "Modified snapshot"
        elif corrupt == "foreign":
            document["versions"][0]["configuration"]["utilityId"] = "utility-02"
        else:
            document["versions"][0]["approver"] = 123
    with pytest.raises(ConfigurationUnavailable):
        store.read("utility-01")


def test_history_capacity_is_explicit_and_never_discards_published_versions(versioned):
    from target.configuration_cosmos import MAX_VERSIONS
    store, container = versioned
    store.change("utility-01", ACTOR, "create", 0, configuration())
    revision = 1
    for _ in range(MAX_VERSIONS):
        store.change("utility-01", APPROVER, "approve", revision)
        store.change("utility-01", ACTOR, "publish", revision + 1)
        revision += 2
    store.change("utility-01", APPROVER, "approve", revision)
    before = deepcopy(container.documents)
    with pytest.raises(ConfigurationConflict, match="capacity"):
        store.change("utility-01", ACTOR, "publish", revision + 1)
    assert container.documents == before
    assert len(store.read("utility-01")["history"]) == MAX_VERSIONS


def test_signed_cloud_publication_is_opt_in_scoped_and_requires_a_different_reviewer(mounted, monkeypatch):
    _, token, container = mounted
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_PUBLISHING", "true")
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_EDITORS", json.dumps({
        ACTOR: {"utility-01": ["view", "edit", "approve", "publish"]},
        APPROVER: {"utility-01": ["view", "approve"]},
    }))
    client = evidence_api.from_environment().test_client()
    origin = settings().origin
    path = "/administration/api/configuration/utilities/utility-01"
    headers = {"Authorization": "Bearer " + token(), "Origin": origin}
    created = client.post(path + "/create", base_url=origin, headers=headers,
                          json={"expectedRevision": 0, "configuration": configuration()})
    assert created.status_code == 200 and created.json["viewerIsDraftAuthor"]
    assert created.json["publicationScope"] == "cloud-configuration"
    assert client.post(path + "/approve", base_url=origin, headers=headers,
                       json={"expectedRevision": 1}).status_code == 403
    reviewer = {**headers, "Authorization": "Bearer " + token(oid=APPROVER)}
    approved = client.post(path + "/approve", base_url=origin, headers=reviewer,
                           json={"expectedRevision": 1})
    assert approved.status_code == 200 and not approved.json["viewerIsDraftAuthor"]
    assert client.post(path + "/publish", base_url=origin, headers=reviewer,
                       json={"expectedRevision": 2}).status_code == 403
    published = client.post(path + "/publish", base_url=origin, headers=headers,
                            json={"expectedRevision": 2})
    assert published.status_code == 200 and published.json["publishedVersion"] == 1
    version = client.get(path + "/versions/1", base_url=origin, headers=reviewer)
    assert version.json["configuration"] == configuration()
    assert version.json["publicationScope"] == "cloud-configuration"
    assert client.get(path + "/versions/17", base_url=origin, headers=reviewer).status_code == 404
    assert client.get(path.replace("utility-01", "utility-02") + "/versions/1",
                      base_url=origin, headers=reviewer).status_code == 403
    assert len(container.documents) == 1


@pytest.mark.parametrize("value", ["yes", "TRUE", "1"])
def test_publication_requires_an_explicit_boolean_setting(mounted, monkeypatch, value):
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_PUBLISHING", value)
    with pytest.raises(ValueError, match="true/false"):
        evidence_api.from_environment()
