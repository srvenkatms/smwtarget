from copy import deepcopy
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
import base64
import hashlib
import json
from pathlib import Path
import re
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from target.evidence import TENANT
from target.evidence_api import EntraReader, ISSUER, create_app
from target.utility_admin import create_admin_app
from target.utility_config import (
    ConfigurationConflict, ConfigurationDenied, LocalConfigurationStore,
    empty_configuration, validate_configuration,
)
from test_evidence import ACTOR, settings

APPROVER = "11111111-2222-4333-8444-555555555555"
VIEWER = "22222222-2222-4333-8444-555555555555"
UNKNOWN = "33333333-2222-4333-8444-555555555555"


def configuration(utility="utility-01"):
    value = empty_configuration(utility, "Water district")
    value["assets"] = [{
        "id": "tank-01", "label": "Tank", "type": "Tank",
        "limits": [{"tag": "TankLevelPct", "unit": "percent", "minimum": 10, "maximum": 95}],
    }]
    value["notifications"]["recipients"] = ["operator@example.test"]
    return value


@pytest.fixture
def store(tmp_path):
    return LocalConfigurationStore(tmp_path / "configuration.sqlite")


def test_scoped_persistent_configuration_review_publish_and_restore(store):
    first, second = configuration(), configuration("utility-02")
    second["assets"][0]["limits"][0]["minimum"] = 20
    store.change("utility-01", ACTOR, "create", 0, first)
    store.change("utility-02", ACTOR, "create", 0, second)
    assert store.read("utility-01")["draft"] == first
    assert store.read("utility-02")["draft"] == second
    with pytest.raises(ConfigurationDenied):
        store.change("utility-01", ACTOR, "approve", 1)
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", APPROVER, "publish", 1)
    approved = store.change("utility-01", APPROVER, "approve", 1)
    assert approved["approved"] and approved["revision"] == 2
    published = store.change("utility-01", APPROVER, "publish", 2)
    assert published["published"] == first and published["publishedVersion"] == 1
    assert published["runtimeActivation"] == "not-connected"
    restored_store = LocalConfigurationStore(store.path)
    assert restored_store.read("utility-01") == published
    changed = deepcopy(first)
    changed["displayName"] = "Updated district"
    restored_store.change("utility-01", ACTOR, "save", 3, changed)
    assert restored_store.read("utility-01")["published"] == first
    restored = restored_store.change(
        "utility-01", ACTOR, "restore", 4, restored_store.read_version("utility-01", 1))
    assert restored["draft"] == first and not restored["approved"]
    assert [row["action"] for row in restored["audit"]] == [
        "restore", "save", "publish", "approve", "create"]
    assert restored_store.read("utility-02")["revision"] == 1


def test_stale_writes_and_changed_drafts_invalidate_approval(store):
    original = configuration()
    store.change("utility-01", ACTOR, "create", 0, original)
    store.change("utility-01", APPROVER, "approve", 1)
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", ACTOR, "save", 1, original)
    changed = deepcopy(original)
    changed["notifications"]["recipients"] = ["other@example.test"]
    saved = store.change("utility-01", ACTOR, "save", 2, changed)
    assert not saved["approved"] and saved["approvedBy"] is None
    with pytest.raises(ConfigurationConflict):
        store.change("utility-01", APPROVER, "publish", 3)
    assert store.read("utility-01")["publishedVersion"] is None


def test_concurrent_writers_cannot_silently_overwrite_each_other(store):
    store.change("utility-01", ACTOR, "create", 0, configuration())
    def save(name):
        value = configuration()
        value["displayName"] = name
        try:
            return store.change("utility-01", ACTOR, "save", 1, value)["revision"]
        except ConfigurationConflict:
            return "conflict"
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(save, ("First edit", "Second edit")))
    assert sorted(str(result) for result in results) == ["2", "conflict"]
    assert len(store.read("utility-01")["audit"]) == 2


def test_published_versions_remain_immutable_and_draft_edits_are_not_active(store):
    first = configuration()
    store.change("utility-01", ACTOR, "create", 0, first)
    store.change("utility-01", APPROVER, "approve", 1)
    store.change("utility-01", APPROVER, "publish", 2)
    second = deepcopy(first)
    second["monitoring"]["intervalSeconds"] = 120
    store.change("utility-01", ACTOR, "save", 3, second)
    assert store.read("utility-01")["published"] == first
    store.change("utility-01", APPROVER, "approve", 4)
    store.change("utility-01", APPROVER, "publish", 5)
    assert store.read_version("utility-01", 1) == first
    assert store.read_version("utility-01", 2) == second


@pytest.mark.parametrize("change", [
    lambda x: x.update(utilityId="utility-02"),
    lambda x: x.update(simulation=False),
    lambda x: x.update(contextVersion="latest"),
    lambda x: x.update(extra="not-supported"),
    lambda x: x["assets"].append(deepcopy(x["assets"][0])),
    lambda x: x["assets"][0]["limits"][0].update(unit="mg/L"),
    lambda x: x["assets"][0]["limits"][0].update(minimum=float("nan")),
    lambda x: x["assets"][0]["limits"][0].update(minimum=True),
    lambda x: x["assets"][0]["limits"][0].update(maximum=101),
    lambda x: x["assets"][0]["limits"][0].update(minimum=95),
    lambda x: x["relationships"].append({"source": "tank-01", "type": "fills", "target": "foreign-tank"}),
    lambda x: x["monitoring"].update(intervalSeconds=1),
    lambda x: x["monitoring"].update(enabled="true"),
    lambda x: x["notifications"].update(recipients=["invalid\r\nBcc: other@example.test"]),
    lambda x: x["notifications"].update(recipients=["operator@example.test"] * 2),
    lambda x: x["notifications"].update(channel="arbitrary-webhook"),
])
def test_invalid_policy_never_changes_persistent_state(store, change):
    value = configuration()
    store.change("utility-01", ACTOR, "create", 0, value)
    original = store.read("utility-01")
    change(value)
    with pytest.raises(ValueError):
        store.change("utility-01", ACTOR, "save", 1, value)
    assert store.read("utility-01") == original


def test_enabling_without_explicit_recipients_or_assets_is_rejected():
    value = empty_configuration("utility-01", "District")
    value["monitoring"]["enabled"] = True
    with pytest.raises(ValueError, match="assets"):
        validate_configuration(value, "utility-01")


@pytest.fixture
def administration(store):
    config = settings()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    reader = EntraReader(config)
    reader.keys = SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=key.public_key()))
    assignments = {
        ACTOR: {"utility-01": ["view", "edit"], "utility-02": ["view", "edit"]},
        APPROVER: {"utility-01": ["view", "approve", "publish"]},
        VIEWER: {"utility-02": ["view"]},
    }
    app = create_admin_app(config, store, assignments, reader=reader)
    now = datetime.now(timezone.utc)
    def token(actor=ACTOR, **changes):
        claims = {"iss": ISSUER, "aud": config.audience, "tid": TENANT, "oid": actor,
                  "azp": config.client_id, "ver": "2.0", "scp": "Configuration.Manage",
                  "roles": ["Configuration.Administrator"],
                  "iat": now, "nbf": now - timedelta(seconds=1), "exp": now + timedelta(minutes=5)}
        return jwt.encode({**claims, **changes}, key, algorithm="RS256")
    return app.test_client(), token, store


def request(client, token, utility="", action=None, body=None, **options):
    headers = {"Authorization": "Bearer " + token, "Origin": settings().origin}
    headers.update(options.pop("headers", {}))
    path = "/api/configuration/utilities" + ("/" + utility if utility else "")
    if action:
        path += "/" + action
    if body is not None:
        return client.post(path, base_url=settings().origin, headers=headers, json=body, **options)
    return client.get(path, base_url=settings().origin, headers=headers, **options)


def test_signed_admin_lifecycle_and_foreign_utility_denial(administration):
    client, token, store = administration
    listing = request(client, token())
    assert listing.status_code == 200 and len(listing.json["utilities"]) == 2
    created = request(client, token(), "utility-01", "create",
                      {"expectedRevision": 0, "configuration": configuration()})
    assert created.status_code == 200 and created.json["revision"] == 1
    denied = request(client, token(APPROVER), "utility-02")
    assert denied.status_code == 403
    assert request(client, token(), "utility-01", "approve", {"expectedRevision": 1}).status_code == 403
    assert request(client, token(APPROVER), "utility-01", "approve", {"expectedRevision": 1}).status_code == 200
    published = request(client, token(APPROVER), "utility-01", "publish", {"expectedRevision": 2})
    assert published.status_code == 200 and published.json["publishedVersion"] == 1
    exported = request(client, token(), "utility-01/versions/1")
    assert exported.status_code == 200 and exported.json["configuration"] == configuration()
    assert request(client, token(VIEWER), "utility-01/versions/1").status_code == 403
    assert request(client, token(VIEWER), "utility-02", "create",
                   {"expectedRevision": 0, "configuration": configuration("utility-02")}).status_code == 403
    assert published.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in published.headers["Content-Security-Policy"]


@pytest.mark.parametrize("reverse", [False, True])
def test_target_group_assignments_do_not_enable_cloud_self_approval_in_local_store(store, reverse):
    from target.authorization import assigned_permissions
    assignments = json.loads(
        (Path(__file__).resolve().parents[1] / "config" / "demo-configuration-editors.json").read_text())
    author = "cf90ed60-a38b-4dab-a33b-d4456b20800a"
    reviewer = "9b9790d6-f4e2-4726-90d7-68b2eecce546"
    if reverse:
        author, reviewer = reviewer, author
    reader = SimpleNamespace(assigned_identity=lambda token, grants:
                             (token, assigned_permissions(token, ["Target.ApproverPublisher"], grants)))
    client = create_admin_app(settings(), store, assignments, reader=reader).test_client()
    utility = "utility-demo-001"
    created = request(client, author, utility, "create",
                      {"expectedRevision": 0, "configuration": configuration(utility)})
    assert created.status_code == 200
    assert request(client, reviewer, utility).status_code == 200
    assert request(client, author, utility, "publish", {"expectedRevision": 1}).status_code == 409
    assert request(client, author, utility, "approve", {"expectedRevision": 1}).status_code == 403
    assert request(client, reviewer, utility, "publish", {"expectedRevision": 1}).status_code == 409
    assert request(client, reviewer, utility, "approve", {"expectedRevision": 1}).status_code == 200
    published = request(client, author, utility, "publish", {"expectedRevision": 2})
    assert published.status_code == 200 and published.json["publishedVersion"] == 1
    assert published.json["runtimeActivation"] == "not-connected"
    assert request(client, "9b9790d6-f4e2-4726-90d7-68b2eecce546", "utility-02").status_code == 403


@pytest.mark.parametrize("damage", ["approval-claim", "foreign-tag-type", "duplicate-tag", "non-utc"])
def test_combined_context_rejects_claimed_authority_or_invalid_simulator_bindings(damage):
    value = configuration()
    value["plantContext"] = {"validFrom": "2026-12-01T00:00:00Z", "provenance": "Fixture reviewed mapping source"}
    if damage == "approval-claim":
        value["plantContext"]["approvedBy"] = APPROVER
    elif damage == "foreign-tag-type":
        value["assets"][0]["type"] = "Pump"
    elif damage == "duplicate-tag":
        duplicate = deepcopy(value["assets"][0])
        duplicate["id"] = "tank-02"
        value["assets"].append(duplicate)
    else:
        value["plantContext"]["validFrom"] = "2026-12-01T00:00:00"
    with pytest.raises(ValueError):
        validate_configuration(value, "utility-01")


@pytest.mark.parametrize("changes", [
    {"scp": "Evidence.Read"}, {"roles": ["Evidence.Reader"]}, {"idtyp": "app"},
    {"azp": UNKNOWN}, {"tid": UNKNOWN}, {"oid": UNKNOWN},
])
def test_reader_or_unassigned_actor_cannot_administer(administration, changes):
    client, token, store = administration
    response = request(client, token(**changes))
    assert response.status_code in (401, 403)
    with pytest.raises(KeyError):
        store.read("utility-01")


def test_write_boundary_revision_and_json_contract(administration):
    client, token, store = administration
    body = {"expectedRevision": 0, "configuration": configuration()}
    assert request(client, token(), "utility-01", "create", body,
                   headers={"Origin": "https://foreign.test"}).status_code == 403
    assert request(client, token(), "utility-01", "create", body,
                   headers={"Origin": ""}).status_code == 403
    assert request(client, token(), "utility-01", "create", body).status_code == 200
    assert request(client, token(), "utility-01", "create", body).status_code == 409
    bad = {"expectedRevision": 1, "configuration": {**configuration(), "utilityId": "utility-02"}}
    assert request(client, token(), "utility-01", "save", bad).status_code == 400
    duplicate = client.post("/api/configuration/utilities/utility-01/save",
        base_url=settings().origin,
        headers={"Authorization": "Bearer " + token(), "Origin": settings().origin},
        content_type="application/json",
        data='{"expectedRevision":1,"expectedRevision":2,"configuration":{}}')
    assert duplicate.status_code == 400
    assert store.read("utility-01")["revision"] == 1


def test_admin_is_not_implicitly_mounted_in_evidence_runtime():
    client = create_app(settings(), None).test_client()
    response = client.get("/api/configuration/utilities", base_url=settings().origin)
    assert response.status_code != 200
    assert client.get("/", base_url=settings().origin).status_code == 200


def test_admin_ui_is_explicit_about_development_scope(administration):
    client, _, _ = administration
    page = client.get("/", base_url=settings().origin)
    assert page.status_code == 200
    assert b"Saving here does not send emails, change equipment controls or start monitoring." in page.data
    assert b"utility_admin.js" in page.data
    config = client.get("/admin-config", base_url=settings().origin)
    assert config.json["scope"].endswith("/Configuration.Manage")
    assert config.json["runtimeActivation"] == "not-connected"


def test_setup_links_to_self_contained_simulation_with_hash_limited_scripts(administration):
    client, _, store = administration
    page = client.get("/", base_url=settings().origin)
    assert b'href="/simulation" target="_blank" rel="noopener noreferrer"' in page.data
    response = client.get("/simulation", base_url=settings().origin)
    source = (Path(__file__).resolve().parents[1] / "docs" / "simulations"
              / "data-decision-simulation.html").read_text(encoding="utf-8")
    assert response.status_code == 200 and response.mimetype == "text/html"
    rendered = response.data.decode("utf-8")
    assert "Generate utility test data" in rendered and "Show test result" in rendered
    assert rendered.index('id="play"') < rendered.index('id="utility-generate"') < rendered.index('id="step"')
    assert "Real utility test - synthetic data in Azure" in rendered
    assert "Browser-only simulation" in rendered
    assert "generation does not start the animation" in rendered
    assert "http-equiv=\"Content-Security-Policy\"" not in rendered
    assert "/static/workspace_session.js" in rendered and "/static/simulation_data.js" in rendered
    assert "Generate utility test data" not in source  # Standalone artifact remains offline.
    policy = response.headers["Content-Security-Policy"]
    assert "connect-src 'self'" in policy and "'unsafe-inline'" not in policy
    assert "frame-ancestors 'none'" in policy
    for tag in ("script", "style"):
        blocks = re.findall(fr"<{tag}>(.*?)</{tag}>", source, re.DOTALL)
        assert blocks
        for block in blocks:
            digest = base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode()
            assert "'sha256-" + digest + "'" in policy
    assert ' style="' not in source
    with pytest.raises(KeyError, match="not registered"):
        store.read("utility-01")
    assert response.headers["Cache-Control"] == "no-store"
    assert "script-src 'self'" in page.headers["Content-Security-Policy"]


@pytest.mark.parametrize("base_url,headers", [
    ("http://portal.platform.swutgt.internal", {}),
    ("https://untrusted.invalid", {}),
    ("https://portal.platform.swutgt.internal", {"Origin": "https://untrusted.invalid"}),
])
def test_simulation_keeps_setup_origin_boundary(administration, base_url, headers):
    client, _, _ = administration
    assert client.get("/simulation", base_url=base_url, headers=headers).status_code == 403


def test_storage_failure_is_not_an_empty_utility(administration, monkeypatch):
    import sqlite3
    client, token, store = administration
    def failed(*args):
        raise sqlite3.OperationalError("development storage unavailable")
    monkeypatch.setattr(store, "read", failed)
    assert request(client, token(), "utility-01").status_code == 503
