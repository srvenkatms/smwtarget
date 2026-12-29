from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from target.authorization import SELF_APPROVAL
from target.configuration_cosmos import CosmosConfigurationStore
from target.cyber_review_api import create_cyber_review_app
from target.evidence import TENANT, UTILITY
from target.evidence_api import EntraReader, ISSUER, create_app
from target.utility_admin import create_admin_app
from test_configuration_cosmos import Container
from test_cyber_review import setup_review, INCIDENT
from test_evidence import settings
from test_utility_configuration import ACTOR, APPROVER, configuration


def signed_reader():
    reader = EntraReader(settings())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    reader.keys = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=key.public_key()))
    now = datetime.now(timezone.utc)
    def token(actor, role, **changes):
        return jwt.encode({
            "iss": ISSUER, "aud": settings().audience, "tid": TENANT, "oid": actor,
            "azp": settings().client_id, "ver": "2.0", "scp": "Configuration.Manage",
            "roles": [role], "iat": now, "nbf": now - timedelta(seconds=1),
            "exp": now + timedelta(minutes=5), **changes,
        }, key, algorithm="RS256")
    return reader, token


def profile(name):
    return json.loads((Path(__file__).resolve().parents[1] / "config" / name).read_text())


def request(client, token, path, body=None):
    return client.open(path, method="POST" if body is not None else "GET",
        base_url=settings().origin, headers={"Authorization": "Bearer " + token, "Origin": settings().origin},
        **({"json": body} if body is not None else {}))


@pytest.mark.parametrize("scopes,roles,read_status,review_status", [
    ("Evidence.Read Configuration.Manage", ["Evidence.Reader", "Target.ApproverPublisher"], 200, 200),
    ("Evidence.Read Configuration.Manage", ["Evidence.Reader"], 200, 401),
    ("Evidence.Read Configuration.Manage", ["Target.ApproverPublisher"], 401, 200),
    ("Configuration.Manage", ["Target.Approver"], 401, 200),
    ("Evidence.Read", ["Evidence.Reader", "Target.ApproverPublisher"], 200, 401),
])
def test_dashboard_shared_token_does_not_merge_reader_and_investigation_authority(
        scopes, roles, read_status, review_status):
    reader, token = signed_reader()
    workflow, *_ = setup_review()
    evidence = create_app(settings(), SimpleNamespace(snapshot=lambda _: {
        "utilityId": UTILITY, "records": [], "sourceErrors": []}), reader).test_client()
    review = create_cyber_review_app(settings(), workflow, profile("demo-cyber-reviewers.json"),
                                    reader=reader).test_client()
    bearer = token(ACTOR, roles[0], roles=roles, scp=scopes)
    assert request(evidence, bearer, f"/api/utilities/{UTILITY}/evidence").status_code == read_status
    result = request(review, bearer, "/api/access")
    assert result.status_code == review_status
    if review_status == 200:
        assert result.json["utilityId"] == UTILITY


@pytest.mark.parametrize("actor", [ACTOR, APPROVER])
def test_native_application_roles_admit_full_members_and_restrict_approvers(actor):
    reader, token = signed_reader()
    store = CosmosConfigurationStore(Container(), [UTILITY], publication_enabled=True)
    client = create_admin_app(settings(), store, profile("demo-configuration-editors.json"),
        reader=reader, cloud_drafts=True, cloud_publication=True).test_client()
    base = "/api/configuration/utilities"
    member = token(actor, "Target.ApproverPublisher")
    only = token(APPROVER, "Target.Approver")
    assert request(client, member, base).json["utilities"][0]["utilityId"] == UTILITY
    assert request(client, member, base + "/utility-02").status_code == 403
    assert request(client, member, base + "/" + UTILITY + "/create",
                   {"expectedRevision": 0, "configuration": configuration(UTILITY)}).status_code == 200
    for action, body in (("save", {"expectedRevision": 1, "configuration": configuration(UTILITY)}),
                         ("publish", {"expectedRevision": 1})):
        assert request(client, only, base + "/" + UTILITY + "/" + action, body).status_code == 403
    for bad in (token(actor, "Configuration.Administrator"),
                token(actor, "Target.ApproverPublisher", azp="wrong-client"),
                token(actor, "Target.ApproverPublisher", idtyp="app"),
                token(actor, "Target.ApproverPublisher", roles=["role:Target.ApproverPublisher"])):
        assert request(client, bad, base + "/" + UTILITY).status_code in (401, 403)
    approved = request(client, member, base + "/" + UTILITY + "/approve", {"expectedRevision": 1})
    assert approved.status_code == 200 and approved.json["approvalMode"] == SELF_APPROVAL
    published = request(client, member, base + "/" + UTILITY + "/publish", {"expectedRevision": 2})
    assert published.status_code == 200 and published.json["publishedVersion"] == 1
    assert store.read_published(UTILITY, 1)["approver"] == actor


@pytest.mark.parametrize("review_role", ["Target.ApproverPublisher", "Target.Approver"])
def test_report_group_self_review_is_explicit_and_approver_group_cannot_import(review_role):
    reader, token = signed_reader()
    workflow, packet, _, _, _ = setup_review()
    client = create_cyber_review_app(settings(), workflow, profile("demo-cyber-reviewers.json"),
                                    reader=reader).test_client()
    base = "/api/utilities/" + UTILITY + "/cases"
    member, approver = token(ACTOR, "Target.ApproverPublisher"), token(APPROVER, "Target.Approver")
    assert request(client, approver, base, {"expectedRevision": 0, "report": packet}).status_code == 403
    saved = request(client, member, base, {"expectedRevision": 0, "report": packet})
    assert saved.status_code == 200
    body = {"expectedRevision": 1, "packetSha256": saved.json["versions"][-1]["packetSha256"],
            "decision": "approve", "note": "Fixture source checked.", "nativeSourceChecked": True}
    assert request(client, member, base + "/" + INCIDENT + "/review",
                   {**body, "allow_self_approval": True}).status_code == 400
    assert request(client, member, base + "/" + INCIDENT + "/review",
                   {**body, "nativeSourceChecked": False}).status_code == 403
    reviewer = member if review_role == "Target.ApproverPublisher" else approver
    reviewed = request(client, reviewer, base + "/" + INCIDENT + "/review", body)
    assert reviewed.status_code == 200
    assert reviewed.json["review"]["reviewer"] == (ACTOR if reviewer == member else APPROVER)
    if reviewer == member:
        assert reviewed.json["review"]["approvalMode"] == SELF_APPROVAL
    else:
        assert "approvalMode" not in reviewed.json["review"]
    handoff = request(client, member, base + "/" + INCIDENT + "/handoff")
    assert handoff.status_code == 200 and handoff.json["notification"] == "not-sent"


def test_approval_only_group_can_approve_without_receiving_edit_or_publish_authority():
    reader, token = signed_reader()
    store = CosmosConfigurationStore(Container(), [UTILITY], publication_enabled=True)
    store.change(UTILITY, ACTOR, "create", 0, configuration(UTILITY))
    client = create_admin_app(settings(), store, profile("demo-configuration-editors.json"),
        reader=reader, cloud_drafts=True, cloud_publication=True).test_client()
    path = "/api/configuration/utilities/" + UTILITY + "/"
    only = token(APPROVER, "Target.Approver")
    assert request(client, only, path + "approve", {"expectedRevision": 1}).status_code == 200
    assert request(client, only, path + "publish", {"expectedRevision": 2}).status_code == 403
