from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from target import evidence_api, monitoring_state
from target.cyber_review import CyberReview, CyberReviewConflict, CyberReviewDenied, checked_assignments
from target.cyber_review_api import create_cyber_review_app
from target.evidence import TENANT, UTILITY
from target.monitoring_state import CosmosWorkflowStore, PrivateWorkflowContainer, WorkflowCapacity
from target.utility_config import configuration_digest
from test_evidence import settings
from test_monitoring_context import NOW, WORKSPACE, sources
from test_monitoring_workflow import MemoryContainer
from test_utility_configuration import ACTOR, APPROVER, UNKNOWN

INCIDENT = "a0000000-0000-4000-8000-000000000001"


def setup_review():
    context, configurations, policy, control, _ = sources()
    policy["assets"].extend([
        {"id": "hmi-01", "label": "HMI", "type": "HMI", "limits": []},
        {"id": "plc-01", "label": "PLC", "type": "Controller", "limits": []},
        {"id": "pump-01", "label": "Pump", "type": "Pump", "limits": []},
    ])
    policy["relationships"] = [
        {"source": "hmi-01", "type": "operates", "target": "plc-01"},
        {"source": "plc-01", "type": "controls", "target": "pump-01"},
        {"source": "pump-01", "type": "fills", "target": "tank-01"},
    ]
    configurations.change(UTILITY, ACTOR, "save", 3, policy)
    configurations.change(UTILITY, APPROVER, "approve", 4)
    configurations.change(UTILITY, ACTOR, "publish", 5)
    container = MemoryContainer()
    store = CosmosWorkflowStore(container, [UTILITY], document_id="cyber-review")
    workflow = CyberReview(store, context, clock=lambda: NOW)
    packet = {
        "sentinelIncidentId": INCIDENT, "defenderIncidentId": "12345",
        "nativeSessionId": "fixture-native-session-not-live",
        "activityStart": (NOW - timedelta(minutes=10)).isoformat(),
        "activityEnd": (NOW - timedelta(minutes=5)).isoformat(),
        "reportMarkdown": "# FIXTURE native report\nFailed sign-ins; compromise not established.\n",
        "assetIds": ["tank-01"], "configurationVersion": 2,
    }
    return workflow, packet, container, context, control


def approve(workflow, case):
    return workflow.review(INCIDENT, APPROVER, case["revision"], case["versions"][-1]["packetSha256"],
                           "approve", "Fixture: checked actual report and mapping in native UI.", True)


@pytest.mark.parametrize("approval_mode", ["independent", "poc-self-approval", "role-authorized-self-approval"])
def test_combined_publication_supplies_exact_reviewed_context_without_legacy_pins_or_context_writes(approval_mode):
    workflow, packet, _, context, _ = setup_review()
    configurations = context.configurations
    policy = configurations.read_published(UTILITY, 2)["configuration"]
    policy["plantContext"] = {"validFrom": (NOW - timedelta(days=1)).isoformat(),
                              "provenance": "Fixture human-checked simulator mappings"}
    configurations.change(UTILITY, ACTOR, "save", 6, policy)
    configurations.change(UTILITY, APPROVER if approval_mode == "independent" else ACTOR, "approve", 7,
                          context_reviewed=True, allow_poc_self_approval=approval_mode == "poc-self-approval",
                          allow_self_approval=approval_mode == "role-authorized-self-approval")
    configurations.change(UTILITY, ACTOR, "publish", 8)
    context.reviews = {}
    context.contexts = SimpleNamespace(read=lambda *args: pytest.fail("No separate context read/write or pin fallback"))
    packet["configurationVersion"] = 3
    offered = workflow.configuration(3)
    assert [asset["id"] for asset in offered["assets"]] == ["tank-01"]
    saved = workflow.submit(ACTOR, 0, packet)
    with pytest.raises(CyberReviewDenied, match="submitter"):
        workflow.review(INCIDENT, ACTOR, saved["revision"], saved["versions"][-1]["packetSha256"],
                        "approve", "Fixture: this must not self-approve a security report.", True)
    approve(workflow, saved)
    handoff = workflow.handoff(INCIDENT)
    assert handoff["packet"]["binding"]["contextSha256"] == offered["contextSha256"]
    joined = context.read(UTILITY, 3)
    assert joined["configurationApprovalMode"] == approval_mode
    if approval_mode != "independent":
        assert any("not independent review" in limitation for limitation in joined["limitations"])
    assert handoff["impactAssessment"] == "not-performed" and handoff["notification"] == "not-sent"
    changed = deepcopy(policy)
    changed["plantContext"]["validFrom"] = (NOW + timedelta(days=1)).isoformat()
    configurations.change(UTILITY, ACTOR, "save", 9, changed)
    configurations.change(UTILITY, APPROVER, "approve", 10, context_reviewed=True)
    configurations.change(UTILITY, ACTOR, "publish", 11)
    with pytest.raises(CyberReviewDenied):
        workflow.configuration(4)
    assert workflow.handoff(INCIDENT) == handoff


def test_native_export_independent_review_handoff_persists_but_never_claims_dispatch():
    workflow, packet, container, _, _ = setup_review()
    saved = workflow.submit(ACTOR, 0, packet)
    assert saved["review"] is None and saved["handoff"] is None
    assert saved["versions"][0]["packet"]["binding"]["workspaceId"] == WORKSPACE
    with pytest.raises(CyberReviewDenied):
        workflow.handoff(INCIDENT)
    reviewed = approve(workflow, saved)
    assert reviewed["review"]["reviewer"] == APPROVER
    assert reviewed["handoff"]["status"] == "ready-not-dispatched"
    restored = CyberReview(
        CosmosWorkflowStore(container, [UTILITY], document_id="cyber-review"),
        workflow.context, clock=lambda: NOW)
    assert restored.read(INCIDENT) == reviewed
    handoff = restored.handoff(INCIDENT)
    assert handoff["packet"]["reportMarkdown"] == packet["reportMarkdown"]
    assert handoff["review"]["verificationMethod"] == "human-attestation-not-api-verification"
    assert handoff["impactAssessment"] == "not-performed" and handoff["notification"] == "not-sent"
    assert restored.handoff(INCIDENT) == handoff
    state = restored.store.read(UTILITY)
    assert state["id"] == "cyber-review" and not state["tasks"] and not state["notifications"]


def test_report_replacement_invalidates_review_and_stale_review_cannot_authorize_new_version():
    workflow, packet, _, _, _ = setup_review()
    saved = workflow.submit(ACTOR, 0, packet)
    reviewed = approve(workflow, saved)
    changed = deepcopy(packet)
    changed["reportMarkdown"] += "A revised finding requires a new review.\n"
    replaced = workflow.submit(ACTOR, reviewed["revision"], changed)
    assert replaced["review"] is None and replaced["handoff"] is None
    assert len(replaced["versions"]) == 2 and len(replaced["audit"]) == 3
    assert replaced["audit"][1]["note"] == reviewed["review"]["note"]
    assert replaced["audit"][1]["nativeSourceCheckedByReviewer"] is True
    assert replaced["audit"][1]["verificationMethod"] == "human-attestation-not-api-verification"
    with pytest.raises(CyberReviewConflict):
        approve(workflow, saved)
    with pytest.raises(CyberReviewDenied):
        workflow.handoff(INCIDENT)
    assert approve(workflow, replaced)["handoff"]["id"] != reviewed["handoff"]["id"]


def test_rejection_self_review_missing_attestation_and_duplicate_decision_never_dispatch():
    workflow, packet, _, _, _ = setup_review()
    saved = workflow.submit(ACTOR, 0, packet)
    digest = saved["versions"][-1]["packetSha256"]
    with pytest.raises(CyberReviewDenied, match="submitter"):
        workflow.review(INCIDENT, ACTOR, 1, digest, "approve", "Self review.", True)
    with pytest.raises(CyberReviewDenied, match="Verify"):
        workflow.review(INCIDENT, APPROVER, 1, digest, "approve", "Not checked.", False)
    rejected = workflow.review(INCIDENT, APPROVER, 1, digest, "reject", "Source not verified.", False)
    assert rejected["handoff"] is None and rejected["review"]["decision"] == "reject"
    with pytest.raises(CyberReviewDenied):
        workflow.handoff(INCIDENT)
    with pytest.raises(CyberReviewConflict, match="already"):
        approve(workflow, rejected)
    assert workflow.read(INCIDENT) == rejected


def test_unchanged_submission_is_a_noop_but_changed_context_requires_new_review():
    workflow, packet, _, context, _ = setup_review()
    saved = approve(workflow, workflow.submit(ACTOR, 0, packet))
    duplicate = workflow.submit(ACTOR, saved["revision"], packet)
    assert duplicate == saved
    original = workflow.context.read_binding
    def changed(utility, version):
        value = original(utility, version)
        value["context"]["reference"]["contentSha256"] = "b" * 64
        return value
    workflow.context.read_binding = changed
    with pytest.raises(CyberReviewDenied, match="bindings changed"):
        workflow.handoff(INCIDENT)
    updated = workflow.submit(ACTOR, saved["revision"], packet)
    assert updated["review"] is None and len(updated["versions"]) == 2
    assert context.workspace == WORKSPACE


@pytest.mark.parametrize("damage", ["unreviewed", "foreign", "unmapped", "no-hmi", "future", "oversize", "duplicate-asset"])
def test_bad_provenance_mapping_scope_or_time_cannot_enter_review(damage):
    workflow, packet, container, _, _ = setup_review()
    original = workflow.context.read_binding
    if damage in ("unreviewed", "foreign", "unmapped", "no-hmi"):
        def altered(utility, version):
            value = original(utility, version)
            if damage == "unreviewed":
                value["context"]["approvalVerified"] = False
            elif damage == "foreign":
                value["utilityId"] = "utility-02"
            elif damage == "unmapped":
                value["context"]["relationships"] = []
            else:
                policy = value["configuration"]["configuration"]
                policy["assets"] = [asset for asset in policy["assets"] if asset["id"] != "hmi-01"]
                policy["relationships"] = []
                value["configuration"]["contentSha256"] = configuration_digest(policy)
            return value
        workflow.context.read_binding = altered
    elif damage == "future":
        packet["activityEnd"] = (NOW + timedelta(seconds=1)).isoformat()
    elif damage == "oversize":
        packet["reportMarkdown"] = "\u00e9" * 32001
    else:
        packet["assetIds"] *= 2
    with pytest.raises((ValueError, CyberReviewDenied)):
        workflow.submit(ACTOR, 0, packet)
    assert not container.operations


def test_review_compare_and_swap_rechecks_selected_report_after_source_read():
    workflow, packet, _, _, _ = setup_review()
    saved = workflow.submit(ACTOR, 0, packet)
    original = workflow._binding
    def concurrent_binding(version, assets):
        value = original(version, assets)
        revised = deepcopy(packet)
        revised["reportMarkdown"] += "Concurrent source change.\n"
        workflow._binding = original
        workflow.submit(ACTOR, 1, revised)
        return value
    workflow._binding = concurrent_binding
    with pytest.raises(CyberReviewConflict):
        approve(workflow, saved)
    assert workflow.read(INCIDENT)["review"] is None


def test_full_report_history_rejects_replacement_without_evicting_evidence():
    workflow, packet, _, _, _ = setup_review()
    for revision in range(8):
        packet["reportMarkdown"] = f"# Fixture report revision {revision + 1}"
        saved = workflow.submit(ACTOR, revision, packet)
    packet["reportMarkdown"] = "# Ninth fixture report must not displace history"
    with pytest.raises(WorkflowCapacity, match="nothing was evicted"):
        workflow.submit(ACTOR, saved["revision"], packet)
    assert workflow.read(INCIDENT) == saved


def test_private_transport_and_store_cannot_cross_the_monitoring_document(monkeypatch):
    class Connection:
        def __init__(self, *args, **kwargs):
            pass
        def connect(self):
            pass
        def request(self, method, path, **kwargs):
            calls.append((method, path))
        def getresponse(self):
            return SimpleNamespace(status=404, read=lambda _: b"{}")
        def close(self):
            pass
    calls = []
    monkeypatch.setattr(monitoring_state, "PrivateConnection", Connection)
    credential = SimpleNamespace(get_token=lambda _: SimpleNamespace(token="fixture"))
    transport = PrivateWorkflowContainer("https://cosmos-target-abc.documents.azure.com", credential,
                                         document_id="cyber-review")
    with pytest.raises(KeyError):
        transport.operation("GET", UTILITY)
    assert calls == [("GET", monitoring_state.COLLECTION + "/cyber-review")]
    with pytest.raises(ValueError):
        transport.operation("POST", UTILITY, {"id": "workflow", "utilityId": UTILITY})
    with pytest.raises(ValueError):
        CosmosWorkflowStore(transport, [UTILITY])
    with pytest.raises(ValueError):
        CyberReview(CosmosWorkflowStore(MemoryContainer(), [UTILITY]), SimpleNamespace(workspace=WORKSPACE))


def api_fixture():
    workflow, packet, _, _, _ = setup_review()
    actor = {"id": ACTOR}
    def identity(token, *, scope, role):
        if token != "fixture-token":
            raise jwt.InvalidTokenError()
        assert scope == "Configuration.Manage" and role == "Configuration.Administrator"
        return actor["id"]
    assignments = {ACTOR: {UTILITY: ["view", "submit"]}, APPROVER: {UTILITY: ["view", "review"]}}
    app = create_cyber_review_app(settings(), workflow, assignments,
                                  reader=SimpleNamespace(identity=identity))
    app.testing = True
    return app.test_client(), workflow, packet, actor


def test_authenticated_api_cannot_bypass_review_scope_revision_or_same_origin():
    client, workflow, packet, actor = api_fixture()
    origin = settings().origin
    path = f"/api/utilities/{UTILITY}/cases"
    headers = {"Authorization": "Bearer fixture-token", "Origin": origin}
    assert client.post(path, base_url=origin, json={"expectedRevision": 0, "report": packet}).status_code == 403
    bad = client.post(path, base_url=origin, headers={"Authorization": "Bearer fixture-token"},
                      json={"expectedRevision": 0, "report": packet})
    assert bad.status_code == 403
    assert client.post(path, base_url=origin, headers=headers,
                       data='{"expectedRevision":0,"expectedRevision":0}', content_type="application/json").status_code == 400
    saved = client.post(path, base_url=origin, headers=headers,
                         json={"expectedRevision": 0, "report": packet})
    assert saved.status_code == 200 and saved.json["review"] is None
    review_path = f"{path}/{INCIDENT}/review"
    request = {"expectedRevision": 1, "packetSha256": saved.json["versions"][-1]["packetSha256"],
               "decision": "approve", "note": "Fixture native review.", "nativeSourceChecked": True}
    assert client.post(review_path, base_url=origin, headers=headers, json=request).status_code == 403
    actor["id"] = APPROVER
    assert client.post(review_path, base_url=origin, headers=headers, json=request).status_code == 200
    handoff = client.get(f"{path}/{INCIDENT}/handoff", base_url=origin, headers=headers)
    assert handoff.status_code == 200 and handoff.json["impactAssessment"] == "not-performed"
    assert handoff.headers["Cache-Control"] == "no-store"
    assert client.post(review_path, base_url=origin, headers=headers, json=request).status_code == 409
    assert client.get(path.replace(UTILITY, "utility-02") + f"/{INCIDENT}",
                       base_url=origin, headers=headers).status_code == 403
    actor["id"] = UNKNOWN
    assert client.get(f"{path}/{INCIDENT}", base_url=origin, headers=headers).status_code == 403
    assert workflow.read(INCIDENT)["review"]["reviewer"] == APPROVER


def test_actor_and_asset_metadata_require_separate_grants_and_cannot_publish_or_create_cases():
    client, workflow, _, actor = api_fixture()
    origin = settings().origin
    headers = {"Authorization": "Bearer fixture-token"}
    path = f"/api/utilities/{UTILITY}/configuration/2"
    assert client.get("/api/access", base_url=origin).status_code == 401
    assert client.get(path, base_url=origin).status_code == 401
    access = client.get("/api/access", base_url=origin, headers=headers)
    assert access.json == {"actorId": ACTOR, "utilityId": UTILITY, "permissions": ["view", "submit"]}
    selected = client.get(path, base_url=origin, headers=headers)
    assert selected.status_code == 200 and selected.json["configurationVersion"] == 2
    assert [asset["id"] for asset in selected.json["assets"]] == ["tank-01"]
    assert selected.json["workspaceId"] == WORKSPACE
    assert workflow.store.read(UTILITY)["cases"] == {}
    assert client.get(path.replace(UTILITY, "utility-02"), base_url=origin, headers=headers).status_code == 403
    assert client.get(path + "?version=1", base_url=origin, headers=headers).status_code == 400
    actor["id"] = UNKNOWN
    assert client.get("/api/access", base_url=origin, headers=headers).status_code == 403
    assert client.get(path, base_url=origin, headers=headers).status_code == 403


def test_missing_case_is_distinct_from_a_broken_persistence_contract(monkeypatch):
    client, workflow, _, _ = api_fixture()
    path = f"/api/utilities/{UTILITY}/cases/{INCIDENT}"
    headers = {"Authorization": "Bearer fixture-token"}
    assert client.get(path, base_url=settings().origin, headers=headers).status_code == 404
    monkeypatch.setattr(workflow.store, "read_existing", lambda _: {})
    assert client.get(path, base_url=settings().origin, headers=headers).status_code == 503


def test_asset_selection_and_submission_both_reject_missing_monitored_tag_mappings():
    workflow, packet, container, context, _ = setup_review()
    original = context.read_binding
    def missing_mapping(utility, version):
        value = original(utility, version)
        value["mappingGaps"].append({"assetId": "tank-01", "tag": "TankLevel",
                                     "reason": "missing-reviewed-mapping"})
        return value
    context.read_binding = missing_mapping
    with pytest.raises(CyberReviewDenied, match="No monitored assets"):
        workflow.configuration(2)
    with pytest.raises(CyberReviewDenied, match="complete tag mappings"):
        workflow.submit(ACTOR, 0, packet)
    assert not container.operations


def test_asset_selection_cannot_turn_unreviewed_seed_context_into_authority():
    workflow, _, container, context, _ = setup_review()
    context.reviews = {}
    with pytest.raises(CyberReviewDenied, match="pinned reviewed context"):
        workflow.configuration(2)
    assert not container.operations


@pytest.mark.parametrize("grant", [
    {ACTOR: {"utility-02": ["view", "review"]}}, {ACTOR: {UTILITY: ["review"]}},
    {ACTOR: {UTILITY: ["view", "publish"]}}, {ACTOR: {UTILITY: ["view", "review", "review"]}},
])
def test_configuration_grants_are_not_implicitly_cyber_grants(grant):
    with pytest.raises(ValueError):
        checked_assignments(grant)


@pytest.fixture
def signed_identity():
    config = settings()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    reader = evidence_api.EntraReader(config)
    reader.keys = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=key.public_key()))
    now = datetime.now(timezone.utc)
    def token(**changes):
        claims = {"iss": evidence_api.ISSUER, "aud": config.audience, "tid": TENANT, "oid": ACTOR,
                  "azp": config.client_id, "ver": "2.0", "scp": "Configuration.Manage",
                  "roles": ["Configuration.Administrator"], "iat": now,
                  "nbf": now - timedelta(seconds=1), "exp": now + timedelta(minutes=5)}
        return jwt.encode({**claims, **changes}, key, algorithm="RS256")
    return reader, token


@pytest.mark.parametrize("changes", [
    {"scp": "Evidence.Read", "roles": ["Evidence.Reader"]},
    {"roles": []}, {"idtyp": "app"}, {"tid": UNKNOWN},
    {"azp": UNKNOWN}, {"aud": UNKNOWN},
    {"exp": datetime.now(timezone.utc) - timedelta(minutes=1)},
])
def test_signed_reader_app_foreign_and_expired_tokens_cannot_submit(signed_identity, changes):
    reader, token = signed_identity
    workflow, packet, container, _, _ = setup_review()
    client = create_cyber_review_app(
        settings(), workflow, {ACTOR: {UTILITY: ["view", "submit"]}}, reader=reader).test_client()
    origin = settings().origin
    result = client.post(f"/api/utilities/{UTILITY}/cases", base_url=origin,
                         headers={"Origin": origin, "Authorization": "Bearer " + token(**changes)},
                         json={"expectedRevision": 0, "report": packet})
    assert result.status_code == 401 and not container.operations


@pytest.mark.parametrize("impact_runtime", [False, True])
def test_explicit_production_mount_preserves_admin_and_requires_separate_cyber_grants(monkeypatch, signed_identity, impact_runtime):
    reader, token = signed_identity
    workflow, packet, container, context, _ = setup_review()
    monkeypatch.setattr(evidence_api, "settings_from_environment", settings)
    monkeypatch.setattr(evidence_api, "ManagedIdentityCredential", lambda: object())
    monkeypatch.setattr(evidence_api, "MonitorEvidence", lambda *args: SimpleNamespace())
    monkeypatch.setattr(evidence_api, "EntraReader", lambda _: reader)
    monkeypatch.setattr("target.utility_admin.EntraReader", lambda _: reader)
    monkeypatch.setattr("target.cyber_review_api.EntraReader", lambda _: reader)
    monkeypatch.setattr("target.monitoring_context.MonitoringContext", lambda *args, **kwargs: context)
    impact_container = MemoryContainer()
    def transport(endpoint, credential, *, document_id):
        assert endpoint == "https://cosmos-target-fixture.documents.azure.com"
        assert document_id in ("cyber-review", "cyber-impact")
        selected = container if document_id == "cyber-review" else impact_container
        selected.document_id = document_id
        return selected
    monkeypatch.setattr(monitoring_state, "PrivateWorkflowContainer", transport)
    monkeypatch.setattr("target.cyber_impact_runtime.PrivateWorkflowContainer", transport)
    for key in ("EVIDENCE_MONITORING_CONTEXT_REVIEWS", "EVIDENCE_MONITORING_KNOWLEDGE", "EVIDENCE_MONITORING_RUNTIME"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("EVIDENCE_IQ_COSMOS_ENDPOINT", "https://cosmos-target-fixture.documents.azure.com")
    monkeypatch.setenv("EVIDENCE_IQ_CONTEXT_VERSION", "1.0.0")
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_EDITORS", json.dumps({ACTOR: {UTILITY: ["view", "edit"]}}))
    monkeypatch.setenv("EVIDENCE_CONFIGURATION_PUBLISHING", "true")
    monkeypatch.setenv("EVIDENCE_MONITORING_CONTEXT_ENABLED", "true")
    monkeypatch.setenv("EVIDENCE_CYBER_REVIEW_ASSIGNMENTS", json.dumps({ACTOR: {UTILITY: ["view", "submit"]}}))
    monkeypatch.delenv("EVIDENCE_CYBER_IMPACT_RUNTIME", raising=False)
    if impact_runtime:
        monkeypatch.setenv("EVIDENCE_CYBER_IMPACT_RUNTIME", json.dumps({
            "enabled": False, "notificationsEnabled": False, "agentEndpoint": "", "agentVersion": "",
            "emailEndpoint": "", "senderAddress": "", "recipient": "srvenkat@microsoft.com"}))
    app = evidence_api.from_environment()
    assert app.config["MONITORING_RUNTIME"] is None
    client, origin = app.test_client(), settings().origin
    config = client.get("/administration/admin-config", base_url=origin)
    assert config.status_code == 200 and config.json["cyberReviewEnabled"] is True
    assert config.json["redirectUri"] == origin + "/administration/"
    shell = client.get("/administration/", base_url=origin)
    assert shell.status_code == 200 and b'id="security-review"' not in shell.data
    assert b'/administration/static/cyber_review.js' not in shell.data
    assert b'id="cyber-open-form"' not in shell.data
    assert b'href="/cases/"' in shell.data
    assert b"script-src 'self'" in shell.headers["Content-Security-Policy"].encode()
    assert client.get("/administration/static/cyber_review.js", base_url=origin).status_code == 200
    dashboard = client.get("/", base_url=origin)
    assert b'href="/cases/?utilityId=utility-demo-001"' in dashboard.data
    cases = client.get("/cases/", base_url=origin)
    assert cases.status_code == 200 and b'id="cyber-open-form"' in cases.data
    assert b'id="monitoring-followup"' in cases.data and b'id="advisory-panel"' in cases.data
    assert b'id="investigations-panel"' in dashboard.data
    assert b'id="cyber-open-form"' in dashboard.data
    assert b'/static/cyber_review.js' in dashboard.data
    portal_config = client.get("/portal-config", base_url=origin).json
    assert portal_config["scope"].endswith("/Evidence.Read")
    assert portal_config["investigations"] == {"scope": f"api://{settings().audience}/Configuration.Manage"}
    assert client.get("/cyber-review/api/access", base_url=origin).status_code == 401
    assert client.get("/cyber-review/api/access", base_url=origin,
                      headers={"Authorization": "Bearer " + token()}).json["actorId"] == ACTOR
    now = datetime.now(timezone.utc)
    packet.update(activityStart=(now - timedelta(minutes=10)).isoformat(),
                  activityEnd=(now - timedelta(minutes=5)).isoformat())
    path = f"/cyber-review/api/utilities/{UTILITY}/cases"
    result = client.post(path, base_url=origin,
                         headers={"Origin": origin, "Authorization": "Bearer " + token()},
                         json={"expectedRevision": 0, "report": packet})
    assert result.status_code == 200 and result.json == workflow.read(INCIDENT)
    assert result.json["handoff"] is None
    status = client.get(path + "/" + INCIDENT + "/impact/1", base_url=origin,
                        headers={"Authorization": "Bearer " + token()})
    assert status.status_code == 200 and status.json["enabled"] is False and status.json["tasks"] == []
    assert bool(app.config.get("CYBER_IMPACT_RUNTIME")) is impact_runtime
    if impact_runtime:
        runtime = app.config["CYBER_IMPACT_RUNTIME"]
        runtime.start()
        assert runtime.thread is None and runtime.workflow.assessor is None and runtime.sender is None
        assert impact_container.documents == {}  # Reading status does not initialize durable work.
    monkeypatch.delenv("EVIDENCE_CYBER_IMPACT_RUNTIME", raising=False)
    monkeypatch.delenv("EVIDENCE_CYBER_REVIEW_ASSIGNMENTS")
    disabled = evidence_api.from_environment().test_client()
    assert disabled.get(path + "/" + INCIDENT, base_url=origin).status_code == 404
    assert disabled.get("/administration/admin-config", base_url=origin).json["cyberReviewEnabled"] is False
    assert b'id="security-review"' not in disabled.get("/administration/", base_url=origin).data
    assert b'data-primary-page="investigations"' not in disabled.get("/", base_url=origin).data
    assert "investigations" not in disabled.get("/portal-config", base_url=origin).json


def test_production_wiring_rejects_cyber_opt_in_without_reviewed_context(monkeypatch):
    monkeypatch.setattr(evidence_api, "settings_from_environment", settings)
    monkeypatch.setattr(evidence_api, "ManagedIdentityCredential", lambda: object())
    for key in ("EVIDENCE_IQ_COSMOS_ENDPOINT", "EVIDENCE_IQ_CONTEXT_VERSION", "EVIDENCE_CONFIGURATION_EDITORS",
                "EVIDENCE_CONFIGURATION_PUBLISHING", "EVIDENCE_MONITORING_CONTEXT_ENABLED",
                "EVIDENCE_MONITORING_CONTEXT_REVIEWS", "EVIDENCE_MONITORING_KNOWLEDGE", "EVIDENCE_MONITORING_RUNTIME"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("EVIDENCE_CYBER_REVIEW_ASSIGNMENTS", "{}")
    with pytest.raises(ValueError, match="Cyber review requires"):
        evidence_api.from_environment()
