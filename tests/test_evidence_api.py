from datetime import datetime, timedelta, timezone
from dataclasses import replace
import hashlib
import json
import io
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from target.evidence import UTILITY, TENANT, normalize, response
from target.evidence_api import EntraReader, ISSUER, create_app
from test_evidence import ACTOR, WORKSPACE, process_row, settings


@pytest.fixture
def portal(request):
    config = replace(settings(), readers=getattr(request, "param", settings().readers))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    reader = EntraReader(config)
    reader.keys = SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=key.public_key()))
    provider = SimpleNamespace(snapshot=lambda minutes: response(
        [], WORKSPACE, minutes, datetime.now(timezone.utc), set()))
    provider.candidate_context = json.loads(
        (Path(__file__).resolve().parents[1] / "seed" / "context.json").read_text())
    provider.iq_source = None
    iq_proxy = SimpleNamespace(asset=lambda *args: provider.iq_source.asset(*args),
                               context_source=SimpleNamespace(
                                   read=lambda *args: provider.iq_source.context_source.read(*args)))
    app = create_app(config, provider, reader, context_loader=lambda: provider.candidate_context, iq_provider=iq_proxy)
    now = datetime.now(timezone.utc)
    claims = {"iss": ISSUER, "aud": config.audience, "tid": TENANT, "oid": ACTOR,
              "azp": config.client_id, "ver": "2.0", "scp": "Evidence.Read", "roles": ["Evidence.Reader"],
              "iat": now, "nbf": now - timedelta(seconds=1), "exp": now + timedelta(minutes=5)}
    def token(change=None):
        return jwt.encode({**claims, **(change or {})}, key, algorithm="RS256")
    return app.test_client(), token, provider


def test_iq_signed_reader_connects_context_and_kql_without_case_writes(portal):
    from test_iq import sources
    client, token, provider = portal
    provider.iq_source, calls = sources()
    result = get(client, token(), f"/api/utilities/{UTILITY}/iq/assets/tank-01?contextVersion=1.0.0&windowMinutes=15")
    assert result.status_code == 200 and result.json["context"]["approvalVerified"] is False
    assert len(calls) == 5 and result.headers["Cache-Control"] == "no-store"
    assert client.post(f"/api/utilities/{UTILITY}/iq/assets/tank-01", base_url=settings().origin,
                       headers={"Authorization": "Bearer " + token()}).status_code == 405


def document_upload(client, token, source=b"tank-01 uses TankLevelPct.", utility=UTILITY, **kwargs):
    return client.post(f"/api/utilities/{utility}/knowledge-candidates",
                       base_url=settings().origin, headers={"Authorization": "Bearer " + token},
                       data={"documentId": "review-document", "version": "1.0.0",
                             "document": (io.BytesIO(source), "procedure.txt")}, **kwargs)


def test_document_upload_uses_live_context_and_returns_only_unreviewed_candidate(portal):
    from test_iq import sources
    client, token, provider = portal
    provider.iq_source, calls = sources()
    result = document_upload(client, token())
    assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
    assert result.json["contextVersion"] == "1.0.0" and len(calls) == 1
    assert result.json["approvalVerified"] is False
    assert result.json["publicationAuthorized"] is False
    assert [r["name"] for r in result.json["references"]] == ["tank-01", "TankLevelPct"]


def test_document_denial_and_size_limits_do_not_read_context(portal):
    client, token, provider = portal
    provider.iq_source = SimpleNamespace(context_source=SimpleNamespace(
        read=lambda *args: pytest.fail("Denied document must not read context")))
    assert document_upload(client, token({"roles": []})).status_code == 401
    assert document_upload(client, token(), utility="other").status_code == 403
    assert document_upload(client, token(), source=b"x" * (128 * 1024 + 1)).status_code == 400
    assert document_upload(client, token(), source=b"x" * (160 * 1024)).status_code == 413


def test_document_runtime_without_cosmos_has_no_seed_fallback():
    client = create_app(settings(), None, SimpleNamespace(authorize=lambda *args: [UTILITY])).test_client()
    result = document_upload(client, "fixture")
    assert result.status_code == 503 and "no seed fallback" in result.json["error"]


@pytest.mark.parametrize("path,change,status", [
    ("tank-01?contextVersion=latest&windowMinutes=15", None, 400),
    ("tank-01?contextVersion=1.0.0&windowMinutes=61", None, 400),
    ("tank-01?contextVersion=1.0.0&contextVersion=2.0.0&windowMinutes=15", None, 400),
    ("tank-01?contextVersion=1.0.0&windowMinutes=15&query=Heartbeat", None, 400),
    ("tank-01?contextVersion=1.0.0&windowMinutes=15", {"scp": ""}, 401),
    ("tank-01?contextVersion=1.0.0&windowMinutes=15", {"roles": []}, 401),
])
def test_iq_invalid_or_unauthorized_request_does_not_read_either_backend(portal, path, change, status):
    client, token, provider = portal
    provider.iq_source = SimpleNamespace(asset=lambda *args: pytest.fail("Denied IQ query must not read"))
    assert get(client, token(change), f"/api/utilities/{UTILITY}/iq/assets/{path}").status_code == status


def test_iq_default_runtime_backend_unconfigured_is_explicit_failure_without_seed():
    provider = SimpleNamespace(snapshot=lambda *args: pytest.fail("No backend must not query"))
    reader = SimpleNamespace(authorize=lambda *args: [UTILITY])
    client = create_app(settings(), provider, reader).test_client()
    result = get(client, "fixture", f"/api/utilities/{UTILITY}/iq/assets/tank-01?contextVersion=1.0.0&windowMinutes=15")
    assert result.status_code == 503 and "not configured" in result.json["error"]


def test_iq_cross_utility_missing_asset_and_partial_sources(portal):
    from test_iq import sources
    client, token, provider = portal
    provider.iq_source, calls = sources(failed=("process",))
    suffix = "/iq/assets/tank-01?contextVersion=1.0.0&windowMinutes=15"
    assert get(client, token(), "/api/utilities/other" + suffix).status_code == 403 and calls == []
    missing = get(client, token(), f"/api/utilities/{UTILITY}/iq/assets/missing?contextVersion=1.0.0&windowMinutes=15")
    assert missing.status_code == 404 and len(calls) == 1
    result = get(client, token(), f"/api/utilities/{UTILITY}" + suffix)
    assert result.status_code == 503 and result.json["sourceErrors"] == ["process"]


@pytest.mark.parametrize("failure", ["cosmos-access", "wrong-workspace"])
def test_iq_backend_failure_or_scope_drift_is_not_success(portal, failure):
    from azure.core.exceptions import AzureError
    from test_iq import sources
    client, token, provider = portal
    if failure == "cosmos-access":
        def denied(*args):
            raise AzureError("Fixture Cosmos access denied")
        provider.iq_source = SimpleNamespace(asset=denied)
    else:
        iq, _ = sources()
        body = iq.asset("tank-01", "1.0.0", 15)
        body["queryPlan"]["workspaceId"] = "other"
        provider.iq_source = SimpleNamespace(asset=lambda *args: body)
    result = get(client, token(), f"/api/utilities/{UTILITY}/iq/assets/tank-01?contextVersion=1.0.0&windowMinutes=15")
    assert result.status_code == 503 and "unavailable or invalid" in result.json["error"]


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


@pytest.mark.parametrize("portal", [
    {ACTOR: [UTILITY], "role:Target.ApproverPublisher": [UTILITY]},
], indirect=True)
@pytest.mark.parametrize("change,status", [
    ({"roles": ["Evidence.Reader", "Target.ApproverPublisher"]}, 200),
    ({"roles": ["Target.ApproverPublisher"]}, 401),
    ({"roles": ["Evidence.Reader", "Target.Approver"]}, 401),
    ({"roles": ["Evidence.Reader"]}, 401),
    ({"roles": ["Evidence.Reader", "Target.ApproverPublisher"], "scp": "Configuration.Manage"}, 401),
    ({"roles": ["Evidence.Reader", "Target.ApproverPublisher"], "idtyp": "app"}, 401),
])
def test_publisher_members_need_native_reader_and_scope_for_demo_evidence(portal, change, status):
    client, token, provider = portal
    calls = []
    provider.snapshot = lambda minutes: calls.append(minutes) or response(
        [], WORKSPACE, minutes, datetime.now(timezone.utc), set())
    signed = token({"oid": "99999999-9999-4999-8999-999999999999", **change})
    assert get(client, signed).status_code == status
    assert bool(calls) is (status == 200)
    if status == 200:
        assert get(client, signed, "/api/utilities/other-utility/evidence").status_code == 403
    assert get(client, token()).status_code == 200


def test_publisher_role_without_server_side_evidence_policy_remains_denied(portal):
    client, token, _ = portal
    signed = token({"oid": "99999999-9999-4999-8999-999999999999",
                    "roles": ["Evidence.Reader", "Target.ApproverPublisher"]})
    assert get(client, signed).status_code == 401


def test_draft_storage_is_not_admitted_through_the_stateless_reader_api(portal):
    client, token, provider = portal
    provider.snapshot = lambda *args: pytest.fail("Unwired storage route must not query sources")
    path = f"/api/utilities/{UTILITY}/cases"
    assert get(client, token(), path).status_code == 404
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert client.open(path, method=method, base_url=settings().origin,
                           headers={"Authorization": "Bearer " + token()}).status_code == 405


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


def test_direct_tls_does_not_accept_forged_proxy_scheme(portal):
    client, token, _ = portal
    assert client.get("/", base_url=settings().origin.replace("https:", "http:"),
                      headers={"X-Forwarded-Proto": "https"}).status_code == 403


@pytest.mark.parametrize("scheme", [None, "http", "https,http", "HTTPS"])
def test_container_ingress_rejects_missing_or_ambiguous_scheme(scheme):
    config = replace(settings(), origin="https://ca-swutgt-evidence.example.westus3.azurecontainerapps.io",
                     hosting_mode="container-apps")
    provider = SimpleNamespace(snapshot=lambda minutes: pytest.fail("Denied ingress must not query"))
    client = create_app(config, provider).test_client()
    headers = {} if scheme is None else {"X-Forwarded-Proto": scheme}
    assert client.get("/", base_url=config.origin.replace("https:", "http:"), headers=headers).status_code == 403


def test_container_ingress_requires_exact_origin_and_still_authenticates():
    config = replace(settings(), origin="https://ca-swutgt-evidence.example.westus3.azurecontainerapps.io",
                     hosting_mode="container-apps")
    provider = SimpleNamespace(snapshot=lambda minutes: pytest.fail("Missing token must not query"))
    client = create_app(config, provider).test_client()
    headers = {"X-Forwarded-Proto": "https"}
    assert client.get("/", base_url=config.origin.replace("https:", "http:"), headers=headers).status_code == 200
    assert client.get(f"/api/utilities/{UTILITY}/evidence",
                      base_url=config.origin.replace("https:", "http:"), headers=headers).status_code == 401
    headers["X-Forwarded-Host"] = config.origin.removeprefix("https://")
    assert client.get("/", base_url="http://different.example.westus3.azurecontainerapps.io",
                      headers=headers).status_code == 403


@pytest.mark.parametrize("origin", [
    "https://other.example.westus3.azurecontainerapps.io",
    "https://ca-swutgt-evidence.example.eastus.azurecontainerapps.io",
    "https://ca-swutgt-evidence.example.westus3.azurecontainerapps.io:443",
    "https://ca-swutgt-evidence.example.westus3.azurecontainerapps.io.evil.invalid",
    "http://ca-swutgt-evidence.example.westus3.azurecontainerapps.io",
])
def test_container_origin_configuration_cannot_expand_host_scope(origin):
    with pytest.raises(ValueError, match="private HTTPS origin"):
        replace(settings(), origin=origin, hosting_mode="container-apps")


def test_hosting_mode_is_explicit_and_raw_tls_keeps_external_keys():
    from target.evidence_server import server_options
    with pytest.raises(KeyError):
        server_options({})
    with pytest.raises(ValueError):
        server_options({"EVIDENCE_HOSTING_MODE": "trust-any-proxy"})
    with pytest.raises(ValueError):
        replace(settings(), hosting_mode="trust-any-proxy")
    options = server_options({"EVIDENCE_HOSTING_MODE": "container-apps"})
    assert "certfile" not in options and "keyfile" not in options
    assert options["secure_scheme_headers"] == {} and options["forwarded_allow_ips"] == ""


def case_selection(portal):
    client, token, provider = portal
    now = datetime.now(timezone.utc)
    record = normalize(process_row(now - timedelta(minutes=7), now), WORKSPACE, now)
    reference = {key: record["provenance"][key] for key in ("workspaceId", "table", "recordId")}
    value = {"windowMinutes": "15", "title": "<script>Unreviewed analyst title</script>",
             "summary": "A submitted claim, not an approved finding.", "citations": [reference]}
    provider.snapshot = lambda minutes: response([record], WORKSPACE, minutes, now, set())
    return client, token, provider, record, value


def post_case(client, token, value, **kwargs):
    return client.post(f"/api/utilities/{UTILITY}/case-drafts", base_url=settings().origin,
                       headers={"Authorization": "Bearer " + token}, json=value, **kwargs)


def test_reader_prepares_only_server_requeried_minimized_draft_without_a_case_write(portal):
    client, token, _, record, value = case_selection(portal)
    result = post_case(client, token(), value)
    assert result.status_code == 200
    body = result.json["draft"]
    assert body["title"] == value["title"]
    assert body["citations"][0]["provenance"] == record["provenance"]
    assert body["citations"][0]["freshness"] == "stale"
    assert body["citations"][0]["delivery"] == "delayed"
    assert "payload" not in body["citations"][0]
    assert body["sourceAuthenticityVerified"] is False and body["perceptionFindingVerified"] is False
    assert body["state"] == "draft" and body["humanReview"] == "required"
    assert body["externalSharingAuthorized"] is False and body["delivery"] == "not-performed"
    expected = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert result.json["contentSha256"] == expected
    assert result.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("mutation", [
    "empty", "oversized", "duplicate", "foreign-workspace", "foreign-table", "bad-record-id",
    "measurements", "approval", "missing-summary", "blank-title", "unbounded-window",
])
def test_invalid_case_selection_is_rejected_before_cloud_queries(portal, mutation):
    client, token, provider, _, value = case_selection(portal)
    if mutation == "empty":
        value["citations"] = []
    elif mutation == "oversized":
        value["citations"] *= 101
    elif mutation == "duplicate":
        value["citations"] *= 2
    elif mutation == "foreign-workspace":
        value["citations"][0]["workspaceId"] = ACTOR
    elif mutation == "foreign-table":
        value["citations"][0]["table"] = "DefenderFindings"
    elif mutation == "bad-record-id":
        value["citations"][0]["recordId"] = "arbitrary-query"
    elif mutation == "measurements":
        value["records"] = [{"payload": {"TankLevelPct": 100}}]
    elif mutation == "approval":
        value["approved"] = True
    elif mutation == "missing-summary":
        del value["summary"]
    elif mutation == "blank-title":
        value["title"] = "  "
    else:
        value["windowMinutes"] = "61"
    provider.snapshot = lambda minutes: pytest.fail("Invalid selections must not query cloud data")
    assert post_case(client, token(), value).status_code == 400


def test_case_selection_that_disappears_or_has_partial_sources_never_produces_a_packet(portal):
    client, token, provider, _, value = case_selection(portal)
    now = datetime.now(timezone.utc)
    provider.snapshot = lambda minutes: response([], WORKSPACE, minutes, now, set())
    assert post_case(client, token(), value).status_code == 409
    provider.snapshot = lambda minutes: response([], WORKSPACE, minutes, now, {"process"})
    result = post_case(client, token(), value)
    assert result.status_code == 503 and "draft" not in result.json


def test_case_requery_rechecks_actual_record_scope_and_has_no_credential_fallback(portal):
    from azure.core.exceptions import AzureError
    client, token, provider, record, value = case_selection(portal)
    record["sourceAssetId"] = "foreign-plant"
    assert post_case(client, token(), value).status_code == 503
    def unavailable(_minutes):
        raise AzureError("fixture query failure")
    provider.snapshot = unavailable
    assert post_case(client, token(), value).status_code == 503


def test_case_preparation_keeps_authorization_origin_method_and_input_boundaries(portal):
    client, token, provider, _, value = case_selection(portal)
    path = f"/api/utilities/{UTILITY}/case-drafts"
    provider.snapshot = lambda minutes: pytest.fail("Denied requests must not query cloud data")
    assert post_case(client, "", value).status_code == 401
    assert post_case(client, token({"roles": []}), value).status_code == 401
    assert post_case(client, token({"exp": datetime(2000, 1, 1, tzinfo=timezone.utc)}), value).status_code == 401
    assert client.post("/api/utilities/other/case-drafts", base_url=settings().origin,
                       headers={"Authorization": "Bearer " + token()}, json=value).status_code == 403
    headers = {"Authorization": "Bearer " + token(), "Origin": "https://untrusted.invalid"}
    assert client.post(path, base_url=settings().origin, headers=headers, json=value).status_code == 403
    headers.pop("Origin")
    assert client.post(path, base_url=settings().origin, headers=headers, data="{}").status_code == 415
    assert client.post(path, base_url=settings().origin, headers=headers, data=b" " * 32769,
                       content_type="application/json").status_code == 413
    assert client.post(path, base_url=settings().origin, headers=headers,
                       data='{"title":"first","title":"second"}', content_type="application/json").status_code == 400
    assert client.post(path + "?query=arbitrary", base_url=settings().origin,
                       headers=headers, json=value).status_code == 400
    assert get(client, token(), path).status_code == 405
    assert client.post("/setpoint", base_url=settings().origin).status_code == 405


def test_case_preparation_accepts_exact_citation_limit_and_rejects_uuid_alias_duplicates(portal):
    client, token, provider, _, value = case_selection(portal)
    now = datetime.now(timezone.utc)
    records = [normalize(process_row(now, now), WORKSPACE, now) for _ in range(100)]
    provider.snapshot = lambda minutes: response(records, WORKSPACE, minutes, now, set())
    value["title"], value["summary"] = "t" * 200, "s" * 2000
    value["citations"] = [{key: record["provenance"][key] for key in ("workspaceId", "table", "recordId")}
                          for record in records]
    result = post_case(client, token(), value)
    assert result.status_code == 200 and len(result.json["draft"]["citations"]) == 100
    reference = value["citations"][0]
    value["citations"] = [reference, {**reference, "recordId": reference["recordId"].replace("-", "")}]
    provider.snapshot = lambda minutes: pytest.fail("Duplicate aliases must fail before query")
    assert post_case(client, token(), value).status_code == 400


def test_case_selection_keeps_native_host_reference_separate_from_custom_event_ids(portal):
    from target.evidence import VM_IDS
    client, token, provider, _, value = case_selection(portal)
    now = datetime.now(timezone.utc)
    record = normalize(["a" * 64, now.isoformat(), now.isoformat(), "operator", "windows-event",
                        '{"eventId":4624,"message":"fixture-only-private-detail"}',
                        VM_IDS["operator"]], WORKSPACE, now)
    provider.snapshot = lambda minutes: response([record], WORKSPACE, minutes, now, set())
    value["citations"] = [{key: record["provenance"][key] for key in ("workspaceId", "table", "recordId")}]
    result = post_case(client, token(), value)
    assert result.status_code == 200
    assert result.json["draft"]["citations"][0]["provenance"]["table"] == "Event"
    assert "fixture-only-private-detail" not in result.get_data(as_text=True)


def test_impact_option_reuses_requeried_process_and_never_approves_candidate_context(portal):
    client, token, provider, record, value = case_selection(portal)
    value["includeImpact"] = True
    result = post_case(client, token(), value)
    assert result.status_code == 200 and result.json["draft"]["schemaVersion"] == "2"
    assessment = result.json["draft"]["utilityImpactAssessment"]
    assert assessment["context"]["version"] == provider.candidate_context["version"]
    assert assessment["context"]["approvalVerified"] is False
    assert assessment["confirmedUtilityImpact"] is False
    assert assessment["processCoverage"] == "historical-or-delayed-only"
    assert [item["tag"] for item in assessment["observations"]] == ["TankLevelPct", "ClResidual"]
    assert all(item["provenance"] == record["provenance"] and item["mappingStatus"] == "review-required"
               for item in assessment["observations"])
    body = result.json["draft"]
    assert result.json["contentSha256"] == hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@pytest.mark.parametrize("mutation", ["approved", "future", "foreign", "units", "missing"])
def test_invalid_packaged_candidate_context_blocks_impact_before_cloud_queries(portal, mutation):
    client, token, provider, _, value = case_selection(portal)
    value["includeImpact"] = True
    if mutation == "approved":
        provider.candidate_context.update(status="approved", approvedBy="claimed-reviewer", approvalReference="claimed")
    elif mutation == "future":
        provider.candidate_context["validFrom"] = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    elif mutation == "foreign":
        provider.candidate_context["utilityId"] = "other"
    elif mutation == "units":
        provider.candidate_context["tags"][0]["unit"] = "liters"
    else:
        provider.candidate_context = None
    provider.snapshot = lambda minutes: pytest.fail("Invalid candidate context must not query")
    result = post_case(client, token(), value)
    assert result.status_code == 503 and "draft" not in result.json


@pytest.mark.parametrize("option", ["true", 1, None, {"approved": True}])
def test_impact_option_is_boolean_and_cannot_accept_a_caller_supplied_context(portal, option):
    client, token, provider, _, value = case_selection(portal)
    value["includeImpact"] = option
    provider.snapshot = lambda minutes: pytest.fail("Invalid impact option must not query")
    assert post_case(client, token(), value).status_code == 400
    value["includeImpact"] = True
    value["context"] = {"status": "approved"}
    assert post_case(client, token(), value).status_code == 400


def test_ordinary_case_drafts_do_not_require_candidate_context_and_host_only_impact_is_explicit(portal):
    from target.evidence import VM_IDS
    client, token, provider, _, value = case_selection(portal)
    provider.candidate_context = None
    assert post_case(client, token(), value).status_code == 200
    provider.candidate_context = json.loads(
        (Path(__file__).resolve().parents[1] / "seed" / "context.json").read_text())
    now = datetime.now(timezone.utc)
    record = normalize(["a" * 64, now.isoformat(), now.isoformat(), "operator", "windows-event",
                        '{"eventId":4624}', VM_IDS["operator"]], WORKSPACE, now)
    provider.snapshot = lambda minutes: response([record], WORKSPACE, minutes, now, set())
    value["citations"] = [{key: record["provenance"][key] for key in ("workspaceId", "table", "recordId")}]
    value["includeImpact"] = True
    assessment = post_case(client, token(), value).json["draft"]["utilityImpactAssessment"]
    assert assessment["processCoverage"] == "no-process-evidence" and assessment["observations"] == []
