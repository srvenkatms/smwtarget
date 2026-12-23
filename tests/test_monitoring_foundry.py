from copy import deepcopy
import http.client
import json
from types import SimpleNamespace

import pytest

from target.evidence import UTILITY
from target.monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from test_evidence import WORKSPACE
from test_monitoring_context import sources

ENDPOINT = "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring"


def assessment():
    joined = sources()[0].read(UTILITY, 1)
    model = FoundryAssessor(ENDPOINT, None, agent_version="2", workspace=WORKSPACE)
    candidate = {"outcome": "potential-concern", "severity": "medium",
                 "summary": "The simulated tank reading needs operator review; this is not a confirmed incident.",
                 "evidenceIds": [joined["evaluation"]["observations"][0]["id"]]}
    response = {"status": "completed", "output": [
        {"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(candidate)}]}]}
    return model, joined, candidate, response


def test_pinned_prompt_agent_receives_reviewed_context_not_an_existing_alert():
    model, joined, _, response = assessment()
    sent = []
    model._invoke = lambda raw: sent.append(json.loads(raw)) or response
    result = model.evaluate(joined)
    assert result["outcome"] == "potential-concern" and result["utilityId"] == UTILITY
    assert sent[0]["agent_reference"] == {"type": "agent_reference", "name": "target-monitoring", "version": "2"}
    assert sent[0]["store"] is False and sent[0]["max_output_tokens"] == 1200
    assert json.loads(sent[0]["input"][0]["content"])["relationships"] == joined["context"]["relationships"]


def test_sentinel_trigger_is_guaranteed_in_model_input_not_left_to_optional_iq_source_selection():
    from test_sentinel_monitoring import reference

    model, joined, _, response = assessment()
    ref = reference()
    ref["configurationSha256"] = joined["configuration"]["contentSha256"]
    joined["sentinelEvidence"] = {
        "reference": ref, "nativeFindings": {"incident": {"title": "Failed HMI sign-ins"}},
        "limitations": ["Native findings are context, not proven cyber causation."],
    }
    sent = []
    model._invoke = lambda raw: sent.append(json.loads(raw)) or response
    result = model.evaluate(joined)
    assert result["outcome"] == "potential-concern"
    payload = json.loads(sent[0]["input"][0]["content"])
    assert payload["sentinelEvidence"] == joined["sentinelEvidence"]
    assert payload["evaluation"]["observations"] == joined["evaluation"]["observations"]
    joined["sentinelEvidence"]["reference"]["configurationSha256"] = "0" * 64
    joined["evaluation"]["evidenceStatus"] = "partial"
    with pytest.raises(AssessmentUnavailable, match="Sentinel context differs"):
        model.evaluate(joined)
    assert len(sent) == 1


@pytest.mark.parametrize("with_iq", [False, True])
@pytest.mark.parametrize("citation_encoding", ["original-id", "observation-index-v1"])
def test_sentinel_history_fits_existing_budget_without_losing_any_observation_metadata(with_iq, citation_encoding):
    from datetime import datetime, timedelta
    import hashlib
    import uuid
    from target.utility_config import configuration_digest, encoded
    from test_sentinel_monitoring import reference

    model, joined, _, response = assessment()
    model.citation_encoding = citation_encoding
    policy = joined["configuration"]["configuration"]
    policy["assets"][0]["limits"].append(
        {"tag": "ClResidual", "unit": "mg/L", "minimum": 0.5, "maximum": 2})
    policy["assets"].append({
        "id": "pump-01", "label": "Pump", "type": "Pump",
        "limits": [{"tag": "PumpState", "unit": "boolean", "minimum": 0, "maximum": 1}],
    })
    digest = configuration_digest(policy)
    joined["configuration"]["contentSha256"] = digest
    evaluation = joined["evaluation"]
    evaluation["configurationSha256"] = digest
    template = evaluation["observations"][0]
    now = datetime.fromisoformat(evaluation["evaluatedAt"])
    observations = []
    for index in range(31):
        source_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"sentinel-history-{index}"))
        for asset, tag, unit, value in (
                ("tank-01", "TankLevelPct", "percent", 50),
                ("tank-01", "ClResidual", "mg/L", 1.0),
                ("pump-01", "PumpState", "boolean", 1)):
            observations.append({
                **deepcopy(template), "id": "reading-" + hashlib.sha256(
                    encoded([source_id, asset, tag]).encode()).hexdigest()[:48],
                "assetId": asset, "tag": tag, "unit": unit, "value": value,
                "observedAt": (now - timedelta(seconds=index * 30)).isoformat(),
                "ingestedAt": now.isoformat(),
                "provenance": {**template["provenance"], "recordId": source_id},
            })
    evaluation["observations"] = observations
    ref = reference()
    ref["configurationSha256"] = digest
    joined["sentinelEvidence"] = {
        "reference": ref, "nativeFindings": {"incident": {"description": "n" * 2900}},
        "intakeContext": {"reviewedContext": "c" * 1300, "coverage": "v" * 1238,
                          "request": {key: evaluation[key] for key in ("windowStart", "windowEnd")},
                          "association": "a" * 208, "contentSha256": "d" * 64},
        "limitations": ["Current measurements do not dismiss the native security incident.", "l" * 600],
    }
    joined["knowledge"] = [{"documentId": "commissioning-handback", "status": "approved", "version": "1.0",
                            "document": {"content": "p" * 9000}}]
    original = deepcopy(joined)
    candidate = {"outcome": "no-concern", "severity": "none", "summary": "No configured process-limit exceedance.",
                 "evidenceIds": ([f"r{index}" for index in range(3)] if citation_encoding == "observation-index-v1"
                                 else [item["id"] for item in observations[:3]])}
    response["output"][0]["content"][0]["text"] = json.dumps(candidate)
    sent = []
    model._invoke = lambda raw: sent.append(raw) or response
    if with_iq:
        model.iq_reader = SimpleNamespace(utility=UTILITY, workspace=WORKSPACE)
        def exchange(body, tool, *, result_validator):
            tool.incident_checked = True
            return result_validator(model._invoke(encoded(body).encode()))
        model._with_iq = exchange
    result = model.evaluate(joined)
    assert result["outcome"] == "no-concern"
    assert result["evidenceIds"] == [item["id"] for item in observations[:3]]
    assert len(sent[0]) <= 32000 and joined == original
    packet = json.loads(json.loads(sent[0])["input"][0]["content"])
    wire = packet["evaluation"]
    metadata = wire.pop("observationEncoding")
    assert metadata["format"] == "shared-metadata-v2"
    source_rows = [dict(zip(metadata["sourceFields"], row, strict=True)) for row in metadata["sources"]]
    restored_sources = [{
        "observedAt": row["observedAt"], "ingestedAt": row["ingestedAt"],
        "provenance": {**metadata["provenance"][row["provenanceIndex"]], "recordId": row["recordId"]},
    } for row in source_rows]
    restored = [
        {"id": item["id"], "value": item["value"],
         **restored_sources[item["sourceIndex"]],
         **metadata["measurements"][item["measurementIndex"]]}
        for row in wire["observations"]
        for item in [dict(zip(metadata["observationFields"], row, strict=True))]
    ]
    assert restored == observations
    wire["observations"] = restored
    assert wire == evaluation and packet["sentinelEvidence"] == joined["sentinelEvidence"]
    assert packet["knowledge"] == joined["knowledge"]
    assert len(metadata["sources"]) == 31 and len(metadata["measurements"]) == 3
    del joined["sentinelEvidence"]
    with pytest.raises(AssessmentUnavailable, match="budget"):
        model.evaluate(joined)
    assert len(sent) == 1


def test_oversized_sentinel_text_still_fails_without_truncation_or_budget_increase():
    from test_sentinel_monitoring import reference

    model, joined, _, _ = assessment()
    ref = reference()
    ref["configurationSha256"] = joined["configuration"]["contentSha256"]
    joined["sentinelEvidence"] = {"reference": ref, "nativeFindings": {"description": "x" * 32000}}
    model._invoke = lambda raw: pytest.fail("Oversized native evidence must not reach Foundry")
    with pytest.raises(AssessmentUnavailable, match="budget"):
        model.evaluate(joined)


@pytest.mark.parametrize("references", [
    ["r1"], ["r-1"], ["r00"], ["r0,r1"], ["reading-foreign"], ["r0", "r0"],
    [True], [0], [["r0"]], "r0",
])
def test_indexed_citations_reject_unknown_noncanonical_and_duplicate_references(references):
    model, joined, candidate, response = assessment()
    model.citation_encoding = "observation-index-v1"
    candidate["evidenceIds"] = references
    response["output"][0]["content"][0]["text"] = json.dumps(candidate)
    model._invoke = lambda raw: response
    with pytest.raises(AssessmentUnavailable, match="validation"):
        model.evaluate(joined)


@pytest.mark.parametrize("damage", ["unreviewed", "stale", "partial"])
def test_visibility_gap_without_a_supportable_breach_never_calls_model_or_claims_healthy(damage):
    model, joined, _, _ = assessment()
    if damage == "unreviewed":
        joined = sources(reviewed=False)[0].read(UTILITY, 1)
    elif damage == "stale":
        joined["evaluation"]["observations"][0]["quality"] = "uncertain"
    elif damage == "partial":
        joined["evaluation"]["evidenceStatus"] = "partial"
    model._invoke = lambda raw: pytest.fail("No model call for an unadmitted assessment")
    assert model.evaluate(joined)["outcome"] == "insufficient-evidence"


def test_maintenance_note_is_context_not_suppression_and_partial_limit_breach_is_assessed():
    from target.utility_config import configuration_digest

    model, joined, _, response = assessment()
    policy = joined["configuration"]["configuration"]
    policy["monitoring"]["maintenanceNote"] = "Planned fixture maintenance, not alarm suppression."
    digest = configuration_digest(policy)
    joined["configuration"]["contentSha256"] = digest
    joined["evaluation"]["configurationSha256"] = digest
    joined["evaluation"]["evidenceStatus"] = "partial"
    joined["evaluation"]["observations"][0]["value"] = 5
    sent = []
    model._invoke = lambda raw: sent.append(json.loads(raw)) or response
    result = model.evaluate(joined)
    assert result["outcome"] == "potential-concern"
    assert {item["code"] for item in result["gaps"]} == {"evidence-partial"}
    assert json.loads(sent[0]["input"][0]["content"])["configuration"]["monitoring"]["maintenanceNote"]


@pytest.mark.parametrize("damage", ["foreign-citation", "incident", "extra-field", "malformed", "tool", "incomplete", "healthy-uncited"])
def test_invalid_agent_results_fail_explicitly_without_healthy_or_factual_fallback(damage):
    model, joined, candidate, response = assessment()
    if damage == "foreign-citation":
        candidate["evidenceIds"] = ["foreign-record"]
    elif damage == "incident":
        candidate["outcome"] = "confirmed-incident"
    elif damage == "extra-field":
        candidate["utilityId"] = "utility-02"
    elif damage == "tool":
        response["output"].append({"type": "function_call"})
    elif damage == "incomplete":
        response["status"] = "incomplete"
    elif damage == "healthy-uncited":
        candidate.update(outcome="no-concern", severity="none", evidenceIds=[])
    response["output"][0]["content"][0]["text"] = "{invalid" if damage == "malformed" else json.dumps(candidate)
    model._invoke = lambda raw: response
    with pytest.raises(AssessmentUnavailable):
        model.evaluate(joined)


def test_input_bound_is_an_error_not_silent_history_truncation():
    model, joined, _, _ = assessment()
    joined["knowledge"] = [{"content": "x" * 32000}]
    model._invoke = lambda raw: pytest.fail("Oversized input must not reach Foundry")
    with pytest.raises(AssessmentUnavailable, match="budget"):
        model.evaluate(joined)


@pytest.mark.parametrize("endpoint,version", [
    ("http://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring", "1"),
    (ENDPOINT + "?sig=secret", "1"), (ENDPOINT.replace("target-monitoring", "another-project"), "1"),
    (ENDPOINT.replace("ai-swutgt", "foreign"), "1"), (ENDPOINT, "latest"), (ENDPOINT, "0"),
])
def test_cannot_redirect_project_or_follow_unpinned_agent(endpoint, version):
    with pytest.raises(ValueError):
        FoundryAssessor(endpoint, None, agent_version=version, workspace=WORKSPACE)


def test_public_foundry_uses_tls_before_identity_and_sdk_v1_responses_path(monkeypatch):
    calls = []
    transport = SimpleNamespace(
        connect=lambda: calls.append("TLS"),
        request=lambda *args, **kwargs: calls.append(args),
        getresponse=lambda: SimpleNamespace(status=200, read=lambda n: b'{"status":"completed"}'),
        close=lambda: calls.append("close"))
    monkeypatch.setattr("target.monitoring_foundry.http.client.HTTPSConnection", lambda *a, **k: transport)
    credential = SimpleNamespace(get_token=lambda scope: calls.append(scope) or SimpleNamespace(token="fixture"))
    model = FoundryAssessor(ENDPOINT, credential, agent_version="1", workspace=WORKSPACE)
    assert model._invoke(b"{}")["status"] == "completed"
    assert calls == ["TLS", "https://ai.azure.com/.default",
                     ("POST", "/api/projects/target-monitoring/openai/v1/responses"), "close"]


def failed_transport(monkeypatch, *, status=403, body=None, headers=None, failure=None):
    reads, requests, closed = [], [], []
    def read(bound):
        reads.append(bound)
        if failure:
            raise failure
        raw = body if body is not None else json.dumps({
            "error": {"code": "PermissionDenied", "message": "PRIVATE fixture message and principal",
                      "details": [{"token": "PRIVATE fixture credential"}]}}).encode()
        return raw[:bound]
    reply = SimpleNamespace(status=status, read=read,
                            getheader=lambda name: (headers or {}).get(name))
    transport = SimpleNamespace(connect=lambda: None,
        request=lambda *args, **kwargs: requests.append((args, kwargs)),
        getresponse=lambda: reply, close=lambda: closed.append(True))
    monkeypatch.setattr("target.monitoring_foundry.http.client.HTTPSConnection", lambda *a, **k: transport)
    model = FoundryAssessor(ENDPOINT, SimpleNamespace(
        get_token=lambda scope: SimpleNamespace(token="PRIVATE fixture bearer")), agent_version="1",
        workspace=WORKSPACE)
    return model, reads, requests, closed


@pytest.mark.parametrize("header,request_id", [
    ("x-ms-request-id", "755b18b1-a3b2-45e9-ac99-2ccd810acefe"),
    ("apim-request-id", "755B18B1-A3B2-45E9-AC99-2CCD810ACEFE"),
    ("x-request-id", "req_" + "a" * 32),
])
def test_foundry_http_failure_retains_only_safe_diagnostics_without_retry(monkeypatch, caplog, header, request_id):
    model, reads, requests, closed = failed_transport(
        monkeypatch, headers={"x-ms-request-id": "PRIVATE\r\ninvalid", header: request_id})
    with pytest.raises(AssessmentUnavailable, match="HTTP 403") as caught:
        model._invoke(b"PRIVATE fixture historical evidence")
    error = caught.value
    assert (error.http_status, error.error_code, error.request_id, error.diagnostic_status) == (
        403, "PermissionDenied", request_id, "captured")
    assert reads == [4097] and len(requests) == 1 and closed == [True]
    assert request_id in caplog.text and "PermissionDenied" in caplog.text
    assert "PRIVATE" not in str(error) + repr(vars(error)) + caplog.text
    assert error.__cause__ is None and error.__context__ is None


def test_foundry_error_body_at_exact_byte_limit_still_provides_safe_service_code(monkeypatch, caplog):
    body = b'{"error":{"code":"PermissionDenied","message":"PRIVATE"}}'
    body += b" " * (4096 - len(body))
    model, reads, requests, closed = failed_transport(monkeypatch, body=body)
    with pytest.raises(AssessmentUnavailable) as caught:
        model._invoke(b"{}")
    assert caught.value.error_code == "PermissionDenied" and caught.value.diagnostic_status == "captured"
    assert reads == [4097] and len(requests) == 1 and closed == [True]
    assert "PRIVATE" not in str(caught.value) + repr(vars(caught.value)) + caplog.text


@pytest.mark.parametrize("body,status", [
    (b"<html>PRIVATE gateway error</html>", "error-body-invalid"),
    (b"x" * 4097, "error-body-over-budget"),
    (b'{"error":{"code":"PRIVATE"}}', "no-recognized-service-code"),
    (b'{"error":{"code":{"PRIVATE":"value"}}}', "no-recognized-service-code"),
    (b'{"error":"PRIVATE"}', "no-recognized-service-code"),
    (b'["PRIVATE"]', "no-recognized-service-code"),
    (b'{"error":{"code":"Forbidden","code":"PRIVATE"}}', "error-body-invalid"),
    (b'{"error":{"code":"Forbidden","details":NaN}}', "error-body-invalid"),
    (b"\xffPRIVATE", "error-body-invalid"),
])
def test_foundry_error_body_is_bounded_untrusted_and_never_copied_into_diagnostics(monkeypatch, caplog, body, status):
    model, reads, requests, closed = failed_transport(monkeypatch, status=502, body=body,
        headers={"x-ms-request-id": "PRIVATE\r\nforged-log-entry", "x-request-id": "PRIVATE"})
    with pytest.raises(AssessmentUnavailable, match="HTTP 502") as caught:
        model._invoke(b"{}")
    error = caught.value
    assert error.http_status == 502 and error.diagnostic_status == status
    assert error.error_code is None and error.request_id is None
    assert reads == [4097] and len(requests) == 1 and closed == [True]
    assert "PRIVATE" not in str(error) + repr(vars(error)) + caplog.text
    assert error.__cause__ is None and error.__context__ is None


@pytest.mark.parametrize("failure", [OSError("PRIVATE timeout"), http.client.HTTPException("PRIVATE")])
def test_error_body_read_failure_preserves_primary_http_status_and_request_id(monkeypatch, caplog, failure):
    request_id = "755b18b1-a3b2-45e9-ac99-2ccd810acefe"
    model, _, requests, closed = failed_transport(
        monkeypatch, failure=failure, headers={"x-ms-request-id": request_id})
    with pytest.raises(AssessmentUnavailable, match="HTTP 403") as caught:
        model._invoke(b"{}")
    error = caught.value
    assert error.request_id == request_id and error.diagnostic_status == "error-body-unreadable"
    assert "PRIVATE" not in str(error) + repr(vars(error)) + caplog.text
    assert len(requests) == 1 and closed == [True]


@pytest.mark.parametrize("name,filename", [
    ("target-plant-assessment", "plant-assessment-agent.json"), ("target-cyber-impact", "cyber-impact-agent.json"),
    ("target-response-coordinator", "response-coordinator-agent.json"),
    ("target-exposure-assessor", "exposure-assessor-agent.json"),
    ("target-operator-coach", "operator-coach-agent.json")])
def test_declarative_reconcile_reuses_exact_immutable_version_and_refuses_unmanaged_agent(name, filename):
    from foundry_reconcile import reconcile
    from pathlib import Path
    manifest = json.loads((Path(__file__).parents[1] / "config" / filename).read_text())
    calls, versions = [], []
    def request(method, path, body=None):
        calls.append((method, path))
        if method == "GET":
            return {"data": deepcopy(versions), "has_more": False}
        version = {**body, "version": "1"}
        versions.append(version)
        return version
    first = reconcile(ENDPOINT, manifest, "fixture", request=request)
    assert first["changed"] is True and first["version"] == "1"
    assert reconcile(ENDPOINT, manifest, "fixture", request=request)["changed"] is False
    assert len([c for c in calls if c[0] == "POST"]) == 1
    versions[0]["metadata"] = {}
    with pytest.raises(RuntimeError, match="unmanaged"):
        reconcile(ENDPOINT, manifest, "fixture", request=request)


@pytest.mark.parametrize("damage", ["foreign-name", "tools", "hosted"])
def test_agent_reconciliation_rejects_unmanaged_scope_or_execution_tools(damage):
    from foundry_reconcile import reconcile
    from pathlib import Path
    manifest = json.loads((Path(__file__).parents[1] / "config" / "monitoring-agent.json").read_text())
    if damage == "foreign-name":
        manifest["name"] = "foreign-agent"
    elif damage == "tools":
        manifest["definition"]["tools"] = [{"type": "function"}]
    else:
        manifest["definition"]["kind"] = "hosted"
    def forbidden(*args):
        pytest.fail("Invalid agent scope must not reach the service")
    with pytest.raises(ValueError):
        reconcile(ENDPOINT, manifest, "fixture", request=forbidden)


def iq_assessment():
    from target.monitoring_iq import MonitoringIQTool
    from test_iq_read import setup_reader

    reader, store, _, _, _ = setup_reader()
    joined = reader.context.read(UTILITY, 1)
    model = FoundryAssessor(ENDPOINT, None, agent_version="3", workspace=WORKSPACE, iq_reader=reader)
    arguments = json.dumps({
        "sourceFamilies": ["process"], "windowStart": joined["evaluation"]["windowStart"],
        "windowEnd": joined["evaluation"]["windowEnd"],
    })
    call = {"type": "function_call", "name": "utility_iq_read", "call_id": "call_fixture",
            "arguments": arguments, "status": "completed"}
    return model, joined, reader, store, call, MonitoringIQTool(reader, joined, joined["evaluation"])


def sentinel_iq_assessment():
    from datetime import timedelta
    from target.evidence import utc
    from target.monitoring_iq import MonitoringIQTool
    from test_sentinel_monitoring import reference

    model, joined, reader, store, call, _ = iq_assessment()
    now = utc(joined["evaluation"]["evaluatedAt"])
    window = {"windowStart": (now - timedelta(minutes=45)).isoformat(),
              "windowEnd": (now - timedelta(minutes=30)).isoformat()}
    ref = reference()
    ref["configurationSha256"] = joined["configuration"]["contentSha256"]
    joined["sentinelEvidence"] = {
        "reference": ref, "nativeFindings": {"incident": {"title": "Fixture native concern"}},
        "intakeContext": {"request": window, "association": {
            "physicalSecurityAssetMapping": "unverified", "cyberCausation": "not-established"}},
    }
    return model, joined, reader, store, call, MonitoringIQTool(reader, joined, joined["evaluation"])


def test_sentinel_iq_admits_only_the_saved_incident_window_not_the_gap_or_wider_history():
    from target.monitoring_iq import IQWindowRejected

    _, joined, reader, _, _, tool = sentinel_iq_assessment()
    assert not tool.incident_checked
    window = tool.incident_window
    output = json.loads(tool.read(json.dumps({"sourceFamilies": ["process"], **window})))
    assert output["request"]["windowStart"] == window["windowStart"]
    assert output["request"]["windowEnd"] == window["windowEnd"]
    assert tool.incident_checked
    before = len(reader.evidence.calls)
    with pytest.raises(IQWindowRejected, match="authorized"):
        tool.read(json.dumps({
            "sourceFamilies": ["process"], "windowStart": window["windowStart"],
            "windowEnd": joined["evaluation"]["windowEnd"],
        }))
    assert len(reader.evidence.calls) == before and tool.calls == 1


def test_sentinel_still_reads_incident_plant_data_when_current_observations_are_missing():
    model, joined, _, _, call, tool = sentinel_iq_assessment()
    joined["evaluation"].update(evidenceStatus="unavailable", observations=[])
    historical = deepcopy(call)
    historical.update(call_id="call_incident", arguments=json.dumps({
        "sourceFamilies": ["process"], **tool.incident_window}))
    candidate = {
        "outcome": "insufficient-evidence", "severity": "none", "evidenceIds": [],
        "summary": "Native concern retained; current impact and link are unknown because plant coverage is incomplete.",
    }
    responses = [
        {"status": "completed", "output": [call]},
        {"status": "completed", "output": [historical]},
        {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(candidate)}]}]},
    ]
    sent = []
    model._invoke = lambda raw: sent.append(json.loads(raw)) or responses.pop(0)
    result = model.evaluate(joined)
    assert result["outcome"] == "insufficient-evidence" and result["evidenceIds"] == []
    assert {gap["code"] for gap in result["gaps"]} >= {"evidence-unavailable", "reading-missing"}
    packet = json.loads(sent[0]["input"][0]["content"])
    assert packet["iqRead"]["incidentWindow"] == tool.incident_window
    assert packet["assessmentScope"]["security"] == "reported-concern"
    assert sent[1]["tool_choice"] == {"type": "function", "name": "utility_iq_read"}
    assert sent[2]["tool_choice"] == "none"
    assert len(sent) == 3


def test_current_plant_result_cannot_skip_the_separately_admitted_incident_process_read():
    model, joined, _, _, call, _ = sentinel_iq_assessment()
    candidate = {"outcome": "potential-concern", "severity": "medium",
                 "summary": "Unfinished comparison.", "evidenceIds": [
                     joined["evaluation"]["observations"][0]["id"]]}
    final = {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": json.dumps(candidate)}]}]}
    responses = [{"status": "completed", "output": [call]}, final, final]
    model._invoke = lambda _: responses.pop(0)
    with pytest.raises(AssessmentUnavailable, match="validation"):
        model.evaluate(joined)


def test_monitoring_calls_real_unified_reader_and_returns_output_in_same_bounded_stateless_exchange():
    model, joined, reader, store, call, _ = iq_assessment()
    before = store.read(UTILITY)
    candidate = {"outcome": "potential-concern", "severity": "medium", "summary": "Fixture concern for human review.",
                 "evidenceIds": [joined["evaluation"]["observations"][0]["id"]]}
    responses = [
        {"status": "completed", "output": [call]},
        {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(candidate)}]}]},
    ]
    sent = []
    model._invoke = lambda raw: sent.append(json.loads(raw)) or responses.pop(0)
    assert model.evaluate(joined)["outcome"] == "potential-concern"
    assert sent[0]["tool_choice"] == {"type": "function", "name": "utility_iq_read"}
    assert sent[0]["parallel_tool_calls"] is False
    assert all(item["store"] is False and "previous_response_id" not in item for item in sent)
    assert all("tools" not in item for item in sent)
    assert all("text" not in item for item in sent)
    output = sent[1]["input"][-1]
    package = json.loads(output["output"])
    assert output["type"] == "function_call_output" and output["call_id"] == call["call_id"]
    assert package["tool"] == "utility-iq.read" and package["evidence"]["process"]
    assert package["context"]["approvalVerified"] is True
    assert package["contentSha256"] and package["configuration"]["version"] == 1
    assert {item[1] for item in reader.evidence.calls} == {"process"}
    assert store.read(UTILITY) == before


@pytest.mark.parametrize("valid_second_read", [True, False])
def test_outside_window_returns_explicit_error_and_cannot_bypass_read_or_call_budget(valid_second_read):
    from datetime import timedelta
    from target.evidence import utc

    model, joined, reader, _, call, _ = iq_assessment()
    valid = deepcopy(call)
    valid["call_id"] = "call_second"
    values = json.loads(call["arguments"])
    values["windowStart"] = (
        utc(joined["evaluation"]["windowStart"]) - timedelta(microseconds=1)).isoformat()
    call["arguments"] = json.dumps(values)
    if not valid_second_read:
        valid["arguments"] = call["arguments"]
    candidate = {"outcome": "potential-concern", "severity": "medium", "summary": "Fixture human review.",
                 "evidenceIds": [joined["evaluation"]["observations"][0]["id"]]}
    responses = [
        {"status": "completed", "output": [call]},
        {"status": "completed", "output": [valid]},
        {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(candidate)}]}]},
    ]
    sent = []
    model._invoke = lambda raw: sent.append(json.loads(raw)) or responses.pop(0)
    if valid_second_read:
        assert model.evaluate(joined)["outcome"] == "potential-concern"
    else:
        with pytest.raises(AssessmentUnavailable, match="tool exchange"):
            model.evaluate(joined)
    rejection = json.loads(sent[1]["input"][-1]["output"])
    assert rejection == {
        "status": "error", "code": "window-outside-admitted-evaluation", "backendReadPerformed": False,
        "windowStart": joined["evaluation"]["windowStart"], "windowEnd": joined["evaluation"]["windowEnd"],
        "remainingCalls": 1,
        "instruction": "No evidence was returned. Copy these exact bounds for a permitted read; "
                       "do not round timestamps or widen the window.",
    }
    assert len(reader.evidence.calls) == int(valid_second_read)
    assert len(sent) == 3 and sent[-1]["tool_choice"] == "none"


@pytest.mark.parametrize("reference", ["[reading-not-an-admitted-id]", "reading-not-an-admitted-id"])
@pytest.mark.parametrize("corrected", [True, False])
def test_invalid_citation_can_only_be_corrected_in_an_unspent_model_turn(reference, corrected):
    model, joined, reader, _, call, _ = iq_assessment()
    candidate = {"outcome": "potential-concern", "severity": "medium", "summary": "Fixture human review.",
                 "evidenceIds": [reference]}
    rejected = {"status": "completed", "output": [{
        "type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(candidate)}]}]}
    accepted = deepcopy(rejected)
    if corrected:
        candidate["evidenceIds"] = [joined["evaluation"]["observations"][0]["id"]]
        accepted["output"][0]["content"][0]["text"] = json.dumps(candidate)
    responses = [{"status": "completed", "output": [call]}, rejected, accepted]
    sent = []
    model._invoke = lambda raw: sent.append(json.loads(raw)) or responses.pop(0)
    if corrected:
        assert model.evaluate(joined)["evidenceIds"] == candidate["evidenceIds"]
    else:
        with pytest.raises(AssessmentUnavailable, match="validation"):
            model.evaluate(joined)
    assert len(sent) == 3 and len(reader.evidence.calls) == 1
    feedback = json.loads(sent[2]["input"][-1]["content"])
    assert feedback["status"] == "rejected-not-accepted"
    assert feedback["allowedEvidenceIds"] == [item["id"] for item in joined["evaluation"]["observations"]]
    assert sent[2]["tool_choice"] == "none"
    assert all("text" not in request and "tools" not in request for request in sent)


def test_citation_correction_cannot_expand_the_transcript_budget(monkeypatch):
    import target.monitoring_foundry as module
    model, joined, reader, _, call, _ = iq_assessment()
    sent = []

    def invoke(raw):
        sent.append(raw)
        if len(sent) == 1:
            return {"status": "completed", "output": [call]}
        monkeypatch.setattr(module, "MAX_TRANSCRIPT_BYTES", len(raw) + 10)
        return {"status": "completed", "output": [{
            "type": "message", "role": "assistant", "content": [{
                "type": "output_text", "text": json.dumps({
                    "outcome": "potential-concern", "severity": "medium",
                    "summary": "Fixture.", "evidenceIds": ["reading-foreign"]})}]}]}

    model._invoke = invoke
    with pytest.raises(AssessmentUnavailable, match="transcript"):
        model.evaluate(joined)
    assert len(sent) == 2 and len(reader.evidence.calls) == 1


def restore_iq_rows(wire):
    def restore(table):
        records = [
            {**deepcopy(table["shared"]), **{
                key: deepcopy(table["dictionaries"][key][value]
                              if key in table["dictionaries"] else value)
                for key, value in zip(table["fields"], row, strict=True)}}
            for row in table["rows"]
        ]
        for index, key in table.get("missing", []):
            del records[index][key]
        return records

    result = deepcopy(wire)
    del result["modelEncoding"]
    result["observations"] = restore(wire["observations"])
    result["evidence"] = {family: restore(table) for family, table in wire["evidence"].items()}
    return result


@pytest.mark.parametrize("citation_encoding", ["original-id", "observation-index-v1"])
def test_full_sentinel_iq_history_and_procedure_reach_model_with_existing_byte_limits(citation_encoding):
    from datetime import timedelta
    from target.evidence import normalize
    from target.utility_config import configuration_digest, encoded
    from test_evidence import process_row
    from test_iq_read import setup_reader
    from test_monitoring_context import NOW
    from test_sentinel_monitoring import reference
    from test_utility_configuration import ACTOR, APPROVER

    reader, store, policy, control, _ = setup_reader()
    policy["assets"][0]["limits"].append(
        {"tag": "ClResidual", "unit": "mg/L", "minimum": 0.2, "maximum": 4})
    policy["assets"].append({
        "id": "pump-01", "label": "Pump", "type": "Pump",
        "limits": [{"tag": "PumpState", "unit": "boolean", "minimum": 0, "maximum": 1}],
    })
    policy["playbooks"] = [{"documentId": "tank-procedure", "version": "1.0.0"}]
    reader.context.knowledge = SimpleNamespace(read=lambda *_: {
        "utilityId": UTILITY, "documentId": "tank-procedure", "version": "1.0.0",
        "approvalVerified": True, "content": "Reviewed fixture procedure. " * 330,
        "contentSha256": "a" * 64,
    })
    store.change(UTILITY, ACTOR, "save", 3, policy)
    store.change(UTILITY, APPROVER, "approve", 4)
    store.change(UTILITY, ACTOR, "publish", 5)
    control["rows"] = [process_row(NOW - timedelta(seconds=index * 30), NOW) for index in range(31)]
    reader.evidence.records["process"] = [normalize(row, WORKSPACE, NOW) for row in control["rows"]]
    reader.evidence.records["health"] = [
        reader.evidence.record("hmi-health", "hmi", NOW - timedelta(seconds=index * 30),
                               {"auditCursor": 5}) for index in range(31)]
    reader.evidence.records["audit"] = [
        reader.evidence.record("hmi-audit", "hmi", NOW - timedelta(seconds=index * 5), {
            **reader.evidence.records["audit"][0]["payload"],
            "path": "/login", "method": "POST", "result": 401, "source": "synthetic-test-fixture",
        }) for index in range(5)]
    joined = reader.context.read(UTILITY, 2)
    ref = reference()
    ref.update(configurationVersion=2, configurationSha256=configuration_digest(policy))
    joined["sentinelEvidence"] = {
        "reference": ref, "nativeFindings": {"incident": {"description": "n" * 2900}},
        "limitations": ["Current process observations cannot dismiss a native security incident."],
    }
    original, packages = deepcopy(joined), []
    read = reader.read
    def capture(*args):
        package = read(*args)
        packages.append(deepcopy(package))
        return package
    reader.read = capture
    arguments = encoded({
        "sourceFamilies": ["process", "audit", "health"],
        "windowStart": joined["evaluation"]["windowStart"], "windowEnd": joined["evaluation"]["windowEnd"],
    })
    candidate = {"outcome": "potential-concern", "severity": "medium", "summary": "Fixture needs human review.",
                 "evidenceIds": (["r0"] if citation_encoding == "observation-index-v1"
                                 else [joined["evaluation"]["observations"][0]["id"]])}
    responses = [
        {"status": "completed", "output": [{
            "type": "function_call", "name": "utility_iq_read", "call_id": "call_full_history",
            "arguments": arguments, "status": "completed"}]},
        {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": encoded(candidate)}]}]},
    ]
    model = FoundryAssessor(ENDPOINT, None, agent_version="4", workspace=WORKSPACE, iq_reader=reader,
                           citation_encoding=citation_encoding)
    sent = []
    model._invoke = lambda raw: sent.append(raw) or responses.pop(0)
    result = model.evaluate(joined)
    assert result["outcome"] == "potential-concern"
    assert result["evidenceIds"] == [joined["evaluation"]["observations"][0]["id"]]
    assert len(sent) == 2 and len(sent[0]) <= 32_000 and len(sent[1]) <= 128_000
    output = json.loads(sent[1])["input"][-1]["output"]
    wire = json.loads(output)
    package = packages[0]
    assert len(encoded(package).encode()) > 64_000 >= len(output.encode())
    assert len(package["observations"]) == 93
    assert {family: len(rows) for family, rows in package["evidence"].items()} == {
        "process": 31, "health": 31, "audit": 5}
    assert len(encoded(package["knowledge"]).encode()) >= 9000
    restored = restore_iq_rows(wire)
    assert restored == package and joined == original
    assert restored["contentSha256"] == configuration_digest(
        {key: value for key, value in restored.items() if key != "contentSha256"})


def test_indexed_deployment_smoke_uses_the_pinned_schema_without_request_overrides(monkeypatch):
    import io
    import foundry_reconcile

    requests = []
    def invoke(request, timeout):
        body = json.loads(request.data)
        requests.append(body)
        packet = json.loads(body["input"][0]["content"])
        assert packet["citationEncoding"]["source"] == "evaluation.observations"
        assert body["tool_choice"] == "none" and "text" not in body and "tools" not in body
        rows = packet["evaluation"]["observations"]
        outcome = ("insufficient-evidence" if not rows else
                   "potential-concern" if rows[0]["value"] == 98 else "no-concern")
        candidate = {"outcome": outcome, "severity": "medium" if outcome == "potential-concern" else "none",
                     "summary": "Synthetic fixture only.", "evidenceIds": ["r0"] if rows else []}
        return io.BytesIO(json.dumps({
            "id": f"fixture-{len(requests)}", "status": "completed", "output": [{
                "type": "message", "role": "assistant", "content": [
                    {"type": "output_text", "text": json.dumps(candidate)}]}]}).encode())
    monkeypatch.setattr(foundry_reconcile, "urlopen", invoke)
    result = foundry_reconcile.smoke(ENDPOINT, "5", "fixture", citation_encoding="observation-index-v1")
    assert len(requests) == 3 and result["liveUtilityAcceptance"] is False
    assert [item["outcome"] for item in result["results"]] == [
        "potential-concern", "no-concern", "insufficient-evidence"]


def test_iq_row_encoding_preserves_empty_sources_missing_fields_nulls_and_numeric_types():
    from target.monitoring_iq import _factored_read

    original = {
        "evidence": {"sentinel": [], "process": [
            {"id": "one", "value": True, "optional": None},
            {"id": "two", "value": 1},
            {"id": "three", "value": 1.0, "optional": False},
        ]},
        "observations": [], "gaps": [{"code": "partial"}], "sourceErrors": ["sentinel-unavailable"],
    }
    restored = restore_iq_rows(_factored_read(original))
    assert restored == original
    assert [type(row["value"]) for row in restored["evidence"]["process"]] == [bool, int, float]
    assert "optional" not in restored["evidence"]["process"][1]


@pytest.mark.parametrize("damage", ["utility", "version", "assets", "endpoint", "extra", "window", "duplicates", "malformed"])
def test_iq_tool_rejects_model_scope_expansion_before_reading_any_backend(damage):
    _, joined, reader, _, call, tool = iq_assessment()
    values = json.loads(call["arguments"])
    if damage in ("utility", "version", "assets", "endpoint", "extra"):
        values[damage] = "untrusted"
    elif damage == "window":
        from datetime import timedelta
        from target.evidence import utc
        values["windowStart"] = (utc(joined["evaluation"]["windowStart"]) - timedelta(seconds=1)).isoformat()
    elif damage == "duplicates":
        values["sourceFamilies"] *= 2
    arguments = "{" if damage == "malformed" else json.dumps(values)
    with pytest.raises(ValueError):
        tool.read(arguments)
    assert reader.evidence.calls == [] and tool.calls == 0


@pytest.mark.parametrize("damage", ["configuration", "context", "hash", "oversized"])
def test_iq_tool_revalidates_returned_binding_and_rejects_oversized_content_without_truncation(damage):
    _, _, reader, _, call, tool = iq_assessment()
    from target.utility_config import configuration_digest
    read = reader.read
    def corrupted(*args):
        package = read(*args)
        if damage == "configuration":
            package["configuration"]["version"] += 1
        elif damage == "context":
            package["context"]["contentSha256"] = "a" * 64
        elif damage == "oversized":
            package["knowledge"].append({"content": "x" * 64_000})
        if damage != "hash":
            package["contentSha256"] = configuration_digest(
                {key: value for key, value in package.items() if key != "contentSha256"})
        else:
            package["contentSha256"] = "b" * 64
        return package
    reader.read = corrupted
    with pytest.raises(ValueError):
        tool.read(call["arguments"])


@pytest.mark.parametrize("damage", ["unknown-tool", "duplicate-id", "parallel", "no-read", "third-call"])
def test_iq_exchange_never_executes_arbitrary_parallel_or_over_budget_functions(damage):
    model, joined, reader, _, call, _ = iq_assessment()
    calls = [deepcopy(call)]
    if damage == "unknown-tool":
        calls[0]["name"] = "plc_write"
    elif damage == "parallel":
        calls.append(deepcopy(call))
    elif damage == "no-read":
        calls = [{"type": "message", "role": "assistant", "content": []}]
    response = {"status": "completed", "output": calls}
    sent = []
    def invoke(raw):
        sent.append(json.loads(raw))
        value = deepcopy(response)
        if damage == "third-call":
            value["output"][0]["call_id"] += str(len(sent))
        return value
    model._invoke = invoke
    with pytest.raises(AssessmentUnavailable):
        model.evaluate(joined)
    assert len(reader.evidence.calls) == {"unknown-tool": 0, "parallel": 0, "no-read": 0,
                                          "duplicate-id": 1, "third-call": 2}[damage]
    assert len(sent) <= 3


def test_partial_iq_source_cannot_be_turned_into_no_concern():
    model, joined, _, _, call, _ = iq_assessment()
    values = json.loads(call["arguments"])
    values["sourceFamilies"] = ["defender"]
    call["arguments"] = json.dumps(values)
    candidate = {"outcome": "no-concern", "severity": "none", "summary": "Fixture claim must be rejected.",
                 "evidenceIds": [joined["evaluation"]["observations"][0]["id"]]}
    responses = [{"status": "completed", "output": [call]},
                 {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
                     {"type": "output_text", "text": json.dumps(candidate)}]}]}]
    responses.append(deepcopy(responses[-1]))
    model._invoke = lambda raw: responses.pop(0)
    with pytest.raises(AssessmentUnavailable, match="validation"):
        model.evaluate(joined)


def test_declarative_monitoring_tool_schema_matches_the_actual_application_host():
    from pathlib import Path
    from target.monitoring_iq import TOOL
    manifest = json.loads((Path(__file__).parents[1] / "config" / "monitoring-agent.json").read_text())
    assert manifest["definition"]["tools"] == [TOOL]


def test_iq_exchange_checks_accumulated_bytes_before_sending_tool_results(monkeypatch):
    model, joined, reader, _, call, _ = iq_assessment()
    sent = []
    def invoke(raw):
        sent.append(raw)
        monkeypatch.setattr("target.monitoring_foundry.MAX_TRANSCRIPT_BYTES", len(raw) + 1)
        return {"status": "completed", "output": [call]}
    model._invoke = invoke
    with pytest.raises(AssessmentUnavailable, match="cumulative"):
        model.evaluate(joined)
    assert len(sent) == len(reader.evidence.calls) == 1
