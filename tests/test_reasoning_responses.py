"""Pure Responses compatibility fixtures; no model, notification or deployment calls."""
from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from target import cyber_impact_foundry, exposure_assessor, response_coordinator_foundry
from target.cyber_impact_foundry import CyberImpactAssessor
from target.exposure_assessor import ExposureAssessor
from target.monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from target.monitoring_followup import _saved_packet
from target.operator_coach import OperatorCoachAssessor
from target.reasoning_responses import (
    PROTOCOL_DIAGNOSTIC_BYTES, ResponseProtocolError, continuation_items, protocol_shape,
    request_options, response_item, response_text,
)
from target.response_coordinator_foundry import ResponseCoordinatorAssessor
from test_monitoring_followup import FOUNDRY_HTTP_INVOKE, run, setup


@pytest.fixture
def http_followup(setup, monkeypatch):
    s, sent, replies, audit, control = setup, [], [], [], {}
    agents = {name: s.models[key] for name, key in (
        ("target-plant-assessment", "historical"), ("target-operator-coach", "operatorCoach"),
        ("target-response-coordinator", "responseCoordinator"), ("target-exposure-assessor", "exposureAssessment"))}

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, method, path, *, body, headers):
            assert method == "POST" and path == "/api/projects/target-monitoring/openai/v1/responses"
            request = json.loads(body)
            assert request["store"] is False
            sent.append(request)
            result = agents[request["agent_reference"]["name"]]._fixture_invoke(body)
            if control.get("change"):
                control["change"](result)
            replies.append(deepcopy(result))
            self.raw = json.dumps(result).encode()

        def getresponse(self):
            return SimpleNamespace(status=200, read=lambda bound: self.raw[:bound])

        def close(self):
            pass

    monkeypatch.setattr(FoundryAssessor, "_invoke", FOUNDRY_HTTP_INVOKE)
    monkeypatch.setattr("target.monitoring_foundry.http.client.HTTPSConnection", Connection)
    for model in s.models.values():
        model.credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="fixture"))
    s.models["historical"].invocation_audit = lambda payload, record, ordinal: audit.append(deepcopy(record))
    return SimpleNamespace(s=s, sent=sent, replies=replies, audit=audit, control=control)


def reasoning(**changes):
    return {"id": "rs_fixture", "type": "reasoning", "summary": [],
            "status": None, "encrypted_content": "opaque-fixture-state", **changes}


def response(result=None):
    return {"status": "completed", "output": [
        reasoning(), {"type": "message", "role": "assistant", "status": "completed",
                      "content": [{"type": "output_text", "text": json.dumps(result or {})}]}]}


@pytest.mark.parametrize("envelope", ["minimal", "identified-completed", "opaque-reasoning"])
def test_real_followup_http_adapter_accepts_supported_call_envelopes_without_rejection_diagnostics(
        http_followup, envelope):
    h = http_followup
    def change(value):
        if value["output"][0]["type"] == "function_call":
            if envelope != "minimal":
                value["output"][0].update(id="fc_fixture", status="completed")
            if envelope == "opaque-reasoning":
                value["output"].insert(0, reasoning())
    h.control["change"] = change
    result = run(h.s)
    stage = result["followUp"]["stages"]["historical"]
    assert result["status"] == "awaiting-human-review" and len(h.sent) == 5
    assert all("protocolRejection" not in record for record in stage["modelCallTrace"])
    assert len(stage["toolTrace"]) == 1 and stage["toolTrace"][0]["status"] == "completed"
    if envelope != "minimal":
        assert stage["modelCallTrace"][0]["continuationItems"] == h.replies[0]["output"]
    assert not h.s.sender.calls


@pytest.mark.parametrize("metadata", ["agent", "agent-without-version", "response", "both", "both-with-reasoning"])
def test_real_http_foundry_output_provenance_is_bound_and_projected_without_rewriting_audit(http_followup, metadata):
    from target.utility_config import configuration_digest
    h = http_followup
    def decorate(value):
        call = value["output"][0]
        if call["type"] == "function_call":
            call.update(id="fc_fixture", status="completed")
            if metadata != "response":
                call["agent_reference"] = deepcopy(h.sent[-1]["agent_reference"])
                if metadata == "agent-without-version":
                    call["agent_reference"].pop("version")
            if metadata in ("response", "both", "both-with-reasoning"):
                call["response_id"] = value["id"]
            if metadata == "both-with-reasoning":
                value["output"].insert(0, reasoning())
    h.control["change"] = decorate
    result = run(h.s)
    record = result["followUp"]["stages"]["historical"]["modelCallTrace"][0]
    original = deepcopy(h.replies[0])
    projection = continuation_items(original, expected_agent=h.sent[0]["agent_reference"])
    assert record["responseSha256"] == configuration_digest(original)
    assert record["continuationItems"] == original["output"]
    assert record["continuationOutputSha256"] == configuration_digest(original["output"])
    assert record["continuationInputSha256"] == configuration_digest(projection)
    assert h.sent[1]["input"][1:-1] == projection
    assert not {"agent_reference", "response_id"}.intersection(projection[-1])
    assert record["inputSha256"] == configuration_digest(h.sent[0])
    assert result["followUp"]["stages"]["historical"]["modelCallTrace"][1]["inputSha256"] == configuration_digest(h.sent[1])
    assert original == h.replies[0] and original["output"] != projection
    assert h.audit[1]["continuationItems"] == original["output"]
    assert len(h.sent) == 5 and not h.s.sender.calls


@pytest.mark.parametrize("metadata", ["agent", "agent-without-version", "response", "both"])
@pytest.mark.parametrize("tool_rounds", [1, 2])
def test_real_http_mixed_reasoning_and_visible_items_preserve_opaque_state_and_exact_projected_wire(
        http_followup, metadata, tool_rounds):
    from target.utility_config import configuration_digest, encoded
    h = http_followup
    def decorate(value):
        if tool_rounds == 2 and len(h.sent) == 2:
            call = deepcopy(h.replies[0]["output"][-1])
            call["call_id"] = "call_fixture_second"
            value.clear()
            value.update(id="resp_fixture_second", status="completed", output=[call])
        value["output"].insert(0, reasoning(id="rs_" + value["id"], content=[]))
        for item in value["output"]:
            if metadata != "response":
                item["agent_reference"] = deepcopy(h.sent[-1]["agent_reference"])
                if metadata == "agent-without-version":
                    item["agent_reference"].pop("version")
            if metadata in ("response", "both"):
                item["response_id"] = value["id"]
    h.control["change"] = decorate
    result = run(h.s)
    assert result["status"] == "awaiting-human-review" and len(h.sent) == tool_rounds + 4
    historical = result["followUp"]["stages"]["historical"]
    record = historical["modelCallTrace"][0]
    original = deepcopy(h.replies[0])
    projection = continuation_items(original, expected_agent=h.sent[0]["agent_reference"])
    assert h.sent[1]["input"][1:-1] == projection
    assert record["responseSha256"] == configuration_digest(original)
    assert record["continuationItems"] == original["output"]
    assert record["continuationOutputSha256"] == configuration_digest(original["output"])
    assert record["continuationInputSha256"] == configuration_digest(projection)
    assert h.audit[1]["continuationItems"] == original["output"] and h.replies[0] == original
    assert [row["inputSha256"] for row in historical["modelCallTrace"]] == [
        configuration_digest(body) for body in h.sent[:tool_rounds + 1]]
    for index in range(tool_rounds):
        actual = h.replies[index]
        projected = continuation_items(actual, expected_agent=h.sent[index]["agent_reference"])
        trace = historical["modelCallTrace"][index]
        assert trace["responseSha256"] == configuration_digest(actual)
        assert trace["continuationItems"] == actual["output"]
        assert trace["continuationOutputSha256"] == configuration_digest(actual["output"])
        assert trace["continuationInputSha256"] == configuration_digest(projected)
        assert h.sent[index + 1]["input"] == [*h.sent[index]["input"], *projected, {
            "type": "function_call_output", "call_id": actual["output"][-1]["call_id"],
            "output": historical["toolTrace"][index]["resultJson"]}]
    for source, projected in zip(original["output"], projection):
        assert projected == {key: value for key, value in source.items()
                             if key not in ("agent_reference", "response_id")}
    assert projection[0]["encrypted_content"] == original["output"][0]["encrypted_content"]
    assert projection[0]["summary"] == projection[0]["content"] == []
    assert len(historical["toolTrace"]) == tool_rounds
    assert all(row["status"] == "completed" for row in historical["toolTrace"])
    assert all("opaque-fixture-state" not in encoded(stage.get("result"))
               for stage in result["followUp"]["stages"].values())
    assert not h.s.sender.calls


@pytest.mark.parametrize("kind", ["reasoning", "message"])
@pytest.mark.parametrize("change,reason", [
    ({"agent_reference": None}, "agent-reference-type"),
    ({"agent_reference": {"type": "PRIVATE_VALUE", "name": "target-plant-assessment"}}, "agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment",
                          "PRIVATE_FIELD": "PRIVATE_VALUE"}}, "agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "x" * 129}}, "agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "PRIVATE_OTHER_AGENT"}}, "agent-mismatch"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "version": None}},
     "agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "version": "x" * 129}},
     "agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "version": "999"}},
     "agent-version-mismatch"),
    ({"response_id": None}, "response-id-mismatch"),
    ({"response_id": 1}, "response-id-mismatch"),
    ({"response_id": "x" * 257}, "response-id-mismatch"),
    ({"response_id": "PRIVATE_OTHER_RESPONSE"}, "response-id-mismatch"),
])
def test_real_http_reasoning_and_message_provenance_is_independently_validated(
        http_followup, kind, change, reason):
    from target.utility_config import configuration_digest, encoded
    h = http_followup
    def decorate(value):
        if kind == "reasoning":
            value["output"].insert(0, reasoning(encrypted_content="PRIVATE_OPAQUE_VALUE", **change))
            value["output"][-1].update(agent_reference=deepcopy(h.sent[-1]["agent_reference"]),
                                       response_id=value["id"])
        elif value["output"][0]["type"] == "message":
            value["output"][0].update(change)
    h.control["change"] = decorate
    with pytest.raises(RuntimeError):
        run(h.s)
    document = next(iter(h.s.container.documents.values()))
    stage = document["followUps"][h.s.follow_id]["stages"]["historical"]
    record = stage["modelCallTrace"][-1]
    assert record["protocolRejection"]["reason"] == kind + "-" + reason
    assert record["responseSha256"] == configuration_digest(h.replies[-1])
    assert "continuationItems" not in record and h.audit[-1] == record
    assert len(h.sent) == (1 if kind == "reasoning" else 2)
    assert "PRIVATE_" not in encoded(document) and not h.s.sender.calls
    assert set(document["followUps"][h.s.follow_id]["stages"]) == {"historical"}


@pytest.mark.parametrize("change", [
    {"summary": [{"type": "summary_text", "text": "PRIVATE_PLAINTEXT"}]}, {"summary": None},
    {"content": [{"type": "reasoning_text", "text": "PRIVATE_PLAINTEXT"}]},
    {"PRIVATE_FIELD": "PRIVATE_VALUE"}, {"namespace": ""}, {"caller": {"type": "direct"}}, {"async": False},
])
def test_matching_metadata_never_permits_plaintext_or_unknown_reasoning_fields(http_followup, change):
    from target.utility_config import encoded
    h = http_followup
    def decorate(value):
        value["output"].insert(0, reasoning(
            encrypted_content="PRIVATE_OPAQUE_VALUE", agent_reference=deepcopy(h.sent[-1]["agent_reference"]),
            response_id=value["id"], **change))
    h.control["change"] = decorate
    with pytest.raises(RuntimeError):
        run(h.s)
    document = next(iter(h.s.container.documents.values()))
    record = document["followUps"][h.s.follow_id]["stages"]["historical"]["modelCallTrace"][0]
    assert record["protocolRejection"]["reason"] == "unsupported-reasoning-item"
    assert "PRIVATE_" not in encoded(document) and len(h.sent) == 1 and not h.s.sender.calls


@pytest.mark.parametrize("summary,content", [([], []), (["PRIVATE_SUMMARY"], ["PRIVATE_TEXT"]), (None, None)])
@pytest.mark.parametrize("visible_kind", ["message", "function_call"])
def test_reasoning_diagnostics_report_only_enum_types_and_empty_flags(summary, content, visible_kind):
    value = response()
    value["id"] = "resp_fixture"
    reference = {"type": "agent_reference", "name": "target-plant-assessment", "version": "2"}
    value["output"][0].update(
        summary=summary, content=content, encrypted_content="PRIVATE_OPAQUE",
        agent_reference={**reference, "PRIVATE_FIELD": "PRIVATE_VALUE"}, response_id=value["id"])
    if visible_kind == "function_call":
        value["output"][-1] = {
            "type": "function_call", "status": "completed", "id": "fc_fixture",
            "name": "PRIVATE_FUNCTION", "call_id": "call_fixture", "arguments": '{"PRIVATE_FIELD": "PRIVATE_VALUE"}'}
    value["output"][-1].update(agent_reference=deepcopy(reference), response_id=value["id"])
    diagnostic = protocol_shape(value, expected_agent=reference)
    assert len(diagnostic["items"]) == 2 and diagnostic["itemsOmitted"] == 0
    item = diagnostic["items"][0]
    assert item["summaryEmpty"] == (summary == [])
    assert item["contentEmpty"] == (content in (None, []))
    assert item["encryptedContentNonempty"] is True
    assert item["agentReference"]["nameMatchesExpected"] is True
    assert item["agentReference"]["versionMatchesExpected"] is True
    assert item["agentReference"]["unrecognizedFieldCount"] == 1 and item["responseIdMatchesOuter"] is True
    assert "PRIVATE_" not in json.dumps(diagnostic)
    assert len(json.dumps(diagnostic).encode()) <= PROTOCOL_DIAGNOSTIC_BYTES


def test_unbound_reasoning_cannot_replay_and_new_opaque_item_support_is_not_inferred():
    value = response()
    value["id"] = "resp_fixture"
    value["output"][0]["agent_reference"] = {
        "type": "agent_reference", "name": "target-plant-assessment", "version": "2"}
    with pytest.raises(ResponseProtocolError) as failure:
        continuation_items(value)
    assert failure.value.reason == "reasoning-agent-mismatch"
    value["output"][0] = {"type": "compaction", "id": "cmp_fixture", "encrypted_content": "PRIVATE_OPAQUE"}
    with pytest.raises(ResponseProtocolError) as failure:
        continuation_items(value)
    assert failure.value.reason == "unsupported-assistant-output" and "PRIVATE_" not in str(failure.value)


@pytest.mark.parametrize("change,reason", [
    ({"agent_reference": None}, "function-call-agent-reference-type"),
    ({"agent_reference": "PRIVATE_VALUE"}, "function-call-agent-reference-type"),
    ({"agent_reference": {"type": "PRIVATE_VALUE", "name": "target-plant-assessment"}},
     "function-call-agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "PRIVATE_KEY": "PRIVATE_VALUE"}},
     "function-call-agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": 1}}, "function-call-agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "x" * 129}}, "function-call-agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "PRIVATE_OTHER_AGENT"}}, "function-call-agent-mismatch"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "version": None}},
     "function-call-agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "version": 1}},
     "function-call-agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "version": "x" * 129}},
     "function-call-agent-reference-type"),
    ({"agent_reference": {"type": "agent_reference", "name": "target-plant-assessment", "version": "999"}},
     "function-call-agent-version-mismatch"),
    ({"response_id": None}, "function-call-response-id-mismatch"),
    ({"response_id": ["PRIVATE_VALUE"]}, "function-call-response-id-mismatch"),
    ({"response_id": "r" * 257}, "function-call-response-id-mismatch"),
    ({"response_id": "PRIVATE_OTHER_RESPONSE"}, "function-call-response-id-mismatch"),
    ({"namespace": "PRIVATE_VALUE"}, "function-call-extra-fields"),
    ({"namespace": ""}, "function-call-extra-fields"),
    ({"caller": {"type": "direct"}}, "function-call-extra-fields"),
    ({"caller": {"type": "program", "caller_id": "PRIVATE_VALUE"}}, "function-call-extra-fields"),
    ({"async": False}, "function-call-extra-fields"),
    ({"async": True}, "function-call-extra-fields"),
])
def test_real_http_provenance_mismatches_and_unsupported_routing_fail_without_iq_or_sensitive_audit(
        http_followup, change, reason):
    from target.utility_config import configuration_digest, encoded
    h = http_followup
    h.control["change"] = lambda value: value["output"][0].update(change)
    with pytest.raises(RuntimeError):
        run(h.s)
    document = next(iter(h.s.container.documents.values()))
    stage = document["followUps"][h.s.follow_id]["stages"]["historical"]
    record = stage["modelCallTrace"][0]
    diagnostic = record["protocolRejection"]
    assert diagnostic["reason"] == reason
    assert record["responseSha256"] == configuration_digest(h.replies[0])
    assert h.audit[-1] == record and "continuationItems" not in record
    assert len(encoded(diagnostic).encode()) <= PROTOCOL_DIAGNOSTIC_BYTES and "PRIVATE_" not in encoded(document)
    assert len(h.sent) == 1 and stage["toolTrace"] == [] and not h.s.sender.calls


def test_unbound_agent_provenance_cannot_be_projected_and_known_field_diagnostics_are_enum_only():
    private = "PRIVATE_VALUE"
    value = {"id": "resp_fixture", "status": "completed", "output": [{
        "type": "function_call", "name": private, "arguments": private, "call_id": "call_fixture",
        "agent_reference": {"type": "agent_reference", "name": private, "version": private, private: private},
        "response_id": private, "namespace": private, "caller": {"type": "program", "caller_id": private}, "async": True}]}
    diagnostic = protocol_shape(value, expected_agent={
        "type": "agent_reference", "name": "target-plant-assessment", "version": "2"})
    assert private not in json.dumps(diagnostic)
    fields = diagnostic["items"][0]
    assert set(fields["fieldTypes"]) >= {"agent_reference", "response_id", "namespace", "caller", "async"}
    assert fields["unrecognizedFieldCount"] == 0 and fields["agentReference"]["unrecognizedFieldCount"] == 1
    assert fields["callerKind"] == "program" and fields["async"] is True
    assert fields["agentReference"]["nameMatchesExpected"] is False
    assert len(json.dumps(diagnostic).encode()) <= PROTOCOL_DIAGNOSTIC_BYTES
    call = value["output"][0]
    for key in ("namespace", "caller", "async", "response_id"):
        call.pop(key)
    call["agent_reference"] = {"type": "agent_reference", "name": "target-plant-assessment", "version": "2"}
    with pytest.raises(ResponseProtocolError) as error:
        continuation_items(value)
    assert error.value.reason == "function-call-agent-mismatch"


@pytest.mark.parametrize("invalid", ["incomplete-status", "other-function", "utility-override"])
def test_matching_provenance_does_not_authorize_uncompleted_other_or_out_of_scope_iq_calls(http_followup, invalid):
    h = http_followup
    def decorate(value):
        call = value["output"][0]
        call.update(agent_reference=deepcopy(h.sent[-1]["agent_reference"]), response_id=value["id"])
        if invalid == "incomplete-status":
            call["status"] = "in_progress"
        elif invalid == "other-function":
            call["name"] = "other_function"
        else:
            arguments = json.loads(call["arguments"])
            arguments["utilityId"] = "utility-not-authorized-by-metadata"
            call["arguments"] = json.dumps(arguments)
    h.control["change"] = decorate
    with pytest.raises(RuntimeError):
        run(h.s)
    document = next(iter(h.s.container.documents.values()))
    follow = document["followUps"][h.s.follow_id]
    assert set(follow["stages"]) == {"historical"}
    assert follow["stages"]["historical"]["toolTrace"] == [] and len(h.sent) == 1
    assert not h.s.sender.calls


@pytest.mark.parametrize("change,reason", [
    ({"PRIVATE_FIELD_FIXTURE": "PRIVATE_VALUE_FIXTURE"}, "function-call-extra-fields"),
    ({"status": "in_progress"}, "function-call-not-completed"),
    ({"name": None}, "function-call-name-not-string"),
    ({"arguments": {"private": "PRIVATE_VALUE_FIXTURE"}}, "function-call-arguments-not-string"),
    ({"call_id": ["PRIVATE_VALUE_FIXTURE"]}, "function-call-id-not-string"),
    ({"call_id": "PRIVATE_VALUE_FIXTURE invalid"}, "function-call-id-format"),
])
def test_real_followup_http_rejection_persists_bounded_sanitized_reason_and_original_hash(
        http_followup, change, reason):
    from target.utility_config import configuration_digest, encoded
    h = http_followup
    def malformed(value):
        value["output"][0].update(change)
    h.control["change"] = malformed
    with pytest.raises(RuntimeError, match="Malformed function call"):
        run(h.s)
    document = next(iter(h.s.container.documents.values()))
    follow = document["followUps"][h.s.follow_id]
    stage = follow["stages"]["historical"]
    record = stage["modelCallTrace"][0]
    diagnostic = record["protocolRejection"]
    assert diagnostic["reason"] == reason
    assert record["responseSha256"] == configuration_digest(h.replies[0])
    assert record["responseId"] == h.replies[0]["id"]
    assert h.audit[-1] == record and h.audit[0]["status"] == "reserved"
    assert len(encoded(diagnostic).encode()) <= PROTOCOL_DIAGNOSTIC_BYTES
    assert diagnostic["items"][0]["fieldTypes"]["arguments"] in ("string", "object")
    assert "PRIVATE_" not in encoded(document)
    assert "functionCall" not in record and "continuationItems" not in record
    assert len(h.sent) == 1 and set(follow["stages"]) == {"historical"}
    assert stage["toolTrace"] == [] and stage["result"] is None
    assert not h.s.sender.calls
    with pytest.raises(ResponseProtocolError) as error:
        response_item(h.replies[0], allow_call=True)
    assert error.value.reason == reason


def test_protocol_shape_never_copies_model_text_or_unknown_keys_and_caps_large_output():
    private = "PRIVATE_VALUE_FIXTURE" * 1000
    call = {"type": "function_call", "name": private, "call_id": private,
            "arguments": private, private: private, "status": private}
    value = {"status": "completed", "output": [call for _ in range(100)]}
    diagnostic = protocol_shape(value, expected_function="utility_iq_read")
    diagnostic["reason"] = "function-call-extra-fields"
    serialized = json.dumps(diagnostic)
    assert len(serialized.encode()) <= PROTOCOL_DIAGNOSTIC_BYTES and "PRIVATE_" not in serialized
    assert len(diagnostic["items"]) <= 2 and diagnostic["itemsOmitted"] == 98
    assert diagnostic["items"][0]["functionNameMatchesExpected"] is False
    assert diagnostic["items"][0]["unrecognizedFieldCount"] == 1
    call["arguments"] = "\ud800"
    assert protocol_shape({"output": [call]})["items"][0]["argumentsCharacters"] == 1


def test_opaque_reasoning_is_separate_from_visible_result_and_replayed_without_mutation():
    value = response({"outcome": "fixture"})
    before = deepcopy(value)
    assert json.loads(response_text(value)) == {"outcome": "fixture"}
    assert continuation_items(value) == value["output"]
    assert value == before
    value["output"][0]["encrypted_content"] = None
    assert json.loads(response_text(value)) == {"outcome": "fixture"}
    with pytest.raises(ValueError, match="encrypted"):
        continuation_items(value)


@pytest.mark.parametrize("change", [
    {"summary": [{"type": "summary_text", "text": "PRIVATE_FIXTURE"}]},
    {"content": [{"type": "reasoning_text", "text": "PRIVATE_FIXTURE"}]},
    {"text": "PRIVATE_FIXTURE"}, {"id": ""}, {"id": ["bad"]},
    {"status": "in_progress"}, {"encrypted_content": 42}, {"encrypted_content": ""},
])
def test_malformed_or_plaintext_reasoning_fails_without_exposing_text(change):
    value = response()
    value["output"][0].update(change)
    with pytest.raises(ValueError) as error:
        response_item(value)
    assert "PRIVATE_FIXTURE" not in str(error.value)


@pytest.mark.parametrize("change", [
    lambda r: r.update(status="incomplete", incomplete_details={"reason": "max_output_tokens"}),
    lambda r: r.update(incomplete_details={"reason": "max_output_tokens"}),
    lambda r: r.update(error={"code": "server_error"}),
    lambda r: r.update(output=r["output"][:1]),
    lambda r: r["output"].append(deepcopy(r["output"][-1])),
    lambda r: r["output"].reverse(),
    lambda r: r["output"].insert(1, deepcopy(r["output"][0])),
    lambda r: r["output"][-1].update(status="incomplete"),
    lambda r: r["output"][-1].update(content=[{"type": "refusal", "refusal": "fixture"}]),
    lambda r: r["output"].append({"type": "web_search_call"}),
])
def test_incomplete_ambiguous_or_unsupported_outputs_fail_explicitly(change):
    value = response()
    change(value)
    with pytest.raises(ValueError):
        response_item(value, allow_call=True)


@pytest.mark.parametrize("provenance", [False, True])
@pytest.mark.parametrize("cls,module,result,packet", [
    (CyberImpactAssessor, cyber_impact_foundry, {"outcome": "fixture"}, {}),
    (OperatorCoachAssessor, None, {"outcome": "not-applicable", "references": []},
     {"assessment": {"evidenceIds": []}, "utilityIQ": {"knowledge": []}}),
    (ResponseCoordinatorAssessor, response_coordinator_foundry, {"outcome": "fixture"}, {}),
    (ExposureAssessor, exposure_assessor, {"outcome": "fixture"}, {}),
])
def test_each_direct_adapter_accepts_reasoning_but_rejects_tools_and_incomplete_output(
        monkeypatch, cls, module, result, packet, provenance):
    # Scope this test to protocol handling; existing role tests exercise evidence validators.
    if module:
        monkeypatch.setattr(module, "validate_result", lambda candidate, packet: candidate)
    assessor = cls.__new__(cls)
    snapshot = {**packet, "expectedGaps": [], "expectedOutcome": "fixture"}
    reference = {"type": "agent_reference", "name": "fixture-pinned-agent", "version": "2"}
    assessor.prepare = lambda *args, **kwargs: json.dumps({
        **({"agent_reference": reference} if provenance else {}),
        "input": [{"content": json.dumps(snapshot)}]}).encode()
    output = response(result)
    if provenance:
        output["id"] = "resp_fixture"
        for item in output["output"]:
            item.update(agent_reference=deepcopy(reference), response_id=output["id"])
    assessor._invoke = lambda payload: output
    assert assessor.evaluate(packet)["outcome"] == result["outcome"]
    output["status"] = "incomplete"
    with pytest.raises(AssessmentUnavailable):
        assessor.evaluate(packet)
    output["status"] = "completed"
    output["output"][-1] = {
        "type": "function_call", "name": "utility_iq_read", "call_id": "call_fixture", "arguments": "{}"}
    with pytest.raises(AssessmentUnavailable):
        assessor.evaluate(packet)


def test_followup_all_roles_keep_reasoning_opaque_and_replay_exact_tool_state(setup):
    s, payloads, outputs = setup, [], []
    for kind, model in s.models.items():
        invoke = model._fixture_invoke
        def identified(payload, invoke=invoke, kind=kind):
            body = json.loads(payload)
            payloads.append(body)
            assert "reasoning" not in body
            assert body["max_output_tokens"] == 8192 and body["store"] is False
            assert "temperature" not in body
            value = invoke(payload)
            value["output"].insert(0, reasoning(id="rs_" + value["id"]))
            outputs.append((kind, deepcopy(value)))
            return value
        model._fixture_invoke = identified
    ready = run(s)
    assert ready["status"] == "awaiting-human-review"
    assert len(payloads) == 5 and not s.sender.calls
    first = next(value for kind, value in outputs if kind == "historical")
    assert payloads[1]["input"][1:3] == first["output"]
    assert payloads[1]["input"][3]["type"] == "function_call_output"
    stages = ready["followUp"]["stages"]
    assert stages["historical"]["modelCallTrace"][0]["outputKind"] == "function_call"
    assert stages["historical"]["modelCallTrace"][0]["continuationItems"] == first["output"]
    assert all("opaque-fixture-state" not in json.dumps(stage["result"]) for stage in stages.values())


def test_pinned_roles_cross_http_boundary_without_reasoning_override_but_direct_model_keeps_it(setup, monkeypatch):
    s, sent = setup, []
    agents = dict(zip(
        ("target-plant-assessment", "target-operator-coach", "target-response-coordinator", "target-exposure-assessor"),
        (s.models[key] for key in ("historical", "operatorCoach", "responseCoordinator", "exposureAssessment"))))

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, method, path, *, body, headers):
            assert method == "POST" and path == "/api/projects/target-monitoring/openai/v1/responses"
            value = json.loads(body)
            sent.append(value)
            self.status = 200
            if "agent_reference" in value and "reasoning" in value:
                self.status, result = 400, {"error": {
                    "code": "invalid_payload", "param": "reasoning",
                    "message": "Not allowed when agent is specified."}}
            elif "agent_reference" in value:
                result = agents[value["agent_reference"]["name"]]._fixture_invoke(body)
            else:
                result = {"status": "completed"}
            self.raw = json.dumps(result).encode()

        def getresponse(self):
            return SimpleNamespace(status=self.status, read=lambda bound: self.raw[:bound],
                                   getheader=lambda name: None)

        def close(self):
            pass

    monkeypatch.setattr(FoundryAssessor, "_invoke", FOUNDRY_HTTP_INVOKE)
    monkeypatch.setattr("target.monitoring_foundry.http.client.HTTPSConnection", Connection)
    credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="fixture"))
    for model in s.models.values():
        model.credential = credential
    ready = run(s)
    assert ready["status"] == "awaiting-human-review" and len(sent) == 5
    assert all("reasoning" not in body and body["max_output_tokens"] == 8192 for body in sent)
    assert all(body["include"] == ["reasoning.encrypted_content"] for body in sent[:2])
    trace = ready["followUp"]["stages"]["historical"]["modelCallTrace"]
    from target.utility_config import configuration_digest, encoded
    assert [row["inputSha256"] for row in trace] == [configuration_digest(body) for body in sent[:2]]
    direct = {"model": "target-reasoning-6-1", "input": "fixture", "store": False, **request_options()}
    FOUNDRY_HTTP_INVOKE(s.models["historical"], encoded(direct).encode())
    assert sent[-1] == direct and sent[-1]["reasoning"] == {"effort": "medium"}
    assert not s.sender.calls


@pytest.mark.parametrize("bad", [
    reasoning(encrypted_content=None),
    reasoning(content=[{"type": "reasoning_text", "text": "PRIVATE_FIXTURE"}]),
])
def test_bad_tool_reasoning_is_held_without_iq_or_plaintext_retention(setup, bad):
    s = setup
    model = s.models["historical"]
    invoke = model._fixture_invoke
    def malformed(payload):
        value = invoke(payload)
        value["output"].insert(0, bad)
        return value
    model._fixture_invoke = malformed
    with pytest.raises(RuntimeError):
        run(s)
    document = next(iter(s.container.documents.values()))
    stage = document["followUps"][s.follow_id]["stages"]["historical"]
    assert stage["toolTrace"] == [] and stage["result"] is None
    assert "PRIVATE_FIXTURE" not in json.dumps(document)
    assert not s.sender.calls


@pytest.mark.parametrize("request_format", ["pinned-agent", "pinned-agent-provenance",
                                          "pinned-agent-reasoning-provenance", "archived-reasoning", "legacy"])
def test_correction_replays_both_opaque_states_and_validates_original_request_hashes(http_followup, request_format):
    s = http_followup.s
    model = s.models["historical"]
    prepare = model.prepare
    def archived_prepare(packet):
        body = json.loads(prepare(packet))
        if request_format == "archived-reasoning":
            body["reasoning"] = {"effort": "medium"}
        elif request_format == "legacy":
            body.pop("include")
            body["max_output_tokens"] = 2000
        return json.dumps(body).encode()
    model.prepare = archived_prepare
    invoke = model._fixture_invoke
    def rejected(payload):
        value = invoke(payload)
        item = value["output"][0]
        if item["type"] == "function_call":
            arguments = json.loads(item["arguments"])
            arguments["sourceFamilies"] = ["process", "audit", "health"]
            item["arguments"] = json.dumps(arguments)
            if request_format == "pinned-agent-provenance":
                item.update(agent_reference=json.loads(payload)["agent_reference"], response_id=value["id"])
        else:
            result = json.loads(item["content"][0]["text"])
            result["outcome"] = "observed-operational-anomaly"
            item["content"][0]["text"] = json.dumps(result)
        value["output"].insert(0, reasoning(id="rs_" + value["id"]))
        if request_format == "pinned-agent-reasoning-provenance":
            for entry in value["output"]:
                entry.update(agent_reference=json.loads(payload)["agent_reference"], response_id=value["id"])
        return value
    model._fixture_invoke = rejected
    with pytest.raises(RuntimeError, match="coverage/citation"):
        run(s)
    model.prepare = prepare
    document = next(iter(s.container.documents.values()))
    follow = document["followUps"][s.follow_id]
    packet, stage = _saved_packet(follow), deepcopy(follow["stages"]["historical"])
    if request_format == "legacy":
        for key in ("continuationInputSha256", "continuationOutputSha256"):
            stage["modelCallTrace"][0].pop(key)
    original_stage = deepcopy(stage)
    body = json.loads(model.prepare_correction(packet, stage))
    assert stage == original_stage
    states = [item for item in body["input"] if item.get("type") == "reasoning"]
    assert len(states) == 2 and states[0]["id"] != states[1]["id"]
    original_call = stage["modelCallTrace"][0]
    assert body["input"][1:3] == continuation_items({
        "id": original_call["responseId"], "status": "completed", "output": original_call["continuationItems"]},
        expected_agent=body["agent_reference"])
    assert body["input"][-2] == continuation_items(
        stage["untrustedRejectedResponse"]["response"], expected_agent=body["agent_reference"])[-1]
    assert "reasoning" not in body and body["max_output_tokens"] == 8192
    assert body["tool_choice"] == "none" and not s.sender.calls
    tampered = deepcopy(stage)
    tampered["modelCallTrace"][0]["continuationItems"][0]["encrypted_content"] = "changed"
    with pytest.raises(ValueError, match="request hash"):
        model.prepare_correction(packet, tampered)
    for key in ("continuationInputSha256", "continuationOutputSha256"):
        tampered = deepcopy(stage)
        tampered["modelCallTrace"][0][key] = "0" * 64
        with pytest.raises(ValueError, match="projection request hash"):
            model.prepare_correction(packet, tampered)
    if request_format in ("pinned-agent-provenance", "pinned-agent-reasoning-provenance"):
        tampered = deepcopy(stage)
        tampered["modelCallTrace"][0]["continuationItems"][-1]["agent_reference"].pop("version")
        with pytest.raises(ValueError, match="projection request hash"):
            model.prepare_correction(packet, tampered)
