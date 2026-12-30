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
from target.reasoning_responses import continuation_items, request_options, response_item, response_text
from target.response_coordinator_foundry import ResponseCoordinatorAssessor
from test_monitoring_followup import FOUNDRY_HTTP_INVOKE, run, setup


def reasoning(**changes):
    return {"id": "rs_fixture", "type": "reasoning", "summary": [],
            "status": None, "encrypted_content": "opaque-fixture-state", **changes}


def response(result=None):
    return {"status": "completed", "output": [
        reasoning(), {"type": "message", "role": "assistant", "status": "completed",
                      "content": [{"type": "output_text", "text": json.dumps(result or {})}]}]}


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


@pytest.mark.parametrize("cls,module,result,packet", [
    (CyberImpactAssessor, cyber_impact_foundry, {"outcome": "fixture"}, {}),
    (OperatorCoachAssessor, None, {"outcome": "not-applicable", "references": []},
     {"assessment": {"evidenceIds": []}, "utilityIQ": {"knowledge": []}}),
    (ResponseCoordinatorAssessor, response_coordinator_foundry, {"outcome": "fixture"}, {}),
    (ExposureAssessor, exposure_assessor, {"outcome": "fixture"}, {}),
])
def test_each_direct_adapter_accepts_reasoning_but_rejects_tools_and_incomplete_output(
        monkeypatch, cls, module, result, packet):
    # Scope this test to protocol handling; existing role tests exercise evidence validators.
    if module:
        monkeypatch.setattr(module, "validate_result", lambda candidate, packet: candidate)
    assessor = cls.__new__(cls)
    snapshot = {**packet, "expectedGaps": [], "expectedOutcome": "fixture"}
    assessor.prepare = lambda *args, **kwargs: json.dumps({
        "input": [{"content": json.dumps(snapshot)}]}).encode()
    output = response(result)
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


@pytest.mark.parametrize("request_format", ["pinned-agent", "archived-reasoning", "legacy"])
def test_correction_replays_both_opaque_states_and_validates_original_request_hashes(setup, request_format):
    s = setup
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
        else:
            result = json.loads(item["content"][0]["text"])
            result["outcome"] = "observed-operational-anomaly"
            item["content"][0]["text"] = json.dumps(result)
        value["output"].insert(0, reasoning(id="rs_" + value["id"]))
        return value
    model._fixture_invoke = rejected
    with pytest.raises(RuntimeError, match="coverage/citation"):
        run(s)
    model.prepare = prepare
    document = next(iter(s.container.documents.values()))
    follow = document["followUps"][s.follow_id]
    packet, stage = _saved_packet(follow), follow["stages"]["historical"]
    body = json.loads(model.prepare_correction(packet, stage))
    states = [item for item in body["input"] if item.get("type") == "reasoning"]
    assert len(states) == 2 and states[0]["id"] != states[1]["id"]
    assert body["input"][1:3] == stage["modelCallTrace"][0]["continuationItems"]
    assert body["input"][-2] == stage["untrustedRejectedResponse"]["response"]["output"][-1]
    assert "reasoning" not in body and body["max_output_tokens"] == 8192
    assert body["tool_choice"] == "none" and not s.sender.calls
    tampered = deepcopy(stage)
    tampered["modelCallTrace"][0]["continuationItems"][0]["encrypted_content"] = "changed"
    with pytest.raises(ValueError, match="request hash"):
        model.prepare_correction(packet, tampered)
