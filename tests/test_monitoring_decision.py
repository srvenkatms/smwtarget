from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from target.evidence import UTILITY
from target.monitoring_decision import DecisionAssessor, MODEL, choice, shared_state
from target.monitoring_foundry import AssessmentUnavailable
from target.utility_config import encoded
from test_evidence import WORKSPACE
from test_monitoring_context import sources


def answer(selected, options):
    return {"type": "choice", "choice": selected, "confidence": 1.0,
            "probabilities": {option: int(option == selected) for option in options}}


def assessor(monkeypatch):
    import target.monitoring_decision as module
    path = Path(__file__).resolve().parents[1] / "config" / "monitoring-agent.json"
    monkeypatch.setattr(module, "POLICY_PATH", path)
    digest = hashlib.sha256(encoded(json.loads(path.read_text())).encode()).hexdigest()
    return DecisionAssessor(
        "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        None, workspace=WORKSPACE, policy_sha256=digest)


def test_shared_state_reconstructs_every_field_including_repeated_provenance():
    original = {"configuration": {"notes": "x" * 100},
                "read": [{"notes": "x" * 100}, {"notes": "x" * 100}]}
    wire = shared_state(original)
    def unpack(item):
        if isinstance(item, dict):
            if set(item) == {"$shared"}:
                return unpack(wire["shared"][item["$shared"]])
            return {key: unpack(child) for key, child in item.items()}
        return [unpack(child) for child in item] if isinstance(item, list) else item
    assert unpack(wire["root"]) == original
    assert original["configuration"]["notes"] == "x" * 100


@pytest.mark.parametrize("damage", ["tie", "nan", "wrong-option", "missing-option", "wrong-type"])
def test_choice_rejects_ambiguous_malformed_and_nonfinite_results(damage):
    value = answer("a", ["a", "b"])
    if damage == "tie":
        value["probabilities"] = {"a": .5, "b": .5}
    elif damage == "nan":
        value["confidence"] = float("nan")
    elif damage == "wrong-option":
        value["choice"] = "foreign"
    elif damage == "missing-option":
        del value["probabilities"]["b"]
    else:
        value["type"] = "score"
    with pytest.raises(ValueError):
        choice(value, ["a", "b"])


def test_decision_has_no_responses_tool_loop_and_uses_only_admitted_citations(monkeypatch):
    model = assessor(monkeypatch)
    joined = sources()[0].read(UTILITY, 1)
    before = deepcopy(joined)
    calls = []
    def invoke(payload):
        body = json.loads(payload)
        calls.append(body)
        assert body["model"] == MODEL and len(payload) <= 32_000
        assert set(body) == {"model", "state", "questions"}
        return {"model": "microsoft-decision-1.1", "answers": {
            "outcome": answer("potential-concern", body["questions"]["outcome"]["criteria"]),
            "severity": answer("medium", body["questions"]["severity"]["criteria"]),
        }}
    monkeypatch.setattr(model, "_invoke_decision", invoke)
    result = model.evaluate(joined)
    assert result["outcome"] == "potential-concern"
    assert set(result["evidenceIds"]) <= {row["id"] for row in joined["evaluation"]["observations"]}
    assert result["summary"].startswith("Application-rendered")
    assert len(calls) == 1 and joined == before
    assert model.agent_version is None


def test_decision_input_over_budget_never_calls_service(monkeypatch):
    model = assessor(monkeypatch)
    monkeypatch.setattr(model, "_invoke_decision", lambda payload: pytest.fail("No paid call permitted"))
    with pytest.raises(AssessmentUnavailable, match="budget"):
        model._decide({"source": "x" * 32_000})


def test_decision_policy_hash_is_required_before_activation(monkeypatch):
    model = assessor(monkeypatch)
    with pytest.raises(ValueError, match="policy hash"):
        DecisionAssessor(
            "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
            None, workspace=WORKSPACE, policy_sha256="0" * 64)


def test_decision_policy_cannot_be_published_as_a_foundry_prompt_agent(monkeypatch):
    from foundry_reconcile import reconcile

    model = assessor(monkeypatch)
    with pytest.raises(ValueError, match="never published"):
        reconcile("https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
                  model.manifest, "fixture", request=lambda *a, **k: pytest.fail("No publication permitted"))


@pytest.mark.parametrize("current_missing", [False, True])
def test_decision_reads_current_and_admitted_incident_process_windows_without_dismissing_security(monkeypatch, current_missing):
    from test_monitoring_foundry import sentinel_iq_assessment

    _, joined, reader, _, _, tool = sentinel_iq_assessment()
    model = assessor(monkeypatch)
    model.iq_reader = reader
    if current_missing:
        joined["evaluation"].update(evidenceStatus="unavailable", observations=[])
    packets = []
    monkeypatch.setattr(model, "_decide", lambda packet: packets.append(packet) or ("insufficient-evidence", "none"))
    result = model.evaluate(joined)
    assert len(packets) == 1 and len(packets[0]["iqReads"]) == 2
    assert packets[0]["iqReads"][1]["request"]["windowStart"] == tool.incident_window["windowStart"]
    assert packets[0]["iqReads"][1]["request"]["windowEnd"] == tool.incident_window["windowEnd"]
    assert packets[0]["sentinelEvidence"] == joined["sentinelEvidence"]
    assert "native security concern remains independently" in result["summary"]
    assert result["outcome"] == "insufficient-evidence" and result["evidenceIds"] == []
