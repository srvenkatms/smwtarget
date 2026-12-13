"""Synthetic smoke-helper contracts, not live deployment acceptance."""
import base64
import json
from types import SimpleNamespace
import zlib

import pytest

from target.agentic_smoke import MODELS, NOTICE, read_fixture, run_checks

ID = "a0000000-0000-4000-8000-000000000001"


def synthetic_fixture(monkeypatch):
    from copy import deepcopy
    from test_agentic_demo import runtime
    from test_monitoring_context import WORKSPACE
    rt, *_ = runtime(monkeypatch)
    value = {"fixtureOnly": True, "workspaceId": WORKSPACE, "versions": {}, "packets": {}}
    models = {
        "target-monitoring": rt.workflow.monitoring_assessor,
        "target-cyber-impact": rt.workflow.assessor,
        "target-operator-coach": rt.workflow.operator_coach.assessor,
        **{model_name: rt.workflow.agentic_agents.models[key] for key, model_name in {
            "responseCoordination": "target-response-coordinator",
            "exposureAssessment": "target-exposure-assessor"}.items()},
    }
    for name, model in models.items():
        value["versions"][name] = model.agent_version
        method = "evaluate_signal" if name == "target-monitoring" else "evaluate"
        original = getattr(model, method)
        def capture(*args, name=name, original=original):
            value["packets"][name] = deepcopy({"finding": args[0], "joined": args[1]}
                                              if name == "target-monitoring" else args[0])
            return original(*args)
        setattr(model, method, capture)
    rt.tick_once()
    assert set(value["packets"]) == set(MODELS)
    return value


def test_existing_agentic_fixture_prepares_all_real_assessors_without_network(monkeypatch):
    value = synthetic_fixture(monkeypatch)
    for name, factory in MODELS.items():
        model = factory("https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
                        None, agent_version=value["versions"][name], workspace=value["workspaceId"])
        packet = value["packets"][name]
        body = (model.prepare_signal(packet["finding"], packet["joined"]) if name == "target-monitoring"
                else model.prepare(packet))
        assert json.loads(body)["agent_reference"]["name"] == name


def fixture():
    return {"fixtureOnly": True, "workspaceId": ID,
            "versions": {name: "1" for name in MODELS},
            "packets": {name: {"finding": {}, "joined": {}} if name == "target-monitoring"
                       else {} for name in MODELS}}


def test_smoke_refuses_real_or_unbounded_input_before_any_model():
    value = fixture()
    value["fixtureOnly"] = False
    with pytest.raises(ValueError, match="synthetic"):
        read_fixture(base64.b64encode(zlib.compress(json.dumps(value).encode())).decode())
    with pytest.raises(ValueError, match="bound"):
        read_fixture(base64.b64encode(zlib.compress(b"x" * 512001)).decode())


def test_checks_label_every_request_and_record_no_case_or_email_acceptance(tmp_path):
    bodies = []
    def factory(*args, **kwargs):
        def invoke(payload):
            bodies.append(json.loads(payload))
            return {"id": "fixture-response"}
        model = SimpleNamespace(_invoke=invoke, prepare=lambda packet: None,
                                prepare_signal=lambda *args: None)
        def evaluate(*args):
            model._invoke(json.dumps({"input": [{"content": "{}"}]}).encode())
            return {"outcome": "fixture-only"}
        model.evaluate = model.evaluate_signal = evaluate
        return model
    result = run_checks(fixture(), "fixture", None, ID, directory=tmp_path,
                        models={name: factory for name in MODELS})
    assert len(bodies) == 5 and all(body["input"][0]["content"].startswith(NOTICE) for body in bodies)
    assert all(entry["status"] == "completed" for entry in result["results"].values())
    assert result["fixtureOnly"] and not result["liveUtilityAcceptance"]
    assert not result["caseWrites"] and not result["emailsSent"]
    with pytest.raises(ValueError, match="already attempted"):
        run_checks(fixture(), "fixture", None, ID, directory=tmp_path,
                   models={name: factory for name in MODELS})


def test_unknown_smoke_call_is_saved_and_not_retried(tmp_path):
    count = []
    def factory(*args, **kwargs):
        def invoke(payload):
            count.append(payload)
            raise RuntimeError("Fixture uncertain service response")
        model = SimpleNamespace(_invoke=invoke, prepare=lambda packet: None,
                                prepare_signal=lambda *args: None)
        def evaluate(*args):
            return model._invoke(json.dumps({"input": [{"content": "{}"}]}).encode())
        model.evaluate = model.evaluate_signal = evaluate
        return model
    factories = {name: factory for name in MODELS}
    with pytest.raises(RuntimeError):
        run_checks(fixture(), "fixture", None, ID, directory=tmp_path, models=factories)
    saved = json.loads((tmp_path / f"target-agentic-smoke-{ID}.json").read_text())
    assert saved["results"]["target-monitoring"]["status"] == "unknown" and len(count) == 1
    with pytest.raises(ValueError):
        run_checks(fixture(), "fixture", None, ID, directory=tmp_path, models=factories)
