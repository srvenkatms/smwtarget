from copy import deepcopy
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


@pytest.mark.parametrize("damage", ["unreviewed", "stale", "partial", "maintenance"])
def test_visibility_or_maintenance_gap_never_calls_model_or_claims_healthy(damage):
    model, joined, _, _ = assessment()
    if damage == "unreviewed":
        joined = sources(reviewed=False)[0].read(UTILITY, 1)
    elif damage == "stale":
        joined["evaluation"]["observations"][0]["quality"] = "uncertain"
    elif damage == "partial":
        joined["evaluation"]["evidenceStatus"] = "partial"
    else:
        from target.utility_config import configuration_digest
        joined["configuration"]["configuration"]["monitoring"]["maintenanceNote"] = "Planned fixture maintenance"
        joined["evaluation"]["configurationSha256"] = configuration_digest(joined["configuration"]["configuration"])
    model._invoke = lambda raw: pytest.fail("No model call for an unadmitted assessment")
    assert model.evaluate(joined)["outcome"] == "insufficient-evidence"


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


@pytest.mark.parametrize("name", ["target-monitoring", "target-cyber-impact"])
def test_declarative_reconcile_reuses_exact_immutable_version_and_refuses_unmanaged_agent(name):
    from foundry_reconcile import reconcile
    from pathlib import Path
    filename = "monitoring-agent.json" if name == "target-monitoring" else "cyber-impact-agent.json"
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
