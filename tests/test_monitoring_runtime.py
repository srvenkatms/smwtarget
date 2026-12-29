from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from target.evidence import UTILITY
from target.monitoring_email import RECIPIENT
from target.monitoring_runtime import MonitoringRuntime, RuntimeContext
from test_evidence import WORKSPACE

NOW = datetime(2026, 12, 8, 21, tzinfo=timezone.utc)


def configuration(**changes):
    return {"enabled": False, "configurationVersion": 0,
            "agentEndpoint": "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
            "agentVersion": "1", "emailEndpoint": "https://acs-swutgt-fixture.unitedstates.communication.azure.com",
            "senderAddress": "DoNotReply@fixture.azurecomm.net", "recipient": RECIPIENT, **changes}


def runtime(monkeypatch, **changes):
    calls = []
    raw = {"utilityId": UTILITY, "minutes": 15, "summary": "No current observations are available.",
           "visibility": {"status": "context-unavailable", "observedAt": NOW.isoformat(), "details": []},
           "signals": [], "notifications": []}
    workflow = SimpleNamespace(
        tick=lambda: calls.append("tick") or {"status": "completed"},
        deliver=lambda sender: calls.append("deliver"),
        poll=lambda sender: calls.append("poll"),
        signals=lambda utility, minutes: calls.append("read") or deepcopy(raw))
    monkeypatch.setattr("target.monitoring_runtime.MonitoringWorkflow", lambda *a, **k: workflow)
    instance = MonitoringRuntime(configuration(**changes), "https://cosmos-target-fixture.documents.azure.com",
                                 None, SimpleNamespace(workspace=WORKSPACE), clock=lambda: NOW)
    return instance, workflow, raw, calls


def test_unselected_or_paused_runtime_never_starts_from_a_signals_read(monkeypatch):
    instance, _, _, calls = runtime(monkeypatch)
    instance.start()
    body = instance.signals(UTILITY, 15)
    assert instance.thread is None and calls == []
    assert body["concerns"] == [] and body["visibility"]["status"] == "paused"
    assert "No automated evaluations or notifications" in body["visibility"]["summary"]
    with pytest.raises(RuntimeError, match="paused"):
        instance.tick_once()


def test_indexed_citation_mode_is_explicit_and_does_not_activate_a_paused_runtime(monkeypatch):
    instance, _, _, calls = runtime(monkeypatch, citationEncoding="observation-index-v1")
    assert instance.assessor.citation_encoding == "observation-index-v1"
    instance.start()
    assert instance.thread is None and not calls


def test_paused_sentinel_handoff_never_connects_or_activates_from_a_reader(monkeypatch):
    import socket

    monkeypatch.setattr(socket.socket, "connect",
                        lambda *_: pytest.fail("A paused event consumer must not connect"))
    instance, _, _, calls = runtime(
        monkeypatch, configurationVersion=3, scheduledEnabled=False,
        sentinelStorageAccount="sttgtyrdoxikwabeak")
    instance.start()
    assert instance.thread is None and instance.sentinel_source is not None
    instance.signals(UTILITY, 15)
    assert calls == ["read"]
    with pytest.raises(RuntimeError, match="paused"):
        instance.tick_once()


def test_sentinel_event_only_configuration_is_bound_to_existing_workflow(monkeypatch):
    arguments = []
    monkeypatch.setattr("target.monitoring_runtime.MonitoringWorkflow",
                        lambda *a, **k: arguments.append(k) or SimpleNamespace())
    instance = MonitoringRuntime(configuration(
        enabled=True, configurationVersion=3, scheduledEnabled=False,
        sentinelStorageAccount="sttgtyrdoxikwabeak"),
        "https://cosmos-target-fixture.documents.azure.com", None, SimpleNamespace(workspace=WORKSPACE))
    assert arguments[0]["sentinel_source"] is instance.sentinel_source
    assert arguments[0]["scheduled"] is False


def test_normalized_signals_keep_preliminary_status_citations_and_visibility_separate(monkeypatch):
    instance, _, raw, calls = runtime(monkeypatch, configurationVersion=1)
    reference = {"id": "fixture-reading", "assetId": "tank-01", "tag": "TankLevelPct",
                 "observedAt": NOW.isoformat(), "provenance": {
                     "workspaceId": WORKSPACE, "table": "TargetEvidence_CL",
                     "recordId": "00000000-0000-4000-8000-000000000001"}}
    raw["signals"] = [{"id": "concern-1", "utilityId": UTILITY, "kind": "potential-concern",
                       "incidentStatus": "not-confirmed", "severity": "medium", "summary": "Fixture trend needs review.",
                       "firstObservedAt": NOW.isoformat(), "lastObservedAt": NOW.isoformat(),
                       "notificationId": "notification-1", "notificationStatus": "submitted", "references": [reference]}]
    raw["notifications"] = [{"messageId": "notification-1", "serviceStatus": "Failed", "held": True}]
    body = instance.signals(UTILITY, 15)
    assert calls == ["read"] and body["concerns"][0]["evidence"] == [reference]
    assert body["concerns"][0]["notificationStatus"] == "submitted"
    assert "failure" in body["concerns"][0]["notificationSummary"]
    assert body["visibility"]["summary"].startswith("Monitoring paused; retained concerns only.")
    raw["signals"][0]["incidentStatus"] = "confirmed"
    with pytest.raises(ValueError, match="preliminary"):
        instance.signals(UTILITY, 15)


def test_tick_delivers_independently_but_a_disabled_policy_does_not_send(monkeypatch):
    instance, workflow, _, calls = runtime(
        monkeypatch, enabled=True, configurationVersion=1, notificationsEnabled=True)
    instance.tick_once()
    assert calls == ["tick", "deliver", "poll"]
    calls.clear()
    workflow.tick = lambda: {"status": "disabled"}
    instance.tick_once()
    assert calls == []


def test_worker_can_run_with_notifications_off_and_stop_blocks_more_ticks(monkeypatch):
    instance, _, _, calls = runtime(monkeypatch, enabled=True, configurationVersion=1)
    instance.tick_once()
    assert calls == ["tick"]
    instance.stop()
    with pytest.raises(RuntimeError, match="stopping"):
        instance.tick_once()
    assert calls == ["tick"]
    with pytest.raises(RuntimeError, match="new configured instance"):
        instance.start()


def test_stop_during_assessment_does_not_start_notification_delivery(monkeypatch):
    instance, workflow, _, calls = runtime(
        monkeypatch, enabled=True, configurationVersion=1, notificationsEnabled=True)
    def tick():
        calls.append("tick")
        instance.stopping.set()
        return {"status": "completed"}
    workflow.tick = tick
    instance.tick_once()
    assert calls == ["tick"]


def test_configured_poll_interval_does_not_replace_published_assessment_cadence(monkeypatch):
    instance, _, _, calls = runtime(monkeypatch, enabled=True, configurationVersion=1, pollSeconds=30)
    waits = []
    def wait(seconds):
        waits.append(seconds)
        instance.stopping.set()
    monkeypatch.setattr(instance.stopping, "wait", wait)
    instance._run()
    assert calls == ["tick"] and waits == [30]


def test_worker_start_and_stop_are_explicit_and_reader_never_ticks(monkeypatch):
    instance, workflow, _, calls = runtime(monkeypatch, enabled=True, configurationVersion=1)
    def once():
        calls.append("tick")
        instance.stopping.set()
        return {"status": "disabled"}
    workflow.tick = once
    instance.signals(UTILITY, 15)
    assert calls == ["read"] and instance.thread is None
    instance.start(); instance.thread.join(timeout=1); instance.stop()
    assert not instance.thread.is_alive() and calls == ["read", "tick"]


@pytest.mark.parametrize("changes", [
    {"enabled": True}, {"enabled": True, "configurationVersion": 1, "agentVersion": ""},
    {"recipient": "other@example.com"}, {"configurationVersion": True},
    {"pollSeconds": True}, {"pollSeconds": 4}, {"pollSeconds": 61},
    {"notificationsEnabled": True}, {"notificationsEnabled": "false"},
    {"unknownWorkerFlag": False},
    {"citationEncoding": True}, {"citationEncoding": "unrecognized"},
    {"scheduledEnabled": "false"}, {"scheduledEnabled": False},
    {"sentinelStorageAccount": "foreign"}, {"sentinelStorageAccount": ""},
    {"assessmentInterface": "microsoft-decision-v1", "agentVersion": "", "decisionPolicySha256": 42},
    {"assessmentInterface": "microsoft-decision-v1", "agentVersion": "", "decisionPolicySha256": "0" * 63},
])
def test_runtime_activation_cannot_infer_policy_or_expand_recipient(monkeypatch, changes):
    with pytest.raises(ValueError):
        runtime(monkeypatch, **changes)


def test_published_recipient_mismatch_blocks_active_context_not_silently_rerouted():
    policy = {"monitoring": {"enabled": True}, "notifications": {"recipients": ["other@example.com"]}}
    source = SimpleNamespace(workspace=WORKSPACE, read=lambda *a: {"configuration": {"configuration": policy}})
    scoped = RuntimeContext(source, RECIPIENT)
    with pytest.raises(RuntimeError, match="recipients"):
        scoped.read(UTILITY, 1)
    policy["notifications"]["recipients"] = [RECIPIENT]
    assert scoped.read(UTILITY, 1)["configuration"]["configuration"] == policy


def test_actual_paused_image_environment_constructs_without_network_or_worker(monkeypatch):
    import socket
    import sys
    import verify_evidence_image
    from target.evidence_api import from_environment

    commands = []
    monkeypatch.setattr(sys, "argv", ["verify", "--image", "fixture"])
    monkeypatch.setattr(verify_evidence_image.subprocess, "run", lambda command, **kwargs: commands.append(command))
    verify_evidence_image.main()
    for index, value in enumerate(commands[0]):
        if value == "--env":
            key, value = commands[0][index + 1].split("=", 1)
            monkeypatch.setenv(key, value)
    def forbidden(*args, **kwargs):
        raise AssertionError("Paused startup/read must not connect to any service")
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    runtime = from_environment().config["MONITORING_RUNTIME"]
    assert runtime.assessor.iq_reader is not None
    runtime.start()
    assert runtime.thread is None
    assert runtime.signals(UTILITY, 15)["visibility"]["status"] == "paused"


@pytest.mark.parametrize("binding", ["decision", "unbound", "absent"])
def test_published_monitoring_policy_reads_do_not_require_worker_activation_or_agent_binding(monkeypatch, binding):
    import socket
    import sys
    import verify_evidence_image
    from target.evidence_api import from_environment
    from target.configuration_cosmos import CosmosConfigurationStore
    from test_configuration_cosmos import Container
    from test_utility_configuration import configuration as utility_configuration, ACTOR, APPROVER

    commands = []
    monkeypatch.setattr(sys, "argv", ["verify", "--image", "fixture", "--decision"])
    monkeypatch.setattr(verify_evidence_image.subprocess, "run", lambda command, **kwargs: commands.append(command))
    verify_evidence_image.main()
    for index, value in enumerate(commands[0]):
        if value == "--env":
            key, value = commands[0][index + 1].split("=", 1)
            monkeypatch.setenv(key, value)
    monkeypatch.setattr("target.monitoring_decision.POLICY_PATH",
                        Path(__file__).resolve().parents[1] / "config" / "monitoring-agent.json")
    if binding != "decision":
        monkeypatch.delenv("EVIDENCE_MONITORING_FOLLOWUP", raising=False)
        if binding == "absent":
            monkeypatch.delenv("EVIDENCE_MONITORING_RUNTIME")
        else:
            configured = json.loads(os.environ["EVIDENCE_MONITORING_RUNTIME"])
            for key in ("assessmentInterface", "decisionPolicySha256"):
                configured.pop(key, None)
            configured["agentVersion"] = ""
            monkeypatch.setenv("EVIDENCE_MONITORING_RUNTIME", json.dumps(configured))
    monkeypatch.setattr(socket.socket, "connect", lambda *_: pytest.fail("Paused Decision startup cannot connect"))
    container = Container()
    published = CosmosConfigurationStore(container, [UTILITY], publication_enabled=True, monitoring_supported=True)
    policy = utility_configuration(UTILITY)
    policy["monitoring"]["enabled"] = True
    published.change(UTILITY, ACTOR, "create", 0, policy)
    published.change(UTILITY, APPROVER, "approve", 1)
    published.change(UTILITY, ACTOR, "publish", 2)
    monkeypatch.setattr("target.configuration_cosmos.PrivateConfigurationContainer", lambda *a, **k: container)
    app = from_environment()
    assert app.config["MONITORING_CONTEXT_PROVIDER"].configurations.read_published(
        UTILITY, 1)["configuration"] == policy
    instance = app.config["MONITORING_RUNTIME"]
    if binding == "absent":
        assert instance is None
        return
    instance.start()
    assert not instance.enabled and instance.thread is None
    if binding == "unbound":
        assert instance.assessor is None
    else:
        assert instance.assessor.agent_version is None
        assert instance.assessor.model_deployment == "target-monitoring-decision-1-1"


def test_event_enabled_app_can_start_but_manual_followup_keeps_its_pause_gate(monkeypatch):
    import socket
    import sys
    import verify_evidence_image
    from target.evidence_api import from_environment
    from target.monitoring_followup import CASE_ID

    commands = []
    monkeypatch.setattr(sys, "argv", ["verify", "--image", "fixture"])
    monkeypatch.setattr(verify_evidence_image.subprocess, "run", lambda command, **kwargs: commands.append(command))
    verify_evidence_image.main()
    for index, value in enumerate(commands[0]):
        if value == "--env":
            key, value = commands[0][index + 1].split("=", 1)
            monkeypatch.setenv(key, value)
    configured = json.loads(os.environ["EVIDENCE_MONITORING_RUNTIME"])
    configured.update(enabled=True, configurationVersion=3, scheduledEnabled=False,
                      sentinelStorageAccount="sttgtyrdoxikwabeak")
    followup = {key: configured[key] for key in ("agentEndpoint", "emailEndpoint", "senderAddress", "recipient")}
    followup.update(enabled=True, configurationVersion=3, caseId=CASE_ID,
                    historicalAgentVersion="1", coachAgentVersion="3",
                    coordinatorAgentVersion="2", exposureAgentVersion="2")
    monkeypatch.setenv("EVIDENCE_MONITORING_RUNTIME", json.dumps(configured))
    monkeypatch.setenv("EVIDENCE_MONITORING_FOLLOWUP", json.dumps(followup))
    monkeypatch.setattr(socket.socket, "connect", lambda *_: pytest.fail("Construction cannot call services"))
    app = from_environment()
    assert app.config["MONITORING_RUNTIME"].enabled
    assert app.config["MONITORING_FOLLOWUP"].paused() is False
    with pytest.raises(RuntimeError, match="paused"):
        app.config["MONITORING_FOLLOWUP"]._paused()


def test_checked_in_worker_configuration_is_paused_and_constructs_without_network(monkeypatch):
    import socket

    def forbidden(*args, **kwargs):
        raise AssertionError("Example configuration must not access any service")
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    settings = json.loads((Path(__file__).resolve().parents[1]
                           / "config" / "monitoring-worker.example.json").read_text())
    instance = MonitoringRuntime(settings, "https://cosmos-target-fixture.documents.azure.com",
                                 None, SimpleNamespace(workspace=WORKSPACE), clock=lambda: NOW)
    instance.start()
    assert instance.signals(UTILITY, 15)["worker"] == {
        "enabled": False, "configurationVersion": 0, "running": False, "stopping": False,
        "pollSeconds": 15, "notificationsEnabled": False}
