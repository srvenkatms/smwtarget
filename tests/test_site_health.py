import json
import sqlite3
from types import SimpleNamespace

import pytest

import lifecycle
import runner
import site_activation
import site_health


@pytest.fixture
def plant_host(monkeypatch):
    config = {"role": "plant", "runtimeImage": "runtime@sha256:pinned", "openplcImage": "openplc@sha256:pinned"}
    states = {name: {"image": config["openplcImage"] if name == "target-openplc" else config["runtimeImage"],
                     "state": {"Running": True, "Restarting": False, "Health": {"Status": "healthy"}}}
              for name in site_health.CONTAINERS["plant"]}
    services = dict.fromkeys(("target-bootstrap", "docker", "rsyslog", "azuremonitoragent"), "active")
    def command(*args):
        if args[:2] == ("systemctl", "show"):
            return services[args[-1]]
        if args[:2] == ("docker", "ps"):
            return "\n".join(states)
        if args[:2] == ("docker", "inspect"):
            return json.dumps(states[args[-1]])
        if args[:2] == ("docker", "exec"):
            if args[-1] == site_health.LISTENER_PROBE:
                return '{"uid":10001,"gid":10001,"onlyCapability":"NET_BIND_SERVICE","noNewPrivileges":true}'
            return '{"TankLevelPct": 50.0, "PumpState": 1.0}'
        if args[0] == "journalctl":
            return ""
        pytest.fail(f"Unexpected health probe: {args}")
    monkeypatch.setattr(site_health, "command", command)
    monkeypatch.setattr(site_health, "container_diagnostics", lambda name, state: {"state": state})
    return config, states, services


def test_health_requires_pinned_running_containers_and_actual_read_only_modbus(plant_host):
    report = site_health.guest_health(plant_host[0])
    assert report["healthy"] is True
    assert report["readOnlyModbus"]["TankLevelPct"] == 50.0
    assert set(report["containers"]) == set(site_health.CONTAINERS["plant"])


@pytest.mark.parametrize("mutation", ["wrong-image", "stopped", "restarting", "unhealthy-openplc", "extra-container"])
def test_running_vm_does_not_imply_healthy_software(plant_host, mutation):
    config, states, _ = plant_host
    if mutation == "wrong-image":
        states["target-plant"]["image"] = "unreviewed:latest"
    elif mutation == "stopped":
        states["target-boundary"]["state"]["Running"] = False
    elif mutation == "restarting":
        states["target-plant"]["state"]["Restarting"] = True
    elif mutation == "unhealthy-openplc":
        states["target-openplc"]["state"]["Health"]["Status"] = "unhealthy"
    else:
        states["target-unexpected"] = {}
    with pytest.raises(RuntimeError, match="healthy|differ"):
        site_health.guest_health(config)


def test_missing_services_are_named_without_dropping_the_health_requirement(plant_host):
    config, _, services = plant_host
    services["target-bootstrap"] = "inactive"
    services["azuremonitoragent"] = "failed"
    with pytest.raises(RuntimeError, match="not active") as error:
        site_health.guest_health(config)
    assert '"target-bootstrap": "inactive"' in str(error.value)
    assert '"azuremonitoragent": "failed"' in str(error.value)


def test_stalled_bootstrap_diagnostic_never_emits_raw_journal_or_credentials(monkeypatch, tmp_path):
    journal = ('sensitive-test-token must never be returned\n'
               '  File "/opt/target/bootstrap.py", line 72, in main\n'
               '  File "/opt/target/bootstrap.py", line 33, in run\n'
               'RuntimeError: docker exited 1\n'
               'urllib.error.HTTPError: HTTP Error 403: Forbidden sensitive-test-token\n'
               'ERROR:root:docker failed: denied sensitive-test-token\n')
    monkeypatch.setattr(site_health, "ROOT", tmp_path)
    monkeypatch.setattr(site_health, "command", lambda *args: journal if args[0] == "journalctl"
                        else "SubState=auto-restart\nMainPID=0\nNRestarts=2")
    result = site_health.bootstrap_diagnostics()
    assert result["service"]["NRestarts"] == "2"
    assert result["httpErrorCodes"] == ["403"] and result["dockerExitCodes"] == ["1"]
    assert result["recentCodeLocations"] == [{"line": 72, "function": "main"}, {"line": 33, "function": "run"}]
    assert result["errorCategories"] == ["denied"]
    assert "sensitive-test-token" not in json.dumps(result)


def test_container_diagnostic_classifies_stderr_without_emitting_runtime_secrets(monkeypatch):
    def run(args, **kwargs):
        assert args == ["docker", "logs", "--tail", "40", "target-hmi"]
        return SimpleNamespace(returncode=0, stdout="sensitive-test-token",
                               stderr="PermissionError: [Errno 13] Permission denied sensitive-test-token\n")
    monkeypatch.setattr(site_health.subprocess, "run", run)
    monkeypatch.setattr(site_health, "command", lambda *args: "1024")
    report = site_health.container_diagnostics("target-hmi", {"Running": False, "ExitCode": 1})
    assert report["failureTypes"] == ["PermissionError"] and report["errnoCodes"] == ["13"]
    assert report["errorCategories"] == ["permission denied"]
    assert report["unprivilegedPortStart"] == "1024" and report["state"]["ExitCode"] == 1
    assert "sensitive-test-token" not in json.dumps(report)


def test_edge_reports_backlog_without_claiming_cloud_ingestion(tmp_path, monkeypatch):
    monkeypatch.setattr(site_health, "DATA", tmp_path)
    with sqlite3.connect(tmp_path / "outbox.db") as database:
        database.execute("CREATE TABLE events (id TEXT)")
        database.executemany("INSERT INTO events VALUES (?)", [("one",), ("two",)])
    config = {"role": "gateway", "runtimeImage": "runtime@sha256:pinned"}
    def command(*args):
        if args[:2] == ("systemctl", "show"):
            return "active"
        if args[:2] == ("docker", "ps"):
            return "\n".join(site_health.CONTAINERS["gateway"])
        if args[:2] == ("docker", "inspect"):
            return json.dumps({"image": config["runtimeImage"], "state": {"Running": True, "Restarting": False}})
        return ""
    monkeypatch.setattr(site_health, "command", command)
    report = site_health.guest_health(config)
    assert report["pendingOutbox"] == 2
    assert report["ingestionAcceptance"] == "Requires independent cloud record verification"


@pytest.mark.parametrize("guest_result", ["healthy", "failed", "wrong-role", "unhealthy"])
def test_inspection_uses_only_owned_vm_checks_and_declarative_read_only_guest_commands(monkeypatch, guest_result):
    monkeypatch.setattr(lifecycle, "gates", lambda value: value)
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(runner, "reference", lambda: "999-1")
    checked = []
    monkeypatch.setattr(site_activation, "intended_vm", lambda manifest, role: checked.append(role))
    deployed = []
    def deploy(template, name, values, *, resource_group):
        assert template == "site-command.bicep" and values["operation"] == "inspect"
        assert resource_group == lifecycle.GROUPS[0] != runner.GROUP
        assert checked[-1] in name and "secretUri" not in values
        deployed.append(values)
    monkeypatch.setattr(runner, "deploy_template", deploy)
    def az(*args):
        assert args[:3] == ("vm", "run-command", "show")
        role = checked[-1]
        return {"instanceView": {"executionState": "Failed" if guest_result == "failed" else "Succeeded", "exitCode": 0,
                                "output": json.dumps({"role": "unexpected" if guest_result == "wrong-role"
                                                             else "gateway" if role == "edge" else role,
                                                      "healthy": guest_result != "unhealthy"})}}
    monkeypatch.setattr(lifecycle, "az", az)
    if guest_result == "healthy":
        assert set(site_health.inspect_site({"location": "westus3"})) == {"plant", "hmi", "edge"}
        assert len(deployed) == 3
    else:
        with pytest.raises((RuntimeError, ValueError), match="health"):
            site_health.inspect_site({"location": "westus3"})


def test_guest_deployment_cannot_target_an_unmanaged_resource_group():
    with pytest.raises(ValueError, match="managed resource group"):
        runner.deploy_template("site-command.bicep", "inspect", {}, resource_group="unowned")
