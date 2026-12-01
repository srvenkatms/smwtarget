import copy
import hashlib
import io
import json
from pathlib import Path
from urllib.parse import parse_qs

import pytest

import hmi_update
import hmi_update_guest as guest
from target_profile import bindings, check


OLD = "owned.azurecr.io/target-runtime@sha256:" + "1" * 64
NEW = "owned.azurecr.io/target-runtime@sha256:" + "2" * 64
SOURCE = b"reviewed-fixture-helper"


class DockerFixture:
    def __init__(self):
        conf = {"Image": OLD, "User": "0:0", "Entrypoint": ["/usr/bin/setpriv"],
                "Cmd": ["--reuid=10001", "--regid=10001", "--clear-groups",
                        "--bounding-set=-all,+net_bind_service", "--inh-caps=-all,+net_bind_service",
                        "--ambient-caps=-all,+net_bind_service", "python", "-m", "target.hmi_server"],
                "Env": ["FIXTURE_ONLY=not-a-secret"]}
        host = {"NetworkMode": "host", "ReadonlyRootfs": True, "Privileged": False, "AutoRemove": False,
                "CapDrop": ["ALL"], "CapAdd": ["NET_BIND_SERVICE", "SETUID", "SETGID", "SETPCAP"],
                "SecurityOpt": ["no-new-privileges"],
                "Binds": ["/var/lib/target:/data", "/opt/target/secrets:/secrets:ro"]}
        self.containers = {
            "original": {"Id": "original", "Name": "/target-hmi", "Config": conf,
                         "HostConfig": host, "State": {"Running": True}},
            "audit": {"Id": "audit", "Name": "/target-audit", "Config": {"Image": OLD},
                      "HostConfig": {}, "State": {"Running": True}},
        }
        self.calls = []
        self.created = 0
        self.lose_create_response = False

    def maybe_inspect(self, name):
        for item in self.containers.values():
            if item["Id"] == name or item["Name"] == "/" + name:
                return copy.deepcopy(item)
        return None

    def inspect(self, name):
        value = self.maybe_inspect(name)
        if value is None:
            raise RuntimeError("Fixture container absent")
        return value

    def call(self, method, path, body=None):
        self.calls.append((method, path))
        if path.startswith("images/"):
            return {"RepoDigests": [OLD, NEW]}
        route, _, query = path.partition("?")
        params = parse_qs(query)
        if route == "containers/create":
            self.created += 1
            identifier = "candidate-" + str(self.created)
            data = copy.deepcopy(body)
            host = data.pop("HostConfig")
            self.containers[identifier] = {"Id": identifier, "Name": "/" + params["name"][0],
                "Config": data, "HostConfig": host, "State": {"Running": False}}
            if self.lose_create_response:
                self.lose_create_response = False
                raise RuntimeError("Fixture lost create response")
            return {"Id": identifier}
        _, identifier, *action = route.split("/")
        item = self.containers[identifier]
        if method == "DELETE":
            del self.containers[identifier]
        elif action == ["stop"]:
            item["State"]["Running"] = False
        elif action == ["start"]:
            item["State"]["Running"] = True
        elif action == ["rename"]:
            item["Name"] = "/" + params["name"][0]
        else:
            raise AssertionError("Unexpected fixture operation")


@pytest.fixture
def rollout(tmp_path, monkeypatch):
    root = tmp_path / "target"
    root.mkdir()
    (root / "secrets").mkdir()
    config = {"role": "hmi", "registry": "owned.azurecr.io", "runtimeImage": OLD}
    for name, content in (("config.json", json.dumps(config)), ("runtime.env", "FIXTURE_ONLY=true"),
                          ("bootstrap.py", "original fixture bootstrap"), ("secrets/ca.pem", "fixture public CA")):
        (root / name).write_text(content)
    for name, path in (("ROOT", root), ("STATE", root / "state.json"), ("HELPER", root / "helper.py"),
                       ("HOOK", tmp_path / "systemd" / "hook.conf"), ("UNIT", tmp_path / "systemd" / "unit.service"),
                       ("FAILED", root / "failed")):
        monkeypatch.setattr(guest, name, path)
    spec = {"expectedConfig": config, "previousImage": OLD, "targetImage": NEW,
            "targetScope": bindings(check()),
            "vmId": "bef6a8b6-0ad5-4a8f-bb07-b4e2cd633105",
            "vmResourceId": "/subscriptions/cdc3a3af-3639-47eb-89d6-31497f8b169f/resourceGroups/"
                            "rg-swutgt-u001-site/providers/Microsoft.Compute/virtualMachines/vm-tgt-hmi",
            "sourceSha": "a" * 40, "runReference": "12345-1", "registryDataEndpoints": [],
            "helperSha256": hashlib.sha256(SOURCE).hexdigest(), "templateSha256": "b" * 64}
    metadata = {"vmId": spec["vmId"], "resourceId": spec["vmResourceId"]}
    class Metadata:
        def open(self, *args, **kwargs):
            return io.StringIO(json.dumps(metadata))
    monkeypatch.setattr(guest, "build_opener", lambda *args: Metadata())
    engine = DockerFixture()
    monkeypatch.setattr(guest, "pull", lambda spec: None)
    monkeypatch.setattr(guest, "command", lambda *args, **kwargs: "")
    monkeypatch.setattr(guest, "audit_watermark", lambda: (1, 42))
    def probe(image, template_digest=None):
        assert engine.inspect("target-hmi")["Config"]["Image"] == image
        assert engine.inspect("target-hmi")["State"]["Running"] is True
    monkeypatch.setattr(guest, "probe", probe)
    return spec, engine, metadata


def test_update_preserves_all_settings_and_audit_and_records_verified_boot_state(rollout):
    spec, engine, _ = rollout
    original = engine.inspect("target-hmi")
    audit = engine.inspect("target-audit")
    settings = guest.settings()
    result = guest.replace(spec, SOURCE, engine)
    assert result["status"] == "Succeeded" and result["humanControlVerified"] is False
    assert engine.inspect("target-hmi")["Config"] == {**original["Config"], "Image": NEW}
    assert engine.inspect("target-hmi")["HostConfig"] == original["HostConfig"]
    assert engine.inspect("target-audit") == audit
    assert guest.settings() == settings
    assert guest.active_image(spec["expectedConfig"], SOURCE) == NEW
    assert "Restart=no" in guest.UNIT.read_text()
    assert "[Service]" not in guest.HOOK.read_text()  # A failed UI unit cannot restart the shared bootstrap.
    assert all("audit/" not in path for method, path in engine.calls if method != "GET")


def test_guest_rejects_scope_rebinding_before_docker_mutation(rollout):
    spec, engine, _ = rollout
    spec["targetScope"]["subscriptionId"] = "22222222-2222-4222-8222-222222222222"
    with pytest.raises(ValueError, match="reviewed source"):
        guest.checked_spec(spec, spec["expectedConfig"])
    assert engine.calls == []


def test_original_service_inspection_returns_no_environment_and_never_mutates(rollout):
    spec, engine, _ = rollout
    before = copy.deepcopy(engine.containers)
    result = guest.inspect_original(spec, SOURCE, engine)
    assert result["readOnly"] is True
    assert result["observed"]["target-hmi"]["config"]["Image"] == OLD
    assert "Env" not in json.dumps(result) and "FIXTURE_ONLY" not in json.dumps(result)
    assert engine.containers == before and not guest.STATE.exists()
    assert all(method == "GET" for method, path in engine.calls)


def test_docker_canonical_capability_names_are_accepted_and_preserved_exactly(rollout):
    spec, engine, _ = rollout
    caps = ["CAP_NET_BIND_SERVICE", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID"]
    engine.containers["original"]["HostConfig"]["CapAdd"] = caps
    report = guest.replace(spec, SOURCE, engine)
    assert report["status"] == "Succeeded"
    assert engine.inspect("target-hmi")["HostConfig"]["CapAdd"] == caps


@pytest.mark.parametrize("caps", [
    ["CAP_NET_BIND_SERVICE", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_ADMIN"],
    ["CAP_NET_BIND_SERVICE", "CAP_SETGID", "CAP_SETPCAP"],
    ["CAP_CAP_NET_BIND_SERVICE", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID"],
    ["net_bind_service", "setgid", "setpcap", "setuid"], None, [42],
])
def test_non_equivalent_capabilities_are_rejected_before_container_mutation(rollout, caps):
    spec, engine, _ = rollout
    engine.containers["original"]["HostConfig"]["CapAdd"] = caps
    with pytest.raises(ValueError, match="confinement differs"):
        guest.replace(spec, SOURCE, engine)
    assert all(method == "GET" for method, path in engine.calls)


@pytest.mark.parametrize("change", ["generation", "role", "image", "confinement", "helper"])
def test_drift_is_rejected_before_any_service_replacement(rollout, monkeypatch, change):
    spec, engine, metadata = rollout
    if change == "generation":
        metadata["vmId"] = "another-generation"
    elif change == "role":
        spec["expectedConfig"] = {**spec["expectedConfig"], "role": "gateway"}
    elif change == "image":
        engine.containers["original"]["Config"]["Image"] = NEW
    elif change == "confinement":
        engine.containers["original"]["HostConfig"]["Privileged"] = True
    else:
        spec["helperSha256"] = "c" * 64
    with pytest.raises(ValueError):
        guest.replace(spec, SOURCE, engine)
    assert not any(method != "GET" for method, path in engine.calls)
    assert engine.inspect("target-hmi")["State"]["Running"] is True


def test_failed_new_page_restores_previous_pinned_container_without_audit_interruption(rollout, monkeypatch):
    spec, engine, _ = rollout
    original, audit = engine.inspect("target-hmi"), engine.inspect("target-audit")
    def probe(image, template_digest=None):
        if image == NEW:
            raise RuntimeError("Fixture bad HTTPS page")
        assert engine.inspect("target-hmi")["Config"]["Image"] == OLD
    monkeypatch.setattr(guest, "probe", probe)
    with pytest.raises(RuntimeError, match="restored and HTTPS verified"):
        guest.replace(spec, SOURCE, engine)
    assert engine.inspect("target-hmi") == original
    assert engine.inspect("target-audit") == audit
    assert not guest.STATE.exists() and not guest.HOOK.exists()
    assert len(engine.containers) == 2


def test_uncertain_create_response_cleans_only_own_candidate_and_leaves_original_running(rollout):
    spec, engine, _ = rollout
    engine.lose_create_response = True
    with pytest.raises(RuntimeError, match="not replaced"):
        guest.replace(spec, SOURCE, engine)
    assert engine.inspect("target-hmi")["Id"] == "original"
    assert engine.inspect("target-hmi")["State"]["Running"] is True
    assert len(engine.containers) == 2


def test_failed_rollback_is_never_reported_as_verified(rollout, monkeypatch, capsys):
    spec, engine, _ = rollout
    attempted = False
    def probe(image, template_digest=None):
        nonlocal attempted
        if image == NEW:
            attempted = True
        if attempted:
            raise RuntimeError("Fixture unavailable")
    monkeypatch.setattr(guest, "probe", probe)
    with pytest.raises(RuntimeError, match="Fixture unavailable"):
        guest.replace(spec, SOURCE, engine)
    assert '"rollbackVerified": true' not in capsys.readouterr().out


def test_changed_audit_process_is_not_reported_as_preserved(rollout, monkeypatch, capsys):
    spec, engine, _ = rollout
    def probe(image, template_digest=None):
        if image == NEW:
            engine.containers["audit"]["RestartCount"] = 1
    monkeypatch.setattr(guest, "probe", probe)
    with pytest.raises(RuntimeError, match="rollback did not preserve"):
        guest.replace(spec, SOURCE, engine)
    assert '"rollbackVerified": true' not in capsys.readouterr().out
    assert not any(method != "GET" and "containers/audit" in path for method, path in engine.calls)


def test_uncertain_candidate_with_foreign_settings_is_never_deleted(rollout, monkeypatch):
    spec, engine, _ = rollout
    original_call = engine.call
    def call(method, path, body=None):
        result = original_call(method, path, body)
        if path.startswith("containers/create"):
            engine.containers[result["Id"]]["Config"]["Env"].append("FOREIGN_FIXTURE=true")
            raise RuntimeError("Fixture uncertain response and foreign candidate")
        return result
    monkeypatch.setattr(engine, "call", call)
    with pytest.raises(RuntimeError, match="ownership cannot be verified"):
        guest.replace(spec, SOURCE, engine)
    assert engine.inspect("target-hmi")["State"]["Running"] is True
    assert not any(method == "DELETE" for method, path in engine.calls)


def test_transient_audit_database_failure_attempts_and_verifies_pinned_rollback(rollout, monkeypatch):
    import sqlite3
    spec, engine, _ = rollout
    calls = 0
    def watermark():
        nonlocal calls
        calls += 1
        if calls == 2:
            raise sqlite3.OperationalError("Fixture transient database lock")
        return 1, 42
    monkeypatch.setattr(guest, "audit_watermark", watermark)
    with pytest.raises(RuntimeError, match="restored and HTTPS verified"):
        guest.replace(spec, SOURCE, engine)
    assert engine.inspect("target-hmi")["Config"]["Image"] == OLD
    assert len(engine.containers) == 2


def test_boot_failure_is_recorded_and_not_automatically_retried(rollout, monkeypatch):
    spec, engine, _ = rollout
    guest.replace(spec, SOURCE, engine)
    # Emulate the original bootstrap on a later boot, not an actual restart.
    engine.containers.clear()
    engine.containers.update(DockerFixture().containers)
    def probe(image, template_digest=None):
        if image == NEW:
            raise RuntimeError("Fixture boot UI failure")
    monkeypatch.setattr(guest, "probe", probe)
    with pytest.raises(RuntimeError, match="restored"):
        guest.replace(spec, SOURCE, engine)
    assert guest.FAILED.exists()
    before = len(engine.calls)
    with pytest.raises(ValueError, match="prior HMI update failed"):
        guest.replace(spec, SOURCE, engine)
    assert len(engine.calls) == before
    with pytest.raises(RuntimeError, match="not graphical UI acceptance"):
        guest.active_image(spec["expectedConfig"], SOURCE)


def test_idempotent_readback_does_not_recreate_a_verified_current_hmi(rollout):
    spec, engine, _ = rollout
    guest.replace(spec, SOURCE, engine)
    before = len(engine.calls)
    report = guest.replace(spec, SOURCE, engine)
    assert report["changed"] is False and report["bootHookInstalled"] is True
    assert not any(method != "GET" for method, path in engine.calls[before:])


@pytest.mark.parametrize("approval,foundation", [("", "22222-1"), ("generic approval", "22222-1"),
                                              ("REPLACE vm-tgt-hmi WEB UI " + "b" * 40, "22222-1"),
                                              ("REPLACE vm-tgt-hmi WEB UI " + "a" * 40, "")])
def test_missing_or_cross_source_rollout_approval_fails_before_paid_work(monkeypatch, approval, foundation):
    monkeypatch.setattr(hmi_update.environment, "authorize_github", lambda: None)
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", "a" * 40)
    monkeypatch.setenv("TARGET_HMI_UPDATE_APPROVAL", approval)
    monkeypatch.setenv("TARGET_FINALIZE_PROVISION_REFERENCE", "11111-1")
    monkeypatch.setenv("TARGET_RESUME_FOUNDATION_REFERENCE", foundation)
    with pytest.raises(ValueError, match="approval|references"):
        hmi_update.approval()


def test_rollout_workflow_uses_only_bounded_update_step_and_independent_cleanup():
    import re
    root = Path(__file__).resolve().parents[1]
    text = (root / ".github" / "workflows" / "environment.yml").read_text()
    bootstrap, private = text.split("\n  bootstrap:", 1)[1].split("\n  provision:", 1)
    bounded = re.search(r"if: inputs.operation == 'update-hmi'.*?run: \|\n(.*?)\n      - ",
                        private, re.DOTALL).group(1)
    assert "scripts/hmi_update.py" in bounded
    assert all(term not in bounded for term in ("environment.py provision", "environment.py finalize",
                                                "publish_context.py", "initialize_search.py"))
    cleanup = text.split("\n  cleanup:", 1)[1]
    condition = next(line for line in cleanup.splitlines() if line.strip().startswith("if:"))
    assert "update-hmi" in condition and "always()" in condition
    assert bootstrap.index("scripts/hmi_update.py --check") < bootstrap.index("scripts/runner.py create")


@pytest.fixture
def host_update(tmp_path, monkeypatch):
    import images
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".local").mkdir()
    config = {"role": "hmi", "registry": "owned.azurecr.io", "runtimeImage": OLD}
    before = {"vms": {"vm-tgt-hmi": {"vmId": "original-vm-fixture", "id": "original-resource-fixture",
                                   "identity": {"principalId": "original-principal-fixture"}}}, "network": {}}
    monkeypatch.setattr(hmi_update, "approval", lambda: "a" * 40)
    monkeypatch.setattr(hmi_update.environment, "github_inputs", lambda *args: None)
    monkeypatch.setattr(hmi_update.lifecycle, "load_manifest", lambda *args: {})
    monkeypatch.setattr(hmi_update, "checked_site", lambda *args: {**config, "location": "westus3"})
    monkeypatch.setattr(hmi_update, "original_config", lambda: config)
    monkeypatch.setattr(hmi_update, "snapshot", lambda: copy.deepcopy(before))
    monkeypatch.setattr(hmi_update.hmi_command_history, "reserve", lambda *args: {"releasedSlots": 0})
    monkeypatch.setattr(hmi_update.runner, "archive_hash", lambda *args: None)
    monkeypatch.setattr(hmi_update.runner, "reference", lambda: "12345-1")
    monkeypatch.setattr(hmi_update.lifecycle, "run", lambda *args, **kwargs: "")
    monkeypatch.setattr(hmi_update.lifecycle, "outputs", lambda: {"foundation": {"registryDataEndpoints": []}})
    monkeypatch.setattr(hmi_update, "test_image", lambda: {"templates/hmi.html": "b" * 64})
    monkeypatch.setattr(images, "publish_hmi_runtime", lambda *args: NEW)
    monkeypatch.setattr(hmi_update.runner, "deploy_template", lambda *args, **kwargs: None)
    report = {"status": "Succeeded", "previousImage": OLD, "targetImage": NEW, "verifiedHttps": True,
              "settingsPreserved": True, "auditContainerPreserved": True, "bootHookInstalled": True,
              "rollbackImageRetained": True}
    monkeypatch.setattr(hmi_update, "guest_readback",
                        lambda *args: ({"executionState": "Succeeded", "exitCode": 0}, report))
    return before, report


def test_host_scope_drift_persists_failure_not_success(host_update, monkeypatch):
    before, _ = host_update
    states = iter([before, {**before, "network": {"foreign-change": True}}])
    monkeypatch.setattr(hmi_update, "snapshot", lambda: next(states))
    with pytest.raises(RuntimeError, match="generation/identity or network changed"):
        hmi_update.update(Path("manifest.json"), Path("image.tar"), "a" * 64)
    receipt = json.loads(Path(".local/hmi-update-receipt.json").read_text())
    assert receipt["status"] == "Failed" and receipt["originalVmsAndNetworkUnchanged"] is False


@pytest.mark.parametrize("matched", [True, False])
def test_host_failed_command_accepts_only_exact_pinned_verified_rollback(host_update, monkeypatch, matched):
    def deploy(*args, **kwargs):
        raise RuntimeError("Fixture ARM command failure")
    monkeypatch.setattr(hmi_update.runner, "deploy_template", deploy)
    report = {"status": "Failed", "previousImage": OLD if matched else NEW, "targetImage": NEW,
              "rollbackVerified": True}
    monkeypatch.setattr(hmi_update, "guest_readback",
                        lambda *args: ({"executionState": "Failed", "exitCode": 1}, report))
    with pytest.raises(RuntimeError, match="Fixture ARM"):
        hmi_update.update(Path("manifest.json"), Path("image.tar"), "a" * 64)
    receipt = json.loads(Path(".local/hmi-update-receipt.json").read_text())
    assert receipt["status"] == "Failed"
    assert receipt["rollbackAcceptance"] == ("Previous pinned service restored and HTTPS verified"
                                              if matched else "Unverified")
