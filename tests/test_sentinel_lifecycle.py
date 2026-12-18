from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
import urllib.error

import pytest

import sentinel_lifecycle as lifecycle


def test_monitoring_queue_permissions_require_current_owned_portal_identity():
    principal = "b08e1273-e0e4-43e8-9c5a-d6b8f0708ffb"
    app = {"tags": {"managedBy": "smwtarget"}, "identity": {"principalId": principal}}
    azure = SimpleNamespace(get=lambda *_: deepcopy(app))
    value = {"settings": {"evidencePrincipalId": principal}}
    assert lifecycle.monitoring_principal(azure, value) == principal
    app["identity"]["principalId"] = "00000000-0000-4000-8000-000000000001"
    with pytest.raises(ValueError, match="Re-prepare"):
        lifecycle.monitoring_principal(azure, value)

def test_native_callback_allowlist_collapses_only_exact_published_services():
    class Azure:
        def get(self, identifier, version):
            assert identifier.startswith(lifecycle.SUB + "/providers/Microsoft.Network/")
            return {"cloud": "Public", "changeNumber": "123", "values": [
                {"name": name, "properties": {"addressPrefixes": ranges}} for name, ranges in (
                    ("AzureSentinel", ["40.1.0.0/25", "40.1.0.128/25"]),
                    ("AzureConnectors.WestUS3", ["40.1.0.0/24", "2603:1000::/48"]),
                    ("AzureConnectors", ["20.0.0.0/8"]),
                    ("AzureCloud", ["20.0.0.0/8"]))]}
    result = lifecycle.native_callers(Azure())
    assert result["callerCidrs"] == ["40.1.0.0/24", "2603:1000::/48"]
    assert result["serviceTags"] == ["AzureConnectors.WestUS3", "AzureSentinel"]


@pytest.mark.parametrize("ranges", [[], ["0.0.0.0/0"], ["10.0.0.0/8"]])
def test_missing_or_unrestricted_native_callbacks_cannot_deploy(ranges):
    class Azure:
        def get(self, *_):
            return {"cloud": "Public", "values": [
                {"name": name, "properties": {"addressPrefixes": ranges}}
                for name in ("AzureSentinel", "AzureConnectors.WestUS3")]}
    with pytest.raises(ValueError):
        lifecycle.native_callers(Azure())


def test_removal_requires_exact_compute_only_confirmation_and_cannot_delete_data():
    with pytest.raises(ValueError, match="confirmation"):
        lifecycle.down(None, Path("unused"), "delete everything")


def test_prepared_scope_cannot_be_redirected_to_another_group(tmp_path):
    (tmp_path / "prepared.json").write_text(json.dumps({
        "tenantId": lifecycle.lifecycle.TENANT, "subscriptionId": lifecycle.lifecycle.SUBSCRIPTION,
        "disposableComputeGroup": lifecycle.DATA,
    }))
    with pytest.raises(ValueError, match="scope"):
        lifecycle.load(tmp_path)


@pytest.mark.parametrize("kind", ["workflow", "job"])
@pytest.mark.parametrize("failure", ["Running", "Unknown", "pagination", "malformed"])
def test_removal_holds_nonterminal_work_and_incomplete_inventories(kind, failure):
    class Azure:
        def get(self, identifier, version, **kwargs):
            if identifier in (lifecycle.WORKFLOW, lifecycle.DISPATCH):
                return {"id": identifier}
            target = lifecycle.WORKFLOW + "/runs" if kind == "workflow" else lifecycle.DISPATCH + "/executions"
            if identifier != target:
                return {"value": []}
            return ({"value": [], "nextLink": "more"} if failure == "pagination" else {}
                    if failure == "malformed" else {"value": [{"properties": {"status": failure}}]})
    with pytest.raises(ValueError, match="in flight"):
        lifecycle.drained(Azure())


def test_uncertain_publication_cannot_push_again(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "load", lambda _: {})
    (tmp_path / "publication-intent.json").write_text("{}")
    with pytest.raises(ValueError, match="outcome may be unknown"):
        lifecycle.publish_worker(None, tmp_path, None, None, None)


@pytest.mark.parametrize("outcome", ["verified", "wrong-config", "import-failed"])
def test_daemonless_publication_verifies_immutable_remote_platform_and_isolates_auth(
        tmp_path, monkeypatch, outcome):
    from types import SimpleNamespace
    client, archive = tmp_path / "regctl", tmp_path / "runtime.tar"
    client.write_bytes(b"fixture trusted registry executable")
    archive.write_bytes(b"fixture previously verified archive")
    config_id, digest = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    build = {"sourceSha": "c" * 40, "archiveSha256": "d" * 64}
    calls = []
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    (tmp_path / ".local").mkdir()
    credential = {"loginServer": "acrtgtyrdoxikwabeak.azurecr.io", "accessToken": "fixture-sensitive-token"}
    azure = SimpleNamespace(invoke=lambda *args: credential)
    def run(args, **kwargs):
        assert args[0] == str(client) and "fixture-sensitive-token" not in repr(args)
        calls.append((args, kwargs))
        assert kwargs["env"]["DOCKER_CONFIG"] != str(Path.home() / ".docker")
        assert Path(kwargs["env"]["REGCTL_CONFIG"]).parent == Path(kwargs["env"]["DOCKER_CONFIG"])
        if args[1:3] == ["image", "import"] and outcome == "import-failed":
            return SimpleNamespace(returncode=1, stdout="", stderr="fixture-sensitive-token")
        output = digest if args[1:3] == ["image", "digest"] else json.dumps(
            {"config": {"digest": config_id if outcome != "wrong-config" else digest}})
        return SimpleNamespace(returncode=0, stdout=output, stderr="")
    monkeypatch.setattr(lifecycle.subprocess, "run", run)
    if outcome == "verified":
        image = lifecycle.publish_archive(azure, tmp_path, archive, build, config_id, client)
        assert image == credential["loginServer"] + "/target-runtime@" + digest
        assert calls[-1][0][3] == image and "--platform" in calls[-1][0]
        assert any(kwargs.get("input") == "fixture-sensitive-token" for _, kwargs in calls)
    else:
        with pytest.raises((ValueError, RuntimeError), match="configuration differs|raw authentication") as error:
            lifecycle.publish_archive(azure, tmp_path, archive, build, config_id, client)
        assert "fixture-sensitive-token" not in str(error.value)
    assert (tmp_path / "publication-intent.json").exists()
    assert not Path(calls[0][1]["env"]["REGCTL_CONFIG"]).parent.exists()
    assert not (tmp_path / "publication.json").exists()


@pytest.mark.parametrize("code", [400, 403, 503])
def test_status_never_hides_invalid_configuration_or_authorization(monkeypatch, code):
    class Azure:
        def get(self, identifier, version, **kwargs):
            if identifier == lifecycle.RUNTIME:
                return {"tags": {"component": "sentinel-runtime"}}
            if identifier == lifecycle.WORKFLOW:
                raise urllib.error.HTTPError("https://management.azure.com/", code, "native error", {},
                                            io.BytesIO(b"{}"))
            if identifier == lifecycle.WORKER:
                return {"properties": {"provisioningState": "Succeeded"}}
            if identifier == lifecycle.DISPATCH:
                return None
            return {"value": []}
    monkeypatch.setattr(lifecycle, "scoped", lambda _: None)
    if code == 503:
        result = lifecycle.status(Azure())
        assert result["workflow"] is None and result["workflowUnavailable"]["statusCode"] == 503
    else:
        with pytest.raises(urllib.error.HTTPError):
            lifecycle.status(Azure())


def runtime():
    digest, policy = "sha256:" + "a" * 64, "b" * 64
    image = "acrtgtyrdoxikwabeak.azurecr.io/target-runtime@" + digest
    pull = lifecycle.PLATFORM + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-evidence-pull"
    playbook = lifecycle.DATA + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-swutgt-sentinel-playbook"
    delivery = {"identity": {"userAssignedIdentities": {pull: {}, playbook: {}}}, "properties": {
        "template": {"containers": [{"image": image}]},
        "configuration": {"replicaRetryLimit": 0, "triggerType": "Manual"}}}
    value = {"settings": {"storageAccount": "sttgtyrdoxikwabeak", "pullIdentityId": pull,
                         "workerSettings": {"worker": {"configurationSha256": policy}}}}
    return digest, policy, image, delivery, value


def test_activation_requires_workflow_job_and_verified_worker_before_automation(tmp_path, monkeypatch):
    digest, policy, image, delivery, value = runtime()
    class Azure:
        def get(self, identifier, version):
            return delivery if identifier == lifecycle.DISPATCH else {
                "properties": {"template": {"containers": [{"image": image}]}}}
    ready = {"workflow": {"properties": {"state": "Enabled", "parameters": {"runtimeImage": {"value": image}}}},
             "dispatchJob": {"provisioningState": "Succeeded"}, "worker": {
                 "provisioningState": "Succeeded", "latestRevisionName": "ready", "latestReadyRevisionName": "ready"}}
    states = iter([{"workflow": None}, ready, ready])
    monkeypatch.setattr(lifecycle, "status", lambda _: next(states))
    delays = []
    monkeypatch.setattr(lifecycle.time, "sleep", delays.append)
    source = hashlib.sha256((lifecycle.ROOT / "site" / "target" / "sentinel_worker.py").read_text(encoding="utf-8").encode()).hexdigest()
    binding = {"workerSourceSha256": source, "configurationSha256": policy, "contextApprovalVerified": True}
    monkeypatch.setattr(lifecycle, "blob_request", lambda *_: (200, json.dumps(binding).encode()))
    enabled = []
    monkeypatch.setattr(lifecycle, "automation", lambda _az, _directory, state: enabled.append(state))
    lifecycle.activate(Azure(), tmp_path, value, digest)
    assert delays == [15] and enabled == [True]
    assert json.loads((tmp_path / "worker-binding.json").read_text()) == binding


@pytest.mark.parametrize("failure", ["image", "identity", "retry", "secret"])
def test_delivery_cannot_acquire_worker_authority_unreviewed_image_or_automatic_retries(tmp_path, failure):
    digest, _, image, delivery, value = runtime()
    if failure == "image":
        delivery["properties"]["template"]["containers"][0]["image"] = "unreviewed"
    elif failure == "identity":
        delivery["identity"]["userAssignedIdentities"]["worker-identity"] = {}
    else:
        delivery["properties"]["configuration"]["replicaRetryLimit" if failure == "retry" else "secrets"] = 1
    class Azure:
        def get(self, identifier, version):
            return delivery if identifier == lifecycle.DISPATCH else {
                "properties": {"template": {"containers": [{"image": image}]}}}
    with pytest.raises(ValueError, match="delivery job"):
        lifecycle.activate(Azure(), tmp_path, value, digest)


def test_quiesce_rejects_unrelated_or_unreviewed_workflow_changes(tmp_path, monkeypatch):
    _, _, image, _, _ = runtime()
    class Azure:
        def get(self, *_args, **_kwargs):
            return workflow(image)
    monkeypatch.setattr(lifecycle, "runtime_parameters", lambda *_, **kw: {})
    monkeypatch.setattr(lifecycle, "deploy", lambda *_, **kw: {"changes": [{
        "changeType": "Modify", "resourceId": lifecycle.WORKFLOW, "delta": [{"path": "properties.definition"}],
        "after": {"properties": {"state": "Disabled"}}}]})
    with pytest.raises(ValueError, match="more than"):
        lifecycle.quiesce(Azure(), tmp_path, tmp_path, {})


def workflow(image):
    return {
        "id": lifecycle.WORKFLOW, "location": "westus3", "tags": {"component": "sentinel-runtime"},
        "identity": {"type": "UserAssigned", "userAssignedIdentities": {
            lifecycle.DATA + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-swutgt-sentinel-playbook":
                {"principalId": "native-computed"}}},
        "properties": {"state": "Enabled", "parameters": {"runtimeImage": {"value": image}},
                       "definition": {"actions": {"retained": {}}}, "accessControl": {"triggers": {}},
                       "endpointsConfiguration": {"workflow": {"outgoingIpAddresses": []}}},
    }


@pytest.mark.parametrize("drift", [False, True])
def test_quiesce_deploys_only_existing_workflow_and_preserves_every_supported_writable_property(
        tmp_path, monkeypatch, drift):
    _, _, image, _, _ = runtime()
    before = workflow(image)
    after = deepcopy(before)
    after["properties"]["state"] = "Disabled"
    if drift:
        after["properties"]["definition"] = {}
    reads = iter([before, after])
    azure = SimpleNamespace(get=lambda *_args, **_kwargs: next(reads))
    calls = []

    def deploy(_azure, _operation, entrypoint, parameters, **kwargs):
        assert entrypoint == "sentinel-runtime"
        assert parameters["quiesceOnly"] is True
        assert parameters["workflowSnapshot"]["properties"]["definition"] == before["properties"]["definition"]
        calls.append(kwargs.get("preview", False))
        return {"changes": [{"changeType": "Modify", "resourceId": lifecycle.WORKFLOW,
                             "delta": [{"path": "properties.state"}],
                             "after": {"properties": {"state": "Disabled"}}}]}

    monkeypatch.setattr(lifecycle, "runtime_parameters", lambda *_, **kw: {})
    monkeypatch.setattr(lifecycle, "deploy", deploy)
    if drift:
        with pytest.raises(ValueError, match="retained definition"):
            lifecycle.quiesce(azure, tmp_path, tmp_path, {})
    else:
        lifecycle.quiesce(azure, tmp_path, tmp_path, {})
    assert calls == [True, False]


def test_quiesce_refuses_unrecognized_workflow_features():
    _, _, image, _, _ = runtime()
    native = workflow(image)
    native["properties"]["integrationAccount"] = {"id": "unreviewed"}
    with pytest.raises(ValueError, match="supported existing properties"):
        lifecycle.workflow_snapshot(native)


def test_failed_history_readback_prevents_compute_removal(monkeypatch):
    monkeypatch.setattr(lifecycle, "blob_request", lambda _az, _account, method, *args:
                        (201, b"") if method == "PUT" else (200, b"wrong"))
    with pytest.raises(RuntimeError, match="cannot be verified"):
        lifecycle.retain_history(None, "retained", "dispatch-executions", {"proof": True})


def test_history_is_verified_before_delete_and_new_work_during_export_holds_removal(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "load", lambda _: {"settings": {"storageAccount": "retained"}})
    monkeypatch.setattr(lifecycle, "status", lambda _: {"runtimePresent": True})
    monkeypatch.setattr(lifecycle, "automation", lambda *_: None)
    monkeypatch.setattr(lifecycle, "quiesce", lambda *_: None)
    states = iter([([], []), ([], [{"id": "new-execution"}])])
    monkeypatch.setattr(lifecycle, "drained", lambda _: next(states))
    saved = []
    monkeypatch.setattr(lifecycle, "retain_history", lambda *args: saved.append(args[-1]))
    with pytest.raises(ValueError, match="history changed"):
        lifecycle.down(None, tmp_path, lifecycle.CONFIRMATION)
    assert saved == [{"executions": []}]
