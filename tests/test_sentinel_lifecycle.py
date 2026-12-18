import hashlib
import io
import json
from pathlib import Path
import urllib.error

import pytest

import sentinel_lifecycle as lifecycle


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
            return {"properties": {"state": "Enabled", "parameters": {"runtimeImage": {"value": image}}}}
    monkeypatch.setattr(lifecycle, "runtime_parameters", lambda *_, **kw: {})
    monkeypatch.setattr(lifecycle, "deploy", lambda *_, **kw: {"changes": [{
        "changeType": "Modify", "resourceId": lifecycle.WORKFLOW, "delta": [{"path": "properties.definition"}],
        "after": {"properties": {"state": "Disabled"}}}]})
    with pytest.raises(ValueError, match="more than"):
        lifecycle.quiesce(Azure(), tmp_path, tmp_path, {})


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
