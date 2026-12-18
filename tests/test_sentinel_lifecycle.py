import json
from pathlib import Path
import zipfile
import io
import hashlib
import urllib.error

import pytest

import sentinel_lifecycle as lifecycle


def test_playbook_package_is_deterministic_and_contains_only_reviewed_workflow_files():
    first = lifecycle.package()
    assert lifecycle.package() == first
    with zipfile.ZipFile(io.BytesIO(first)) as archive:
        assert sorted(archive.namelist()) == ["connections.json", "host.json", "sentinel-intake/workflow.json"]
        workflow = json.loads(archive.read("sentinel-intake/workflow.json"))
    assert workflow["kind"] == "Stateful"
    actions = workflow["definition"]["actions"]["Validate_exact_Target_incident"]["actions"]
    assert actions["Dispatch_contract"]["runAfter"] == {}
    assert actions["Reserve_initial_notification"]["runAfter"] == {}
    assert actions["Dispatch_private_worker"]["runAfter"] == {"Dispatch_contract": ["Succeeded"]}
    assert "messagettl=-1" in actions["Dispatch_private_worker"]["inputs"]["uri"]
    assert actions["Submit_initial_notification"]["inputs"]["retryPolicy"] == {"type": "none"}
    assert actions["Reserve_initial_notification"]["inputs"]["headers"]["If-None-Match"] == "*"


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


@pytest.mark.parametrize("run_status", ["Running", "Waiting", "Paused", "Suspended", "Unknown"])
def test_removal_holds_nonterminal_workflows_without_deleting_compute(tmp_path, monkeypatch, run_status):
    class Azure:
        def get(self, resource_id, version):
            assert resource_id == lifecycle.WORKFLOW + "/runs"
            return {"value": [{"properties": {"status": run_status}}]}

        def invoke(self, *args, **kwargs):
            pytest.fail("Nonterminal workflow must prevent runtime deletion")

    monkeypatch.setattr(lifecycle, "load", lambda _: {})
    monkeypatch.setattr(lifecycle, "status", lambda _: {"runtimePresent": True})
    disabled = []
    monkeypatch.setattr(lifecycle, "automation", lambda _azure, _directory, enabled: disabled.append(enabled))
    with pytest.raises(ValueError, match="in flight"):
        lifecycle.down(Azure(), tmp_path, lifecycle.CONFIRMATION)
    assert disabled == [False]


def test_uncertain_publication_cannot_push_again(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "load", lambda _: {})
    (tmp_path / "publication-intent.json").write_text("{}")
    with pytest.raises(ValueError, match="outcome may be unknown"):
        lifecycle.publish_worker(None, tmp_path, None, None, None)


@pytest.mark.parametrize("error", [
    TimeoutError(), urllib.error.HTTPError("https://management.azure.com/", 503, "not ready", {}, None),
    urllib.error.HTTPError("https://management.azure.com/", 403, "forbidden", {}, None),
    urllib.error.HTTPError("https://management.azure.com/", 400, "host unavailable", {}, io.BytesIO(json.dumps({
        "Code": "BadRequest", "Message": "Encountered an error (ServiceUnavailable) from host runtime.",
    }).encode())),
])
def test_status_exposes_transient_host_unavailability_without_hiding_authorization_errors(monkeypatch, error):
    class Azure:
        def get(self, resource_id, version, **kwargs):
            if resource_id == lifecycle.RUNTIME:
                return {"tags": {"component": "sentinel-runtime"}}
            if resource_id == lifecycle.WORKFLOW:
                raise error
            return {"properties": {"provisioningState": "Succeeded"}} if resource_id == lifecycle.WORKER else {"value": []}

    monkeypatch.setattr(lifecycle, "scoped", lambda _: None)
    if isinstance(error, urllib.error.HTTPError) and error.code == 403:
        with pytest.raises(urllib.error.HTTPError):
            lifecycle.status(Azure())
    else:
        result = lifecycle.status(Azure())
        assert result["runtimePresent"] and result["workflow"] is None and result["workflowUnavailable"]
        assert result["worker"]["provisioningState"] == "Succeeded"


def test_status_does_not_hide_unrelated_native_bad_requests(monkeypatch):
    class Azure:
        def get(self, resource_id, version, **kwargs):
            if resource_id == lifecycle.RUNTIME:
                return {"tags": {"component": "sentinel-runtime"}}
            if resource_id == lifecycle.WORKFLOW:
                raise urllib.error.HTTPError("https://management.azure.com/", 400, "invalid workflow", {},
                                            io.BytesIO(b'{"Code":"BadRequest","Message":"invalid workflow"}'))
            return {"value": []}
    monkeypatch.setattr(lifecycle, "scoped", lambda _: None)
    with pytest.raises(urllib.error.HTTPError):
        lifecycle.status(Azure())


def test_activation_waits_for_native_workflow_and_verified_worker_before_enabling_automation(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "require_host_auth", lambda _: None)
    digest, policy = "sha256:" + "a" * 64, "b" * 64
    image = "acrtgtyrdoxikwabeak.azurecr.io/target-runtime@" + digest
    class Azure:
        def get(self, resource_id, version):
            assert resource_id == lifecycle.WORKER
            return {"properties": {"template": {"containers": [{"image": image}]}}}
    ready = {"workflow": {"id": lifecycle.WORKFLOW}, "worker": {
        "provisioningState": "Succeeded", "latestRevisionName": "ready", "latestReadyRevisionName": "ready"}}
    states = iter([{"workflow": None, "workflowUnavailable": {"statusCode": 503}}, ready, ready])
    monkeypatch.setattr(lifecycle, "status", lambda _: next(states))
    delays = []
    monkeypatch.setattr(lifecycle.time, "sleep", delays.append)
    source = hashlib.sha256((lifecycle.ROOT / "site" / "target" / "sentinel_worker.py").read_text(encoding="utf-8").encode()).hexdigest()
    binding = {"workerSourceSha256": source, "configurationSha256": policy, "contextApprovalVerified": True}
    monkeypatch.setattr(lifecycle, "blob_request", lambda *_: (200, json.dumps(binding).encode()))
    enabled = []
    monkeypatch.setattr(lifecycle, "automation", lambda _az, _directory, value: enabled.append(value))
    value = {"settings": {"storageAccount": "sttgtyrdoxikwabeak",
                         "workerSettings": {"worker": {"configurationSha256": policy}}}}
    lifecycle.activate(Azure(), tmp_path, value, digest)
    assert delays == [15] and enabled == [True]
    assert json.loads((tmp_path / "worker-binding.json").read_text()) == binding


def test_activation_refuses_a_different_live_image_before_enabling_anything(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "require_host_auth", lambda _: None)
    class Azure:
        def get(self, *_):
            return {"properties": {"template": {"containers": [{"image": "unreviewed"}]}}}
    with pytest.raises(ValueError, match="exact tested/published"):
        lifecycle.activate(Azure(), tmp_path, {}, "sha256:" + "a" * 64)


def test_policy_modified_host_auth_fails_before_worker_activation(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "host_storage", lambda *_, **kw: {
        "properties": {"allowSharedKeyAccess": False}})
    with pytest.raises(RuntimeError, match="governance policy"):
        lifecycle.activate(None, tmp_path, {}, "unused")


@pytest.mark.parametrize("failure", ["containers", "queues", "tables", "pagination", "malformed", "share", "unknown-share"])
def test_empty_bootstrap_cannot_discard_host_data_or_incomplete_inventory(monkeypatch, failure):
    account = lifecycle.RUNTIME + "/providers/Microsoft.Storage/storageAccounts/stswutsen" + "a" * 13
    monkeypatch.setattr(lifecycle, "host_storage", lambda _: {
        "id": account, "properties": {"allowSharedKeyAccess": False}})
    class Azure:
        def get(self, identifier, version, **kwargs):
            if "/shares/" in identifier:
                return {"properties": {"shareUsageBytes": None if failure == "unknown-share" else 1}}
            if identifier.endswith("/" + failure):
                return {"value": [{"name": "retained-host-state"}]}
            if failure == "pagination":
                return {"value": [], "nextLink": "more"}
            return {} if failure == "malformed" else {"value": []}
    before = {"workflow": None, "workflowUnavailable": {"statusCode": 400}, "automationRules": []}
    with pytest.raises(ValueError, match="removal held"):
        lifecycle.empty_bootstrap(Azure(), before)


def test_empty_bootstrap_requires_no_automation_and_unavailable_workflow():
    with pytest.raises(ValueError, match="no automation"):
        lifecycle.empty_bootstrap(None, {"workflow": None, "workflowUnavailable": {"statusCode": 400},
                                        "automationRules": [{"name": "existing"}]})


def test_empty_failed_bootstrap_retains_verified_proof_before_exact_group_removal(tmp_path, monkeypatch):
    account = lifecycle.RUNTIME + "/providers/Microsoft.Storage/storageAccounts/stswutsen" + "a" * 13
    blocked = {"runtimePresent": True, "workflow": None,
               "workflowUnavailable": {"statusCode": 400}, "automationRules": []}
    states = iter([blocked, blocked, {"runtimePresent": False}])
    monkeypatch.setattr(lifecycle, "status", lambda _: next(states))
    monkeypatch.setattr(lifecycle, "host_storage", lambda _: {
        "id": account, "properties": {"allowSharedKeyAccess": False}})
    monkeypatch.setattr(lifecycle, "load", lambda _: {
        "settings": {"storageAccount": "retained"}, "retained": [lifecycle.WORKSPACE]})
    saved = {}
    def blob(_az, storage, method, path, payload=None):
        assert storage == "retained"
        if method == "PUT":
            saved[path] = payload
            return 201, b""
        return 200, saved[path]
    monkeypatch.setattr(lifecycle, "blob_request", blob)
    class Azure:
        def get(self, identifier, version, **kwargs):
            if identifier == lifecycle.WORKSPACE:
                return {"tags": {"managedBy": "smwtarget"}}
            if "/shares/" in identifier:
                return {"properties": {"shareUsageBytes": 0}}
            return {"value": []}
        def invoke(self, *args, **kwargs):
            assert args == ("group", "delete", "--name", "rg-swutgt-sentinel-runtime", "--yes")
            assert len(saved) == 1
            proof = json.loads(next(iter(saved.values())))
            assert proof["workflowHistoryApiAvailable"] is False
            assert set(proof["inventories"]) == {"containers", "queues", "tables"}
    result = lifecycle.down(Azure(), tmp_path, lifecycle.CONFIRMATION, abort_empty_bootstrap=True)
    assert result["runtimeRemoved"] and result["retainedDataResourcesVerified"]
    assert result["emptyBootstrapProof"] in saved and result["e2eVerified"] is False


def test_failed_history_readback_prevents_compute_removal():
    class Azure:
        def invoke(self, *args, **kwargs):
            pytest.fail("No delete after unverified history")
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(lifecycle, "blob_request", lambda _az, _account, method, *args:
                            (201, b"") if method == "PUT" else (200, b"wrong"))
        with pytest.raises(RuntimeError, match="cannot be verified"):
            lifecycle.retain_history(Azure(), "retained", "empty-bootstrap", {"proof": True})
