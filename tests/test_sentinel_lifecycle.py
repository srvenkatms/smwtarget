import json
from pathlib import Path
import zipfile
import io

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
