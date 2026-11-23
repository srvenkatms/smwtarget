import json
import os
import sys
from pathlib import Path

import pytest

import environment
import lifecycle


ROOT = Path(__file__).resolve().parents[1]
CONFIRMATION = "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE"


@pytest.fixture
def owner_dispatch(monkeypatch):
    monkeypatch.delenv("TARGET_FINALIZE_PROVISION_REFERENCE", raising=False)
    monkeypatch.delenv("TARGET_RESUME_FOUNDATION_REFERENCE", raising=False)
    values = {
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REPOSITORY": "srvenkatms/smwtarget",
        "GITHUB_REPOSITORY_ID": "1464531534",
        "GITHUB_REPOSITORY_OWNER": "srvenkatms",
        "GITHUB_REPOSITORY_OWNER_ID": "66653353",
        "GITHUB_ACTOR_ID": "66653353",
        "GITHUB_TRIGGERING_ACTOR": "srvenkatms",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": "srvenkatms/smwtarget/.github/workflows/environment.yml@refs/heads/main",
        "GITHUB_SHA": "a" * 40,
        "GITHUB_WORKFLOW_SHA": "a" * 40,
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def test_owner_can_authorize_manual_dispatch_without_environment(owner_dispatch, monkeypatch):
    monkeypatch.delenv("GITHUB_ENVIRONMENT", raising=False)
    environment.authorize_github()


@pytest.mark.parametrize("key,value", [
    ("GITHUB_EVENT_NAME", "push"),
    ("GITHUB_ACTOR_ID", "1234"),
    ("GITHUB_TRIGGERING_ACTOR", "another-collaborator"),
    ("GITHUB_REPOSITORY_ID", "1234"),
    ("GITHUB_REPOSITORY_OWNER_ID", "1234"),
    ("GITHUB_REF", "refs/heads/feature"),
    ("GITHUB_WORKFLOW_REF", "srvenkatms/smwtarget/.github/workflows/other.yml@refs/heads/main"),
    ("GITHUB_SHA", "b" * 40),
    ("GITHUB_WORKFLOW_SHA", ""),
])
def test_unapproved_dispatch_cannot_materialize_repository_secrets(
        owner_dispatch, tmp_path, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    monkeypatch.delenv("TARGET_MANIFEST_JSON", raising=False)
    path = tmp_path / "deployment.json"
    with pytest.raises(ValueError, match="authorization|immutable"):
        environment.github_inputs("teardown", path, None)
    assert not path.exists()


def test_complete_provision_preserves_unapproved_budget_gate(tmp_path, monkeypatch):
    data = json.loads((ROOT / "config" / "deployment.example.json").read_text())
    path = tmp_path / "deployment.json"
    environment.write_json(path, data)
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No Azure calls allowed"))
    monkeypatch.setattr(lifecycle, "run", lambda *args, **kwargs: pytest.fail("No deployment commands allowed"))
    with pytest.raises(ValueError, match="deployment approval"):
        environment.provision(path, tmp_path / "unneeded-context.json")


@pytest.mark.parametrize("recovery_valid", [True, False])
def test_image_publication_uses_protected_preparation_gate_without_faking_private_equality(
        tmp_path, monkeypatch, recovery_valid):
    import images
    monkeypatch.setenv("AZURE_ACR_AUDIENCE_RESOURCE", "https://unchanged.example.invalid/")
    data = {"fullDeployment": {"workspaceGeneration": "12345-1"},
            "prerequisites": {"externalSecretBackupVerified": False}}
    path = tmp_path / "manifest.json"
    environment.write_json(path, data)
    monkeypatch.setattr(images, "ROOT", tmp_path)
    monkeypatch.setattr(images, "load_manifest", lambda value: json.loads(Path(value).read_text()))
    calls = []
    def gate(manifest):
        assert manifest["prerequisites"]["externalSecretBackupVerified"] is False
        calls.append("protected-preparation")
        if not recovery_valid:
            raise ValueError("Invalid protected recovery")
    monkeypatch.setattr(images, "preparation_gates", gate)
    monkeypatch.setattr(images, "context", lambda: calls.append("context"))
    monkeypatch.setattr(images, "outputs", lambda: {"foundation": {"registry": "owned.azurecr.io"}})
    def run(args, **kwargs):
        calls.append(args)
        if args[:3] == ["az", "acr", "login"]:
            assert kwargs["env"]["AZURE_ACR_AUDIENCE_RESOURCE"] == "https://management.core.windows.net/"
            assert "--only-show-errors" not in args
            assert args[args.index("--subscription") + 1] == lifecycle.SUBSCRIPTION
        if args[:3] == ["docker", "image", "inspect"]:
            target = args[-1].removesuffix(":reviewed")
            return json.dumps([target + "@sha256:" + "a" * 64])
        return ""
    monkeypatch.setattr(images, "run", run)
    monkeypatch.setattr(sys, "argv",
                        ["images.py", "publish", "--manifest", str(path)])
    if recovery_valid:
        images.main()
        assert calls[:2] == ["protected-preparation", "context"]
        assert set(json.loads((tmp_path / ".local" / "images.json").read_text())) == {
            "runtimeImage", "openplcImage"}
    else:
        with pytest.raises(ValueError, match="protected recovery"):
            images.main()
        assert calls == ["protected-preparation"]
    assert json.loads(path.read_text()) == data
    assert os.environ["AZURE_ACR_AUDIENCE_RESOURCE"] == "https://unchanged.example.invalid/"


def test_actions_teardown_needs_no_runtime_secret_values(tmp_path, monkeypatch, owner_dispatch):
    data = json.loads((ROOT / "config" / "deployment.example.json").read_text())
    monkeypatch.setenv("TARGET_MANIFEST_JSON", json.dumps(data))
    for key in ("TARGET_SSH_PUBLIC_KEY", "TARGET_CONTEXT_JSON", "TARGET_WINDOWS_PASSWORD", "TARGET_TUNNEL_KEY"):
        monkeypatch.delenv(key, raising=False)
    path = tmp_path / "deployment.json"
    environment.github_inputs("teardown", path, None)
    assert lifecycle.load_manifest(path) == data
    assert list(tmp_path.iterdir()) == [path]


def test_full_rebuild_materializes_one_generation_for_all_jobs(tmp_path, monkeypatch, owner_dispatch):
    data = json.loads((ROOT / "config" / "deployment.example.json").read_text())
    data["fullDeployment"] = {"workspaceGeneration": "workflow-run"}
    context = json.loads((ROOT / "seed" / "context.json").read_text())
    context.update(status="approved", approvedBy="test-reviewer", approvalReference="test-only")
    monkeypatch.setenv("TARGET_MANIFEST_JSON", json.dumps(data))
    monkeypatch.setenv("TARGET_CONTEXT_JSON", json.dumps(context))
    monkeypatch.setenv("TARGET_SSH_PUBLIC_KEY", "test-only-public-key")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    path = tmp_path / "deployment.json"
    environment.github_inputs("provision", path, tmp_path / "context.json")
    assert lifecycle.load_manifest(path)["fullDeployment"]["workspaceGeneration"] == "12345-1"
    environment.github_inputs("provision", path, tmp_path / "context.json")
    assert lifecycle.load_manifest(path)["fullDeployment"]["workspaceGeneration"] == "12345-1"
    monkeypatch.setenv("GITHUB_RUN_ID", "12346")
    environment.github_inputs("provision", path, tmp_path / "context.json")
    assert lifecycle.load_manifest(path)["fullDeployment"]["workspaceGeneration"] == "12346-1"
    assert json.loads(os.environ["TARGET_MANIFEST_JSON"]) == data


def test_recovery_keeps_new_run_binding_separate_from_original_foundation(
        tmp_path, monkeypatch, owner_dispatch):
    import foundation_trial
    data = json.loads((ROOT / "config" / "deployment.example.json").read_text())
    data["fullDeployment"] = {
        "workspaceGeneration": "workflow-run", "workspaceAccessApprovalReference": "test-only",
        "workspaceNamingApprovalReference": "test-only"}
    context = json.loads((ROOT / "seed" / "context.json").read_text())
    context.update(status="approved", approvedBy="test-reviewer", approvalReference="test-only")
    monkeypatch.setenv("TARGET_MANIFEST_JSON", json.dumps(data))
    monkeypatch.setenv("TARGET_CONTEXT_JSON", json.dumps(context))
    monkeypatch.setenv("TARGET_SSH_PUBLIC_KEY", "test-only")
    monkeypatch.setenv("GITHUB_RUN_ID", "22222")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("TARGET_RESUME_FOUNDATION_REFERENCE", "11111-1")
    path = tmp_path / "manifest.json"
    environment.github_inputs("provision", path, tmp_path / "context.json")
    effective = lifecycle.load_manifest(path)
    assert effective["fullDeployment"]["workspaceGeneration"] == "22222-1"
    assert effective["fullDeployment"]["resumeFoundationReference"] == "11111-1"
    old = {**data, "fullDeployment": {**data["fullDeployment"], "workspaceGeneration": "11111-1"}}
    assert foundation_trial.workspace_name(effective) == foundation_trial.workspace_name(old)
    assert json.loads(os.environ["TARGET_MANIFEST_JSON"]) == data


@pytest.mark.parametrize("action,reference,allowed", [
    ("finalize", "12345-1", True), ("finalize", "", False), ("provision", "12345-1", False),
])
def test_finalization_requires_explicit_operation_and_original_run(
        tmp_path, monkeypatch, owner_dispatch, action, reference, allowed):
    data = json.loads((ROOT / "config" / "deployment.example.json").read_text())
    data["fullDeployment"] = {"workspaceGeneration": "workflow-run"}
    context = json.loads((ROOT / "seed" / "context.json").read_text())
    context.update(status="approved", approvedBy="test-reviewer", approvalReference="test-only")
    for key, value in {
        "TARGET_MANIFEST_JSON": json.dumps(data), "TARGET_CONTEXT_JSON": json.dumps(context),
        "TARGET_SSH_PUBLIC_KEY": "test-key", "GITHUB_RUN_ID": "99999", "GITHUB_RUN_ATTEMPT": "1",
        "TARGET_FINALIZE_PROVISION_REFERENCE": reference,
    }.items():
        monkeypatch.setenv(key, value)
    path = tmp_path / "manifest.json"
    if allowed:
        environment.github_inputs(action, path, tmp_path / "context.json")
        policy = json.loads(path.read_text())["fullDeployment"]
        assert policy == {"workspaceGeneration": "99999-1",
                          "finalizeProvisionReference": reference, "resumeFoundationReference": reference}
    else:
        with pytest.raises(ValueError, match="Finalization"):
            environment.github_inputs(action, path, tmp_path / "context.json")
        assert not path.exists()

@pytest.fixture
def provision_inputs(tmp_path, monkeypatch):
    manifest = json.loads((ROOT / "config" / "deployment.example.json").read_text())
    context = json.loads((ROOT / "seed" / "context.json").read_text())
    context.update(status="approved", approvedBy="test-reviewer", approvalReference="test-only")
    manifest_path = tmp_path / "deployment.json"
    context_path = tmp_path / "context.json"
    environment.write_json(manifest_path, manifest)
    environment.write_json(context_path, context)
    calls = []
    foundation = dict(registry="registry.azurecr.io", storageUrl="https://storage.example",
                      runtimeVaultUrl="https://vault.vault.azure.net",
                      cosmosUrl="https://cosmos.example", searchUrl="https://search.example",
                      dceEndpoint="https://dce.example")
    digests = {name: "registry.azurecr.io/target@sha256:" + digit * 64
               for name, digit in (("runtimeImage", "a"), ("openplcImage", "b"))}
    environment.write_json(tmp_path / ".local" / "images.json", digests)
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(lifecycle, "gates", lambda data: calls.append("gates"))
    monkeypatch.setattr(lifecycle, "parameters", lambda data: calls.append("parameters"))
    monkeypatch.setattr(lifecycle, "preflight", lambda data: calls.append("preflight"))
    monkeypatch.setattr(lifecycle, "az", lambda *args: False)
    monkeypatch.setattr(lifecycle, "run", lambda args, **kwargs: calls.append(args))
    monkeypatch.setattr(lifecycle, "deploy", lambda data, action: calls.append(action))
    monkeypatch.setattr(lifecycle, "outputs", lambda: {"foundation": foundation})
    monkeypatch.setattr(environment, "private_endpoint", lambda url: calls.append(("private", url)))
    monkeypatch.setattr(environment, "render", lambda *args: None)
    return manifest_path, context_path, calls, digests


def test_provision_orders_full_rebuild_without_overwriting_approval_inputs(provision_inputs):
    manifest_path, context_path, calls, digests = provision_inputs
    before = manifest_path.read_bytes()
    environment.provision(manifest_path, context_path)
    commands = [call for call in calls if isinstance(call, list)]
    assert commands[0][1].endswith("images.py") and commands[0][-1] == "build"
    actual_tests = next(call for call in commands if call[1:3] == ["-m", "pytest"])
    assert actual_tests[-2:] == ["-m", "openplc"]
    publish = next(call for call in commands if "publish" in call)
    assert calls.index(actual_tests) < calls.index("foundation") < calls.index(publish) < calls.index("deploy")
    assert len([call for call in calls if isinstance(call, tuple) and call[0] == "private"]) == 6
    after_deploy = calls[calls.index("deploy") + 1:]
    assert [Path(call[1]).name for call in after_deploy] == [
        "initialize_search.py", "publish_context.py", "verify.py", "site_health.py", "verify_ingestion.py"]
    assert "--private-network" in next(call for call in after_deploy if Path(call[1]).name == "verify.py")
    assert manifest_path.read_bytes() == before
    effective = json.loads(manifest_path.with_name("deployment.provisioned.json").read_text())
    for key, digest in digests.items():
        assert effective[key] == digest
    assert effective["prerequisites"] == json.loads(before)["prerequisites"]


@pytest.mark.parametrize("private_read_succeeds", [True, False])
def test_full_provision_stages_identity_and_proves_recovery_before_software_activation(
        provision_inputs, monkeypatch, private_read_succeeds):
    import site_activation
    manifest_path, context_path, calls, _ = provision_inputs
    data = json.loads(manifest_path.read_text())
    data["fullDeployment"] = {"workspaceGeneration": "12345-1"}
    environment.write_json(manifest_path, data)
    before = manifest_path.read_bytes()
    monkeypatch.setattr(lifecycle, "preparation_gates", lambda data: calls.append("preparation"))
    monkeypatch.setattr(lifecycle, "preflight", lambda data, **kwargs: calls.append("preflight"))
    def verify(data):
        calls.append("private-runtime-read")
        assert data["prerequisites"]["externalSecretBackupVerified"] is False
        if not private_read_succeeds:
            raise ValueError("Private runtime mismatch")
        return {"utilitySoftwareActivated": False, "privateValueReadVerified": True}
    def gates(data):
        assert data["prerequisites"]["externalSecretBackupVerified"] is True
        calls.append("activation-gates")
    def activate(data, receipt):
        assert receipt["privateValueReadVerified"] is True
        calls.append("activate")
    monkeypatch.setattr(site_activation, "verify_runtime_secrets", verify)
    monkeypatch.setattr(site_activation, "activate", activate)
    monkeypatch.setattr(lifecycle, "gates", gates)
    if private_read_succeeds:
        environment.provision(manifest_path, context_path)
        assert calls.index("stage") < calls.index("private-runtime-read") < calls.index("activation-gates") < calls.index("activate")
    else:
        with pytest.raises(ValueError, match="mismatch"):
            environment.provision(manifest_path, context_path)
        assert "stage" in calls and "activate" not in calls and "activation-gates" not in calls
    assert "deploy" not in calls
    assert manifest_path.read_bytes() == before
    effective = json.loads(manifest_path.with_name("deployment.provisioned.json").read_text())
    assert effective["prerequisites"]["externalSecretBackupVerified"] is private_read_succeeds


def test_actual_regressions_use_the_images_built_for_this_rebuild(provision_inputs, monkeypatch):
    manifest_path, context_path, _, _ = provision_inputs
    monkeypatch.setenv("TARGET_OPENPLC_TEST_IMAGE", "unrelated:old")
    monkeypatch.setenv("TARGET_RUNTIME_TEST_IMAGE", "unrelated:old")
    record = lifecycle.run
    checked = []

    def run(args, **kwargs):
        if args[1:3] == ["-m", "pytest"]:
            assert kwargs["env"]["TARGET_OPENPLC_TEST_IMAGE"] == "target-openplc:test"
            assert kwargs["env"]["TARGET_RUNTIME_TEST_IMAGE"] == "target-runtime:test"
            checked.append(True)
        return record(args, **kwargs)

    monkeypatch.setattr(lifecycle, "run", run)
    environment.provision(manifest_path, context_path)
    assert checked == [True]


def test_unapproved_seed_fails_before_foundation(provision_inputs):
    manifest_path, context_path, calls, _ = provision_inputs
    document = json.loads(context_path.read_text())
    document["status"] = "review-required"
    environment.write_json(context_path, document)
    with pytest.raises(ValueError, match="approval"):
        environment.provision(manifest_path, context_path)
    assert calls == ["gates"]


def test_provision_never_replaces_existing_vms(provision_inputs, monkeypatch):
    manifest_path, context_path, calls, _ = provision_inputs
    monkeypatch.setattr(lifecycle, "az", lambda *args: True if args[:2] == ("group", "exists") else [{"name": "vm"}])
    with pytest.raises(ValueError, match="explicitly tear down"):
        environment.provision(manifest_path, context_path)
    assert "foundation" not in calls
    assert not any(isinstance(call, list) for call in calls)


def test_private_connectivity_failure_never_enables_public_access(provision_inputs, monkeypatch):
    manifest_path, context_path, calls, _ = provision_inputs

    def fail(url):
        raise RuntimeError("Private endpoint unreachable")

    monkeypatch.setattr(environment, "private_endpoint", fail)
    with pytest.raises(RuntimeError, match="unreachable"):
        environment.provision(manifest_path, context_path)
    assert "foundation" in calls and "deploy" not in calls
    assert not any(isinstance(call, list) and "publish" in call for call in calls)


def test_rebuild_refuses_changed_reviewed_image_digest(provision_inputs):
    manifest_path, context_path, calls, _ = provision_inputs
    data = json.loads(manifest_path.read_text())
    data["runtimeImage"] = "registry.azurecr.io/target@sha256:" + "c" * 64
    environment.write_json(manifest_path, data)
    with pytest.raises(ValueError, match="differs from the reviewed digest"):
        environment.provision(manifest_path, context_path)
    assert "deploy" not in calls
    assert not manifest_path.with_name("deployment.provisioned.json").exists()


def test_rebuild_can_load_independent_reviewed_archive(provision_inputs):
    manifest_path, context_path, calls, _ = provision_inputs
    archive = manifest_path.parent / "reviewed.tar"
    archive.write_bytes(b"test archive")
    environment.provision(manifest_path, context_path, archive)
    commands = [call for call in calls if isinstance(call, list)]
    assert commands[0] == ["docker", "image", "load", "--input", str(archive)]
    assert not any(call[-1] == "build" for call in commands)


@pytest.mark.parametrize("remaining", ["group", "budget", "role", None])
def test_teardown_verifies_all_managed_resources_gone(monkeypatch, remaining):
    groups = set(lifecycle.GROUPS)
    secret_scope = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/external/providers/Microsoft.KeyVault/vaults/auth/secrets/hmi"
    role_id = secret_scope + "/providers/Microsoft.Authorization/roleAssignments/owned"
    role_present = True
    budget_present = True
    budget_id = f"/subscriptions/{lifecycle.SUBSCRIPTION}/providers/Microsoft.Consumption/budgets/swutgt-phase1"
    calls = []
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(lifecycle, "external_assignments", lambda *args: [role_id])

    def az(*args):
        nonlocal role_present, budget_present
        calls.append(args)
        if args[:2] == ("group", "exists"):
            return args[-1] in groups
        if args[:2] == ("group", "show"):
            return {"name": args[-1], "tags": {"managedBy": "smwtarget", "environment": "swutgt-phase1"}}
        if args[:2] == ("group", "delete"):
            if remaining != "group":
                groups.remove(args[-2])
            return None
        if args[:3] == ("consumption", "budget", "list"):
            return [{"name": "swutgt-phase1", "id": budget_id}] if budget_present else []
        if args[:3] == ("rest", "--method", "get"):
            return {"id": budget_id, "properties": {"filter": {
                "dimensions": {"name": "ResourceGroupName", "operator": "In", "values": lifecycle.GROUPS}}}}
        if args[:3] == ("consumption", "budget", "delete"):
            budget_present = remaining == "budget"
            return None
        if args[:3] == ("role", "assignment", "delete"):
            role_present = remaining == "role"
            return None
        if args[:3] == ("role", "assignment", "list"):
            return [{"id": role_id}] if role_present else []
        if args[:2] in (("vm", "list"), ("resource", "list")):
            return []
        pytest.fail(f"Unexpected Azure command: {args}")

    monkeypatch.setattr(lifecycle, "az", az)
    if remaining:
        with pytest.raises(RuntimeError, match="Teardown incomplete"):
            lifecycle.destroy({}, CONFIRMATION)
    else:
        lifecycle.destroy({}, CONFIRMATION)
        assert not groups and not role_present and not budget_present
    assert [call[3] for call in calls if call[:2] == ("group", "delete")] == [
        lifecycle.GROUPS[1], lifecycle.GROUPS[2], lifecycle.GROUPS[0]]
