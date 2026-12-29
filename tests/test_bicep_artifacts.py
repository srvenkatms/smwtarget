import hashlib
import copy
import json
import re

import pytest

import bicep_artifacts
import lifecycle
import runner


def test_actions_build_produces_every_template_required_by_artifact_packaging():
    workflow = (lifecycle.ROOT / ".github" / "workflows" / "bicep-build.yml").read_text()
    compiled = set(re.findall(
        r'bicep build infra/([a-z-]+)\.bicep --outfile "\$RUNNER_TEMP/target-bicep-build/\1\.json"',
        workflow))
    assert set(bicep_artifacts.TEMPLATES) <= compiled


@pytest.mark.parametrize("missing", [None, "table", "sentinel"])
@pytest.mark.parametrize("symbolic", [False, True])
def test_workspace_metadata_writes_require_serialized_arm_dependencies(missing, symbolic):
    table = "[resourceId('Microsoft.OperationalInsights/workspaces/tables', 'owned', 'TargetEvidence_CL')]"
    sentinel = "[extensionResourceId('owned', 'Microsoft.SecurityInsights/onboardingStates', 'default')]"
    template = {"resources": [
        {"type": "Microsoft.SecurityInsights/onboardingStates", "name": "default", "dependsOn": [table]},
        {"type": "Microsoft.Insights/privateLinkScopes/scopedResources",
         "name": "[format('{0}/{1}', 'owned', 'workspace')]", "dependsOn": [table, sentinel]}]}
    if missing == "table":
        template["resources"][0]["dependsOn"] = []
    elif missing == "sentinel":
        template["resources"][1]["dependsOn"] = [table]
    nested = {"resources": [
        {"type": "Microsoft.Authorization/roleDefinitions", "properties": "[variables('role')]"},
        {"type": "Microsoft.Resources/deployments", "properties": {"template": copy.deepcopy(template)}}]}
    if symbolic:
        nested["resources"] = {f"resource{i}": value for i, value in enumerate(nested["resources"])}
    if missing:
        with pytest.raises(ValueError, match="Workspace"):
            bicep_artifacts.validate_workspace_writes(nested)
    else:
        bicep_artifacts.validate_workspace_writes(nested)
        template["resources"].pop(0)
        template["resources"][0]["dependsOn"] = [table]
        bicep_artifacts.validate_workspace_writes(template)

@pytest.fixture
def build(tmp_path):
    for name in bicep_artifacts.TEMPLATES:
        (tmp_path / f"{name}.json").write_text(json.dumps({
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "resources": [],
        }))
    commit = "a" * 40
    digest = bicep_artifacts.package(tmp_path, commit)
    return tmp_path, commit, digest


@pytest.mark.parametrize("qualified", [False, True])
@pytest.mark.parametrize("symbolic", [False, True])
def test_admitted_nested_evidence_row_condition_requires_dictionary_key_marker(build, qualified, symbolic):
    directory, commit, _ = build
    key = "UtilityId<$key_case_sensitive$>" if qualified else "UtilityId"
    grant = {"type": "Microsoft.Authorization/roleAssignments", "properties": {
        "condition": f"@Resource[Microsoft.OperationalInsights/workspaces/tables/record:{key}] StringEquals 'utility-demo-001'"}}
    nested = {"resources": {"grant": grant} if symbolic else [grant]}
    path = directory / "evidence-portal.json"
    template = json.loads(path.read_text())
    template["resources"] = [{"type": "Microsoft.Resources/deployments", "properties": {"template": nested}}]
    path.write_text(json.dumps(template))
    if qualified:
        digest = bicep_artifacts.package(directory, commit)
        assert bicep_artifacts.verify(directory, commit, digest)["commit"] == commit
    else:
        with pytest.raises(ValueError, match="dictionary-key marker"):
            bicep_artifacts.package(directory, commit)


@pytest.mark.parametrize("entry", ["runner", "utility-configuration", "workspace-session-foundation",
                                  "workspace-session-registration", "workspace-session-credential"])
def test_actions_consumes_verified_compiled_template_without_local_compiler(build, monkeypatch, entry):
    directory, commit, digest = build
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", commit)
    monkeypatch.setenv("TARGET_BICEP_DIRECTORY", str(directory))
    monkeypatch.setenv("TARGET_BICEP_MANIFEST_SHA256", digest)
    monkeypatch.setattr(lifecycle, "run", lambda *args: pytest.fail("No compiler or Azure call allowed"))
    assert lifecycle.bicep_template(entry) == directory / f"{entry}.json"
    assert lifecycle.compile_bicep()["resources"] == []


def test_missing_actions_artifact_never_falls_back_to_recompilation(monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.delenv("TARGET_BICEP_DIRECTORY", raising=False)
    with pytest.raises(ValueError, match="no local recompile fallback"):
        lifecycle.bicep_template("main")


def test_subscription_and_runner_deployments_submit_the_compiled_actions_templates(build, monkeypatch):
    directory, commit, digest = build
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", commit)
    monkeypatch.setenv("TARGET_BICEP_DIRECTORY", str(directory))
    monkeypatch.setenv("TARGET_BICEP_MANIFEST_SHA256", digest)
    monkeypatch.setattr(lifecycle, "ROOT", directory)
    monkeypatch.setattr(lifecycle, "preflight", lambda manifest: None)
    monkeypatch.setattr(lifecycle, "parameters", lambda *args: {})
    monkeypatch.setattr(lifecycle, "outputs", lambda: {"foundation": {}})
    calls = []

    def az(*args):
        calls.append(args)
        return False if args[:2] == ("group", "exists") else None

    monkeypatch.setattr(lifecycle, "az", az)
    monkeypatch.setattr(lifecycle, "run", lambda *args: pytest.fail("No compiler or Azure process allowed"))
    lifecycle.deploy({"location": "westus3"}, "foundation")
    runner.deploy_template("runner.bicep", "test-runner", {})
    templates = [args[args.index("--template-file") + 1] for args in calls if "--template-file" in args]
    assert templates == [str(directory / "main.json"), str(directory / "runner.json")]


@pytest.mark.parametrize("mutation", ["template", "manifest", "commit", "missing", "extra-entry"])
def test_changed_or_cross_commit_build_is_rejected(build, mutation):
    directory, commit, digest = build
    if mutation == "template":
        (directory / "main.json").write_text('{"$schema":"changed","resources":[]}')
    elif mutation == "manifest":
        (directory / bicep_artifacts.MANIFEST).write_text("{}")
    elif mutation == "commit":
        commit = "b" * 40
    elif mutation == "missing":
        (directory / "runner-command.json").unlink()
    else:
        path = directory / bicep_artifacts.MANIFEST
        data = json.loads(path.read_text())
        data["files"]["unreviewed.json"] = "0" * 64
        raw = json.dumps(data).encode()
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError):
        bicep_artifacts.verify(directory, commit, digest)


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("action", ["package", "verify"])
def test_compiled_resource_property_copy_collision_is_rejected_even_with_valid_hashes(
        build, nested, action):
    directory, commit, _ = build
    resource = {
        "type": "Microsoft.Network/routeTables", "apiVersion": "2023-11-01",
        "name": "rt-control", "copy": {"name": "routes", "count": 3},
        "properties": {"copy": [{"name": "routes", "count": 7, "input": {"name": "inspect"}}]},
    }
    if nested:
        resource = {
            "type": "Microsoft.Resources/deployments", "apiVersion": "2022-09-01",
            "name": "site-network", "properties": {"template": {"resources": [resource]}}}
    path = directory / "main.json"
    template = json.loads(path.read_text())
    template["resources"] = [resource]
    path.write_text(json.dumps(template))
    if action == "package":
        with pytest.raises(ValueError, match="copy loop name collision: routes"):
            bicep_artifacts.package(directory, commit)
    else:
        manifest = json.loads((directory / bicep_artifacts.MANIFEST).read_text())
        manifest["files"]["main.json"] = hashlib.sha256(path.read_bytes()).hexdigest()
        raw = json.dumps(manifest).encode()
        (directory / bicep_artifacts.MANIFEST).write_bytes(raw)
        with pytest.raises(ValueError, match="copy loop name collision: routes"):
            bicep_artifacts.verify(directory, commit, hashlib.sha256(raw).hexdigest())


def test_copy_names_are_separate_between_resources_and_nested_templates(build):
    directory, commit, _ = build
    resource = {
        "type": "Microsoft.Network/routeTables", "apiVersion": "2023-11-01",
        "name": "rt-control", "copy": {"name": "workloadRouteTables", "count": 3},
        "properties": {"copy": [{"name": "routes", "count": 7, "input": {"name": "inspect"}}]},
    }
    template = {
        "$schema": "test-template", "resources": [{
            "type": "Microsoft.Resources/deployments", "apiVersion": "2022-09-01",
            "name": "network", "copy": {"name": "routes", "count": 1},
            "properties": {"template": {"resources": [
                resource, {**resource, "name": "rt-supervisory",
                           "copy": {"name": "otherRouteTables", "count": 3}}]}}}]}
    (directory / "main.json").write_text(json.dumps(template))
    digest = bicep_artifacts.package(directory, commit)
    assert bicep_artifacts.verify(directory, commit, digest)["commit"] == commit


@pytest.mark.parametrize("args", [
    ["az", "group", "create", "--name", "unexpected"],
    ["az", "vm", "create", "--name", "unexpected"],
    ["az", "role", "assignment", "create", "--role", "Owner"],
    ["az", "provider", "register", "--namespace", "Microsoft.Compute"],
    ["az", "rest", "--method", "PATCH", "--url", "https://management.azure.com/unexpected"],
    ["az", "rest", "--method=PATCH", "--url", "https://management.azure.com/unexpected"],
    ["az", "rest", "-mPATCH", "--url", "https://management.azure.com/unexpected"],
    ["az", "deployment", "sub", "create", "--template-uri", "https://example.invalid/template.json"],
])
def test_imperative_infrastructure_writes_fail_before_starting_any_process(monkeypatch, args):
    monkeypatch.setattr(lifecycle.shutil, "which", lambda *args: pytest.fail("No CLI process allowed"))
    with pytest.raises(ValueError, match="Bicep"):
        lifecycle.run(args)


def test_unreviewed_template_path_is_not_an_iac_bypass(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("TARGET_BICEP_DIRECTORY", raising=False)
    template = tmp_path / "unreviewed.bicep"
    template.write_text("")
    with pytest.raises(ValueError, match="Only repository Bicep"):
        lifecycle.guard_azure_command(["az", "deployment", "sub", "create", "--template-file", str(template)])


def test_bicep_deployment_and_exact_scope_cleanup_paths_remain_available(build, monkeypatch):
    directory, commit, digest = build
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", commit)
    monkeypatch.setenv("TARGET_BICEP_DIRECTORY", str(directory))
    monkeypatch.setenv("TARGET_BICEP_MANIFEST_SHA256", digest)
    lifecycle.guard_azure_command(["az", "deployment", "sub", "create",
                                  "--template-file", str(directory / "main.json")])
    lifecycle.guard_azure_command(["az", "resource", "delete", "--ids", "ownership-checked-by-caller"])
    lifecycle.guard_azure_command(["az", "rest", "--method", "GET", "--url", "https://management.azure.com/"])
