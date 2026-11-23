import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import MagicMock
import urllib.error
from urllib.parse import unquote

import pytest

import environment
import foundation_trial as trial
import lifecycle
import runner
import runner_guest


@pytest.fixture
def manifest():
    data = json.loads((lifecycle.ROOT / "config" / "deployment.example.json").read_text())
    now = datetime.now(timezone.utc)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    data.update(
        approvalReference="test-only-trial-approval", budgetContactEmails=["test@example.invalid"],
        budgetStartDate=start.isoformat(), budgetEndDate=(start + timedelta(days=32)).isoformat(),
        operatorGroupObjectId="11111111-2222-4333-8444-555555555555",
        administratorGroupObjectId="22222222-2222-4333-8444-555555555555",
        publisherObjectId="33333333-2222-4333-8444-555555555555",
        foundationTrial=dict(scope="foundation-only", plannedHours=8, planningAllowanceUsd=75,
                             hardCap=False, approvalReference="test-only-trial-approval",
                             workspaceAccessApprovalReference="test-only-workspace-access-approval",
                             workspaceNamingApprovalReference="test-only-naming-approval",
                             startBefore=(now + timedelta(hours=1)).isoformat(),
                             lossConfirmation=trial.CONFIRMATION))
    vault = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/rg-swutgt-retained-secrets"
             "/providers/Microsoft.KeyVault/vaults/kv-test")
    for role in ("hmi", "edge"):
        data[f"{role}SecretResourceId"] = f"{vault}/secrets/{role}-runtime"
        data[f"{role}SecretUri"] = f"https://kv-test.vault.azure.net/secrets/{role}-runtime/" + "a" * 32
    return data


@pytest.fixture
def operation(monkeypatch, manifest):
    monkeypatch.setattr(environment, "authorize_github", lambda: None)
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("TARGET_TRIAL_REFERENCE", "12345-1")
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", "a" * 40)
    monkeypatch.setenv("TARGET_FOUNDATION_TRIAL_JSON", json.dumps(manifest))


def test_trial_does_not_claim_full_lab_acceptance_or_relax_normal_gates(manifest, monkeypatch):
    before = copy.deepcopy(manifest)
    assert trial.gates(manifest) == before
    assert manifest == before
    assert all(value is False for value in manifest["prerequisites"].values())
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("Full path must block before Azure"))
    with pytest.raises(ValueError):
        lifecycle.preflight(manifest)


@pytest.mark.parametrize("damage", [None, "active-run", "other-attempt", "foreign-bootstrap",
                                  "active-foundation", "site-deployed", "foreign-approval",
                                  "existing-vm", "other-workspace", "missing-grant", "missing-token"])
@pytest.mark.parametrize("foundation_state", ["Failed", "Succeeded"])
def test_recovery_adopts_only_original_failed_foundation_without_vms_or_new_grants(
        manifest, operation, monkeypatch, damage, foundation_state):
    manifest.pop("foundationTrial")
    manifest["fullDeployment"] = {
        "workspaceGeneration": "12345-1", "resumeFoundationReference": "11111-1",
        "workspaceAccessApprovalReference": "test-only", "workspaceNamingApprovalReference": "test-only"}
    name = trial.workspace_name(manifest)
    workspace_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
                    f"/providers/Microsoft.OperationalInsights/workspaces/{name}")
    prior = {"provisioningState": foundation_state, "parameters": {k: {"value": v} for k, v in {
        "deploySite": False, "foundationWorkspaceName": name,
        "approvalReference": manifest["approvalReference"],
        "runtimeVaultResourceId": lifecycle.runtime_vault(manifest), "enableSentinel": False}.items()}}
    bootstrap = {"properties": {"provisioningState": "Succeeded", "outputs": {
        "workspaceId": {"value": workspace_id}, "runReference": {"value": "11111-1"},
        "approvalReference": {"value": manifest["approvalReference"]}}}}
    run = {"event": "workflow_dispatch", "head_branch": "main",
           "path": ".github/workflows/environment.yml", "status": "completed", "conclusion": "failure",
           "run_attempt": 1, "actor": {"id": 66653353}, "triggering_actor": {"id": 66653353},
           "repository": {"full_name": runner.REPO, "private": True}}
    if damage == "active-run":
        run["status"] = "in_progress"
    elif damage == "other-attempt":
        run["run_attempt"] = 2
    elif damage == "foreign-bootstrap":
        bootstrap["properties"]["outputs"]["runReference"]["value"] = "22222-1"
    elif damage == "active-foundation":
        prior["provisioningState"] = "Running"
    elif damage == "site-deployed":
        prior["parameters"]["deploySite"]["value"] = True
    monkeypatch.setenv("TARGET_RUN_READ_TOKEN", "test-only-read-token")
    if damage == "missing-token":
        monkeypatch.delenv("TARGET_RUN_READ_TOKEN")
    monkeypatch.setenv("GH_TOKEN", "test-only-runner-admin-token")
    def read_run(args, **kwargs):
        assert kwargs["env"]["GH_TOKEN"] == "test-only-read-token"
        return json.dumps(run)
    monkeypatch.setattr(lifecycle, "run", read_run)
    calls = []
    def azure(*args):
        calls.append(args)
        if args[:3] == ("deployment", "sub", "show"):
            return {"properties": prior} if args[-1] == "smwtarget-phase1" else bootstrap
        if args[:2] == ("group", "show"):
            return {"name": args[-1], "tags": {
                "managedBy": "smwtarget", "environment": "swutgt-phase1",
                "approval": "foreign" if damage == "foreign-approval" else manifest["approvalReference"]}}
        if args[:2] == ("vm", "list"):
            return [{"name": "existing"}] if damage == "existing-vm" else []
        if args[:3] == ("monitor", "log-analytics", "workspace"):
            return [{"id": workspace_id + ("-foreign" if damage == "other-workspace" else "")}]
        pytest.fail(f"No creation, mutation or permission changes allowed: {args}")
    monkeypatch.setattr(lifecycle, "az", azure)
    monkeypatch.setattr(trial, "workspace_access_ready", lambda scope: damage != "missing-grant")
    before = copy.deepcopy(manifest)
    if damage:
        with pytest.raises(ValueError, match="recovery"):
            trial.assert_resumable_foundation(manifest)
    else:
        assert trial.assert_resumable_foundation(manifest) == workspace_id
    assert manifest == before

@pytest.mark.parametrize("length,allowed", [(256, True), (257, False)])
def test_trial_approval_tag_length_is_checked_before_creation(manifest, length, allowed):
    manifest["approvalReference"] = "a" * length
    if allowed:
        assert trial.gates(manifest) is manifest
    else:
        with pytest.raises(ValueError, match="256"):
            trial.gates(manifest)
        assert trial.gates(manifest, cleanup=True) is manifest


def test_disabled_gateway_protocol_defaults_do_not_claim_human_vpn_is_enabled():
    trial.assert_human_vpn_disabled([{"vpnClientConfiguration": {
        "radiusServers": [], "vngClientConnectionConfigurations": [],
        "vpnAuthenticationTypes": [], "vpnClientIpsecPolicies": [],
        "vpnClientProtocols": ["OpenVPN", "IkeV2"],
        "vpnClientRevokedCertificates": [], "vpnClientRootCertificates": [],
    }}])
    trial.assert_human_vpn_disabled([{"vpnClientConfiguration": None}])


@pytest.mark.parametrize("setting", [
    {"vpnClientAddressPool": {"addressPrefixes": ["10.250.0.0/24"]}},
    {"vpnAuthenticationTypes": ["AAD"]}, {"aadTenant": "https://tenant.invalid"},
    {"vpnClientRootCertificates": [{"name": "test"}]}, {"radiusServerAddress": "10.0.0.1"},
    {"vngClientConnectionConfigurations": [{"name": "test"}]}, {"vpnClientProtocols": ["SSTP"]},
])
def test_trial_rejects_human_vpn_configuration_even_with_default_protocols(setting):
    configuration = {"vpnClientProtocols": ["OpenVPN", "IkeV2"], **setting}
    with pytest.raises(RuntimeError, match="remain disabled"):
        trial.assert_human_vpn_disabled([{"vpnClientConfiguration": configuration}])


@pytest.mark.parametrize("change", ["expired", "scope", "allowance", "hours", "loss", "cap",
                                  "approval", "sentinel", "recipient", "context", "budget-dates"])
def test_trial_rejects_missing_or_broader_approval(manifest, change):
    fields = {
        "expired": ("startBefore", "2020-01-01T00:00:00Z"),
        "scope": ("scope", "full-site"), "allowance": ("planningAllowanceUsd", 1500),
        "hours": ("plannedHours", 24), "loss": ("lossConfirmation", ""),
        "cap": ("hardCap", True), "approval": ("approvalReference", ""),
    }
    if change in fields:
        key, value = fields[change]
        manifest["foundationTrial"][key] = value
    elif change == "sentinel":
        manifest["enableSentinel"] = True
    elif change == "recipient":
        manifest["budgetContactEmails"] = []
    elif change == "context":
        manifest["resourceGroups"] = ["rg-not-approved"]
    else:
        manifest["budgetEndDate"] = manifest["budgetStartDate"]
    with pytest.raises(ValueError):
        trial.gates(manifest)


@pytest.mark.parametrize("action", ["deploy", "plan", "anything"])
def test_trial_cannot_invoke_full_vm_or_other_actions(manifest, monkeypatch, action):
    monkeypatch.setattr(lifecycle, "preflight", lambda *args, **kwargs: pytest.fail("Not a foundation action"))
    with pytest.raises(ValueError, match="cannot deploy"):
        lifecycle.deploy(manifest, action, foundation_trial=True)


@pytest.mark.parametrize("trial_mode", [False, True])
def test_trial_forces_human_vpn_off_without_changing_normal_defaults_or_inputs(
        manifest, operation, monkeypatch, tmp_path, trial_mode):
    calls = []
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(lifecycle, "preflight", lambda *args, **kwargs: calls.append(kwargs))
    monkeypatch.setattr(lifecycle, "compile_bicep", lambda: None)
    monkeypatch.setattr(lifecycle, "bicep_template", lambda *args: Path("main.json"))
    monkeypatch.setattr(lifecycle, "parameters", lambda *args: {"parameters": {"deploySite": {"value": False}}})
    monkeypatch.setattr(lifecycle, "outputs", lambda *args: {})
    payloads = []

    def azure(*args):
        if args[:3] == ("deployment", "sub", "create"):
            payloads.append(json.loads(Path(args[args.index("--parameters") + 1][1:]).read_text()))
        return False

    monkeypatch.setattr(lifecycle, "az", azure)
    before = copy.deepcopy(manifest)
    lifecycle.deploy(manifest, "foundation", foundation_trial=trial_mode)
    assert calls == [{"foundation_trial": True} if trial_mode else {}]
    expected = {"deploySite": {"value": False}}
    if trial_mode:
        expected.update(enableHumanVpn={"value": False}, foundationTrialReference={"value": "12345-1"})
    assert payloads[0]["parameters"] == expected
    assert manifest == before


@pytest.mark.parametrize("history,exists", [(True, False), (False, True)])
def test_trial_rejects_repeat_approval_or_existing_environment(manifest, monkeypatch, history, exists):
    def azure(*args):
        return [{"name": trial.deployment_name(manifest)}] if args[:3] == ("deployment", "sub", "list") and history else (
            [] if args[:3] == ("deployment", "sub", "list") else exists)
    monkeypatch.setattr(lifecycle, "az", azure)
    with pytest.raises(ValueError, match="single-use|absent"):
        trial.assert_fresh(manifest)


def test_admission_survives_first_deployment_failure_for_independent_cleanup(
        manifest, operation, monkeypatch, tmp_path):
    output = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setattr(trial, "prepare", lambda path: manifest)
    monkeypatch.setattr(trial, "bootstrap_workspace", lambda data: None)
    def failed(*args, **kwargs):
        raise RuntimeError("Partial ARM deployment failure")
    monkeypatch.setattr(lifecycle, "deploy", failed)
    trial.admit(tmp_path / "manifest.json")
    with pytest.raises(RuntimeError, match="Partial"):
        trial.create(tmp_path / "manifest.json")
    assert output.read_text() == "admitted=12345-1\n"


@pytest.fixture
def staged_workspace(manifest, operation, monkeypatch):
    workspace_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
                    "/providers/Microsoft.OperationalInsights/workspaces/" + trial.workspace_name(manifest))
    state = {
        "history": [{"name": trial.workspace_bootstrap_name(manifest)}],
        "bootstrap": {"properties": {"provisioningState": "Succeeded", "outputs": {
            "workspaceId": {"value": workspace_id}, "runReference": {"value": "12345-1"},
            "approvalReference": {"value": manifest["approvalReference"]}}}},
        "group": {"name": lifecycle.GROUPS[1], "tags": {
            "managedBy": "smwtarget", "environment": "swutgt-phase1",
            "foundationTrial": "12345-1", "approval": manifest["approvalReference"]}},
        "resources": [{"id": workspace_id}],
    }
    def azure(*args):
        if args[:3] == ("deployment", "sub", "list"):
            return state["history"]
        if args[:3] == ("deployment", "sub", "show"):
            return state["bootstrap"]
        if args[:2] == ("group", "exists"):
            return args[-1] == lifecycle.GROUPS[1]
        if args[:2] == ("group", "show"):
            return state["group"]
        if args[:2] == ("resource", "list"):
            return state["resources"]
        pytest.fail(f"Unexpected Azure call: {args}")
    monkeypatch.setattr(lifecycle, "az", azure)
    return state, workspace_id


def test_workspace_stage_can_continue_only_same_admitted_attempt(manifest, staged_workspace):
    state, workspace_id = staged_workspace
    with pytest.raises(ValueError, match="single-use"):
        trial.assert_fresh(manifest)
    assert trial.assert_fresh(manifest, workspace_bootstrapped=True) == workspace_id
    state["history"].append({"name": trial.deployment_name(manifest)})
    with pytest.raises(ValueError, match="single-use"):
        trial.assert_fresh(manifest, workspace_bootstrapped=True)


@pytest.mark.parametrize("mismatch", ["run", "approval", "inventory", "failed-bootstrap"])
def test_workspace_stage_rejects_foreign_or_partial_environment(manifest, staged_workspace, mismatch):
    state, workspace_id = staged_workspace
    if mismatch == "run":
        state["bootstrap"]["properties"]["outputs"]["runReference"]["value"] = "999-1"
    elif mismatch == "approval":
        state["group"]["tags"]["approval"] = "unrelated"
    elif mismatch == "inventory":
        state["resources"].append({"id": workspace_id + "-other"})
    else:
        state["bootstrap"]["properties"]["provisioningState"] = "Failed"
    with pytest.raises(ValueError):
        trial.assert_fresh(manifest, workspace_bootstrapped=True)


def test_full_workspace_generation_preserves_old_recoverable_evidence(manifest, monkeypatch):
    manifest.pop("foundationTrial")
    manifest["fullDeployment"] = {
        "workspaceGeneration": "12345-1",
        "workspaceAccessApprovalReference": "test-only-full-workspace-approval",
        "workspaceNamingApprovalReference": "test-only-full-generation-approval",
    }
    previous = trial.workspace_name(manifest)
    manifest["fullDeployment"]["workspaceGeneration"] = "12346-1"
    current = trial.workspace_name(manifest)
    assert current != previous
    prefix = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
              "/providers/Microsoft.OperationalInsights/workspaces/")
    inventory = {"value": [{"id": prefix + previous}]}
    monkeypatch.setattr(lifecycle, "az", lambda *args: inventory)
    lifecycle.assert_no_recoverable_workspaces(current)
    inventory["value"].append({"id": prefix + current})
    with pytest.raises(RuntimeError, match="Fresh rebuild blocked"):
        lifecycle.assert_no_recoverable_workspaces(current)


def test_full_workspace_staging_requires_same_run_and_single_workspace(manifest, staged_workspace):
    state, _ = staged_workspace
    manifest.pop("foundationTrial")
    manifest["fullDeployment"] = {
        "workspaceGeneration": "12345-1",
        "workspaceAccessApprovalReference": "test-only-full-workspace-approval",
        "workspaceNamingApprovalReference": "test-only-full-generation-approval",
    }
    workspace_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
                    "/providers/Microsoft.OperationalInsights/workspaces/" + trial.workspace_name(manifest))
    state["history"] = [{"name": trial.workspace_bootstrap_name(manifest)}]
    state["bootstrap"]["properties"]["outputs"]["workspaceId"]["value"] = workspace_id
    state["group"]["tags"].pop("foundationTrial")
    state["group"]["tags"]["targetRun"] = "12345-1"
    state["resources"] = [{"id": workspace_id}]
    assert trial.assert_fresh(manifest, workspace_bootstrapped=True) == workspace_id
    with pytest.raises(ValueError, match="single-use"):
        trial.assert_fresh(manifest)
    state["resources"].append({"id": workspace_id + "-foreign"})
    with pytest.raises(ValueError, match="single workspace"):
        trial.assert_fresh(manifest, workspace_bootstrapped=True)


def test_full_bootstrap_waits_for_workspace_authorization_before_foundation(
        manifest, operation, monkeypatch, tmp_path):
    manifest.pop("foundationTrial")
    manifest["fullDeployment"] = {
        "workspaceGeneration": "12345-1",
        "workspaceAccessApprovalReference": "test-only-full-workspace-approval",
        "workspaceNamingApprovalReference": "test-only-full-generation-approval",
        "sentinelAccessApprovalReference": "test-only-data-group-sentinel-approval",
    }
    manifest["enableSentinel"] = True
    key = tmp_path / "test.pub"
    key.write_text("test-only-public-key")
    manifest["sshPublicKeyPath"] = str(key)
    before = copy.deepcopy(manifest)
    sequence, payloads = [], []
    monkeypatch.setattr(runner, "prepare", lambda *args: manifest)
    monkeypatch.setattr(lifecycle, "preparation_gates", lambda data: sequence.append("full-gates"))
    monkeypatch.setattr(trial, "assert_fresh", lambda *args, **kwargs: "test-workspace")
    monkeypatch.setattr(lifecycle, "bicep_template", lambda name: Path(name + ".json"))
    def azure(*args):
        assert args[:3] == ("deployment", "sub", "create")
        payloads.append(json.loads(Path(args[args.index("--parameters") + 1][1:]).read_text()))
        sequence.append("workspace")
    monkeypatch.setattr(lifecycle, "az", azure)
    attempts = iter([False, True, True])
    def authorization(*args, **kwargs):
        assert kwargs == {"effective": True}
        ready = next(attempts)
        sequence.append("authorized" if ready else "waiting")
        return ready
    monkeypatch.setattr(trial, "workspace_access_ready", authorization)
    sentinel_attempts = iter([False, True])
    def sentinel_authorization(**kwargs):
        assert kwargs == {"effective": True}
        ready = next(sentinel_attempts)
        sequence.append("sentinel-authorized" if ready else "sentinel-waiting")
        return ready
    monkeypatch.setattr(trial, "sentinel_access_ready", sentinel_authorization)
    monkeypatch.setattr(trial.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(lifecycle, "deploy", lambda data, action: sequence.append(action))
    monkeypatch.setattr(lifecycle, "outputs", lambda: {"foundation": {}})
    monkeypatch.setattr(runner, "cloud_init", lambda foundation: "test-only-cloud-init")
    monkeypatch.setattr(runner, "deploy_template", lambda *args: sequence.append("runner"))
    monkeypatch.setattr(runner, "command_deployment", lambda *args: sequence.append("ready"))
    runner.create(tmp_path / "manifest.json", tmp_path / "context.json")
    assert sequence == ["full-gates", "workspace", "waiting", "full-gates", "authorized",
                        "sentinel-waiting", "full-gates", "authorized", "sentinel-authorized",
                        "foundation", "runner", "ready"]
    values = payloads[0]["parameters"]
    assert values["fullDeploymentReference"]["value"] == "12345-1"
    assert values["foundationTrialReference"]["value"] == ""
    assert manifest == before


@pytest.mark.parametrize("scope", ["workspace", "subscription"])
def test_workspace_access_gate_requires_exact_scope_and_one_action(monkeypatch, scope):
    workspace = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/data/providers/Microsoft.OperationalInsights/workspaces/test"
    grant = {"scope": workspace if scope == "workspace" else f"/subscriptions/{lifecycle.SUBSCRIPTION}",
             "principalId": "6892a1c3-916a-4ea4-8b2c-8950f8980bac",
             "roleDefinitionId": trial.workspace_role_id()}
    permissions = [{"actions": ["Microsoft.OperationalInsights/workspaces/sharedKeys/action"],
                    "notActions": [], "dataActions": [], "notDataActions": [],
                    "condition": None, "conditionVersion": None}]
    monkeypatch.setattr(lifecycle, "az", lambda *args: (
        [grant] if args[:3] == ("role", "assignment", "list") else [{"permissions": permissions}]))
    assert trial.workspace_access_ready(workspace) == (scope == "workspace")
    if scope == "workspace":
        permissions[0]["condition"] = "unexpected"
        with pytest.raises(ValueError, match="only the approved"):
            trial.workspace_access_ready(workspace)
        permissions[0]["condition"] = None
        permissions[0]["actions"].append("*")
        with pytest.raises(ValueError, match="only the approved"):
            trial.workspace_access_ready(workspace)


def test_missing_workspace_grant_times_out_without_foundation_continuation(
        manifest, operation, monkeypatch):
    monkeypatch.setattr(lifecycle, "az", lambda *args: None)
    monkeypatch.setattr(lifecycle, "bicep_template", lambda name: Path(name + ".json"))
    monkeypatch.setattr(trial, "assert_fresh", lambda *args, **kwargs: "test-workspace")
    monkeypatch.setattr(trial, "workspace_access_ready", lambda scope, **kwargs: False)
    clock = iter([0, 1201])
    monkeypatch.setattr(trial.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(trial.time, "sleep", lambda seconds: pytest.fail("Deadline already expired"))
    with pytest.raises(RuntimeError, match="no foundation continuation"):
        trial.bootstrap_workspace(manifest)


def test_assignment_metadata_alone_cannot_pass_effective_access_gate(monkeypatch):
    workspace = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/data/providers/Microsoft.OperationalInsights/workspaces/test"
    permissions = [{"actions": ["Microsoft.OperationalInsights/workspaces/sharedKeys/action"],
                    "notActions": [], "dataActions": [], "notDataActions": []}]
    effective = {"value": []}
    calls = []
    def azure(*args):
        calls.append(args)
        if args[0] == "rest":
            return effective
        if args[:3] == ("role", "definition", "list"):
            return [{"permissions": permissions}]
        return [{"scope": workspace, "principalId": "6892a1c3-916a-4ea4-8b2c-8950f8980bac",
                 "roleDefinitionId": trial.workspace_role_id()}]
    monkeypatch.setattr(lifecycle, "az", azure)
    assert trial.workspace_access_ready(workspace) is True
    assert trial.workspace_access_ready(workspace, effective=True) is False
    effective["value"] = permissions
    assert trial.workspace_access_ready(workspace, effective=True) is True
    assert all("sharedKeys" not in " ".join(call) for call in calls)
    inventories = [call for call in calls if call[:3] == ("role", "assignment", "list")]
    assert inventories and all(call[-4:] == (
        "--fill-principal-name", "false", "--fill-role-definition-name", "false") for call in inventories)


@pytest.mark.parametrize("scope", ["data", "subscription", "site"])
def test_sentinel_solution_gate_rejects_wrong_scope_broad_roles_and_ineffective_access(monkeypatch, scope):
    subscription = f"/subscriptions/{lifecycle.SUBSCRIPTION}"
    data = f"{subscription}/resourceGroups/{lifecycle.GROUPS[1]}"
    grant = {"scope": {"data": data, "subscription": subscription,
                       "site": f"{subscription}/resourceGroups/{lifecycle.GROUPS[0]}"}[scope],
             "principalId": "6892a1c3-916a-4ea4-8b2c-8950f8980bac",
             "roleDefinitionId": trial.sentinel_role_id()}
    permissions = [{"actions": ["Microsoft.OperationsManagement/solutions/write"],
                    "notActions": [], "dataActions": [], "notDataActions": []}]
    effective = {"value": []}
    def azure(*args):
        if args[0] == "rest":
            assert args[args.index("--url") + 1].startswith(f"https://management.azure.com{data}/")
            return effective
        if args[:3] == ("role", "definition", "list"):
            return [{"permissions": permissions}]
        assert args[args.index("--scope") + 1] == data
        return [grant]
    monkeypatch.setattr(lifecycle, "az", azure)
    assert trial.sentinel_access_ready() == (scope == "data")
    assert trial.sentinel_access_ready(effective=True) is False
    if scope == "data":
        effective["value"] = copy.deepcopy(permissions)
        assert trial.sentinel_access_ready(effective=True) is True
        permissions[0]["actions"].append("Microsoft.OperationsManagement/solutions/delete")
        with pytest.raises(ValueError, match="only the approved single action"):
            trial.sentinel_access_ready()


def test_sentinel_grant_requires_its_own_explicit_scope_approval(manifest, monkeypatch):
    manifest.pop("foundationTrial")
    manifest["enableSentinel"] = True
    manifest["fullDeployment"] = {
        "workspaceGeneration": "12345-1",
        "workspaceAccessApprovalReference": "test-only-workspace-approval",
        "workspaceNamingApprovalReference": "test-only-naming-approval",
    }
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No Azure before scope approval"))
    with pytest.raises(ValueError, match="data-group-only Sentinel"):
        trial.bootstrap_workspace(manifest)


def test_workspace_grant_needs_separate_key_action_approval(manifest, monkeypatch):
    del manifest["foundationTrial"]["workspaceAccessApprovalReference"]
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No Azure before explicit key-action approval"))
    with pytest.raises(ValueError, match="Explicit workspace-only"):
        trial.bootstrap_workspace(manifest)
    with pytest.raises(ValueError, match="Explicit workspace-only"):
        trial.grant_workspace_access(manifest, "12345-1")


@pytest.mark.parametrize("foreign", [False, True])
def test_cleanup_after_expiry_requires_exact_run_owned_groups(
        manifest, operation, monkeypatch, tmp_path, foreign):
    manifest["foundationTrial"]["startBefore"] = "2020-01-01T00:00:00Z"
    monkeypatch.setenv("TARGET_FOUNDATION_TRIAL_JSON", json.dumps(manifest))
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    def azure(*args):
        if args[1] == "exists":
            return True
        return dict(name=args[-1], tags=dict(
            managedBy="smwtarget", environment="swutgt-phase1",
            foundationTrial="999-1" if foreign else "12345-1"))
    monkeypatch.setattr(lifecycle, "az", azure)
    calls = []
    monkeypatch.setattr(lifecycle, "destroy", lambda *args: calls.append(args))
    if foreign:
        with pytest.raises(ValueError, match="another run"):
            trial.cleanup()
        assert not calls
    else:
        trial.cleanup()
        assert calls == [(manifest, trial.CONFIRMATION)]
        assert json.loads((tmp_path / ".local" / "foundation-trial-cleanup.json").read_text())[
            "managedGroupsAndBudgetVerifiedAbsent"] is True


def test_cleanup_retry_can_remove_original_attempt_without_authorizing_new_creation(
        manifest, operation, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    def azure(*args):
        if args[:2] == ("group", "exists"):
            return True
        return dict(name=args[-1], tags=dict(
            managedBy="smwtarget", environment="swutgt-phase1", foundationTrial="12345-1"))
    monkeypatch.setattr(lifecycle, "az", azure)
    calls = []
    monkeypatch.setattr(lifecycle, "destroy", lambda *args: calls.append(args))
    trial.cleanup()
    assert len(calls) == 1
    receipt = json.loads((tmp_path / ".local" / "foundation-trial-cleanup.json").read_text())
    assert receipt["runReference"] == "12345-1"
    assert receipt["cleanupAttempt"] == "12345-2"


@pytest.mark.parametrize("reference", ["", "98765-1", "12345-2"])
def test_cleanup_cannot_guess_or_borrow_another_admission(operation, monkeypatch, reference):
    monkeypatch.setenv("TARGET_TRIAL_REFERENCE", reference)
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No unadmitted cleanup reads or writes"))
    with pytest.raises(ValueError, match="admitted attempt"):
        trial.cleanup()


@pytest.fixture
def guest(tmp_path, monkeypatch):
    config = dict(privateHosts=["owned.blob.core.windows.net", "owned.documents.azure.com",
                                "owned.search.windows.net"],
                  publisherUrls={
                      "blob": "https://owned.blob.core.windows.net/context-versions?restype=container&comp=list",
                      "cosmos": "https://owned.documents.azure.com/dbs/target/colls/context",
                      "search": "https://owned.search.windows.net/indexes?api-version=2023-11-01"})
    (tmp_path / "config.json").write_text(json.dumps(config))
    monkeypatch.setattr(runner_guest, "HOME", tmp_path)
    monkeypatch.setattr(runner_guest.socket, "getaddrinfo", lambda *args, **kwargs: [(0, 0, 0, "", ("10.60.2.4", 443))])
    monkeypatch.setattr(runner_guest.socket, "create_connection", lambda *args, **kwargs: MagicMock())
    monkeypatch.setattr(runner_guest.ssl, "create_default_context", lambda: MagicMock())
    monkeypatch.setenv("TARGET_VERIFICATION_TOKENS", json.dumps(
        {name: "test-private-token-" + name for name in config["publisherUrls"]}))
    opener = MagicMock()
    opener.open.return_value.__enter__.return_value.status = 200
    monkeypatch.setattr(runner_guest.urllib.request, "build_opener", lambda *args: opener)
    return opener


@pytest.fixture
def manual_operation(operation, monkeypatch):
    monkeypatch.setenv("TARGET_TRIAL_REFERENCE", "98765-1")
    monkeypatch.setenv("TARGET_LOSS_CONFIRMATION", trial.CONFIRMATION)
    original = dict(id=98765, event="workflow_dispatch", path=".github/workflows/environment.yml",
                    head_branch="main", status="completed", run_attempt=1,
                    repository=dict(full_name=runner.REPO, private=True), actor=dict(id=66653353))
    monkeypatch.setattr(lifecycle, "run", lambda *args: json.dumps(original))
    return original


@pytest.mark.parametrize("change", ["confirmation", "reference", "active", "repository", "actor", "attempt"])
def test_manual_fallback_rejects_unconfirmed_foreign_or_active_runs(manual_operation, monkeypatch, change):
    if change == "confirmation":
        monkeypatch.setenv("TARGET_LOSS_CONFIRMATION", "")
    elif change == "reference":
        monkeypatch.setenv("TARGET_TRIAL_REFERENCE", "98765")
    elif change == "active":
        manual_operation["status"] = "in_progress"
    elif change == "repository":
        manual_operation["repository"]["full_name"] = "someone/else"
    elif change == "actor":
        manual_operation["actor"]["id"] = 1
    else:
        manual_operation["run_attempt"] = 0
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No Azure access for invalid manual input"))
    with pytest.raises(ValueError):
        trial.cleanup(manual=True)


@pytest.mark.parametrize("foreign", [False, True])
def test_manual_fallback_after_expiry_only_deletes_original_trial_tags(
        manifest, manual_operation, monkeypatch, tmp_path, foreign):
    manifest["foundationTrial"]["startBefore"] = "2020-01-01T00:00:00Z"
    monkeypatch.setenv("TARGET_FOUNDATION_TRIAL_JSON", json.dumps(manifest))
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    def azure(*args):
        if args[:2] == ("group", "exists"):
            return True
        return dict(name=args[-1], tags=dict(
            managedBy="smwtarget", environment="swutgt-phase1",
            foundationTrial="other-1" if foreign else "98765-1"))
    monkeypatch.setattr(lifecycle, "az", azure)
    calls = []
    monkeypatch.setattr(lifecycle, "destroy", lambda *args: calls.append(args))
    if foreign:
        with pytest.raises(ValueError, match="another run"):
            trial.cleanup(manual=True)
        assert not calls
    else:
        trial.cleanup(manual=True)
        assert len(calls) == 1
        receipt = json.loads((tmp_path / ".local" / "foundation-trial-cleanup.json").read_text())
        assert receipt["runReference"] == "98765-1"
        assert receipt["manualFallback"] is True


def test_private_checks_require_real_authenticated_scoped_reads_without_printing_tokens(guest, capsys):
    runner_guest.verify_foundation()
    requests = [call.args[0] for call in guest.open.call_args_list]
    assert len(requests) == 3
    assert requests[0].headers["Authorization"] == "Bearer test-private-token-blob"
    assert unquote(requests[1].headers["Authorization"]) == "type=aad&ver=1.0&sig=test-private-token-cosmos"
    assert requests[1].full_url.endswith("/dbs/target/colls/context")
    assert "test-private-token" not in capsys.readouterr().out


@pytest.mark.parametrize("failure", [None, "disconnected", "guest", "missing-firewall-route"])
def test_foundation_receipt_requires_tunnel_guest_reads_and_effective_network(
        manifest, operation, guest, monkeypatch, tmp_path, capsys, failure):
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    key = tmp_path / "test.pub"
    key.write_text("test-only-ssh-public-key")
    manifest["sshPublicKeyPath"] = str(key)
    monkeypatch.setattr(trial, "prepare", lambda path: manifest)
    sequence = []
    monkeypatch.setattr(trial, "bootstrap_workspace", lambda data: sequence.append("workspace"))
    monkeypatch.setattr(lifecycle, "deploy", lambda *args, **kwargs: sequence.append("foundation"))
    monkeypatch.setattr(lifecycle, "outputs", lambda name: {"foundation": {"test": True}})
    monkeypatch.setattr(runner, "cloud_init", lambda *args, **kwargs: "test-only-cloud-init")
    monkeypatch.setattr(runner, "command_deployment", lambda *args: sequence.append("ready"))
    clock = iter([0, 901])
    monkeypatch.setattr(trial.time, "monotonic", lambda: next(clock))
    nsg_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
              "/providers/Microsoft.Network/networkSecurityGroups/nsg-management")
    payloads = []
    def template(name, deployment_name, values):
        payloads.append((name, values))
        if name == "runner-command.bicep":
            monkeypatch.setenv("TARGET_VERIFICATION_TOKENS", json.dumps(values["verificationTokens"]))
            runner_guest.verify_foundation()
            sequence.append("publisher-reads")
    monkeypatch.setattr(runner, "deploy_template", template)
    def azure(*args):
        if args[:3] == ("network", "vnet-gateway", "list"):
            return [{"vpnClientConfiguration": {"vpnClientProtocols": ["OpenVPN", "IkeV2"],
                                                "vpnAuthenticationTypes": []}}]
        if args[:3] == ("network", "vpn-connection", "list"):
            return [{"connectionStatus": "Disconnected" if failure == "disconnected" else "Connected"}]
        if args[:2] == ("account", "get-access-token"):
            audience = args[-1]
            name = {"https://storage.azure.com/": "blob", "https://cosmos.azure.com": "cosmos",
                    "https://search.azure.com": "search"}[audience]
            return {"accessToken": "test-private-token-" + name}
        if args[:3] == ("vm", "run-command", "show"):
            return {"instanceView": {"executionState": "Failed" if failure == "guest" else "Succeeded",
                                     "exitCode": 1 if failure == "guest" else 0}}
        if args[:3] == ("network", "nsg", "show"):
            return {"id": nsg_id, "securityRules": [
                {"name": "deny-inbound", "access": "Deny"},
                {"name": "deny-other-outbound", "access": "Deny"}]}
        if args[:3] == ("network", "nic", "list-effective-nsg"):
            return {"value": [{"networkSecurityGroup": {"id": nsg_id}}]}
        if args[:3] == ("network", "nic", "show-effective-route-table"):
            prefixes = ["0.0.0.0/0", "10.50.0.0/16", "10.60.0.0/16", "10.250.0.0/24"]
            if failure == "missing-firewall-route":
                prefixes.remove("10.60.0.0/16")
            return {"value": [{"state": "Active", "addressPrefix": [prefix],
                              "nextHopType": "VirtualAppliance", "nextHopIpAddress": ["10.50.0.4"]}
                             for prefix in prefixes]}
        pytest.fail(f"Unexpected Azure request: {args}")
    monkeypatch.setattr(lifecycle, "az", azure)
    receipt = tmp_path / ".local" / "foundation-trial-receipt.json"
    if failure:
        with pytest.raises(RuntimeError, match={
                "disconnected": "did not connect", "guest": "verification failed",
                "missing-firewall-route": "required effective firewall route"}[failure]):
            trial.create(tmp_path / "manifest.json")
        assert not receipt.exists()
    else:
        trial.create(tmp_path / "manifest.json")
        assert sequence == ["workspace", "foundation", "ready", "publisher-reads"]
        result = json.loads(receipt.read_text())
        assert result["privateDnsTlsAndPublisherReads"] == "passed"
        assert result["liveUtilityAcceptance"] is False
        assert len(guest.open.call_args_list) == 3
    output = capsys.readouterr().out
    assert "test-private-token" not in output
    assert all("test-private-token" not in json.dumps(values)
               for name, values in payloads if name == "runner.bicep")


@pytest.mark.parametrize("addresses", [[], [(0, 0, 0, "", ("20.1.2.3", 443))]])
def test_guest_rejects_missing_or_public_dns_before_publisher_requests(guest, monkeypatch, addresses):
    monkeypatch.setattr(runner_guest.socket, "getaddrinfo", lambda *args, **kwargs: addresses)
    with pytest.raises(RuntimeError, match="private endpoint subnet"):
        runner_guest.verify_foundation()
    guest.open.assert_not_called()


def test_guest_rejects_invalid_tls_before_publisher_requests(guest, monkeypatch):
    context = MagicMock()
    context.wrap_socket.side_effect = runner_guest.ssl.SSLCertVerificationError("untrusted endpoint")
    monkeypatch.setattr(runner_guest.ssl, "create_default_context", lambda: context)
    with pytest.raises(runner_guest.ssl.SSLCertVerificationError):
        runner_guest.verify_foundation()
    guest.open.assert_not_called()


@pytest.mark.parametrize("status", [302, 401, 403, 500])
def test_publisher_errors_are_not_reported_as_acceptance_or_echoed_with_tokens(guest, status):
    guest.open.side_effect = urllib.error.HTTPError(
        "https://owned", status, "test-private-token-must-not-be-echoed", None, None)
    with pytest.raises(RuntimeError, match=f"HTTP {status}") as error:
        runner_guest.verify_foundation()
    assert "test-private-token" not in str(error.value)
