import base64
import copy
import json
import os
import re
from threading import Timer
import uuid
from pathlib import Path

import pytest

import bootstrap
import lifecycle
import site_power
from publish_context import validate

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("winerror", [5, 32, 33])
def test_power_receipt_retries_transient_windows_reader_lock(monkeypatch, tmp_path, winerror):
    path = tmp_path / "watchdog.json"
    path.write_text('{"status":"old"}', encoding="utf-8")
    replace = os.replace
    waits = []

    def blocked_once(*args, **kwargs):
        if not waits:
            assert json.loads(path.read_text()) == {"status": "old"}
            error = PermissionError("Temporary Windows reader lock")
            error.winerror = winerror
            raise error
        return replace(*args, **kwargs)

    monkeypatch.setattr(site_power.os, "replace", blocked_once)
    monkeypatch.setattr(site_power, "sleep", waits.append)
    site_power.save(path, {"status": "armed"})
    assert json.loads(path.read_text()) == {"status": "armed"}
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("winerror", [None, 5, 13])
def test_power_receipt_write_failure_remains_explicit_and_preserves_old_receipt(
        monkeypatch, tmp_path, winerror):
    path = tmp_path / "watchdog.json"
    path.write_text('{"status":"old"}', encoding="utf-8")
    waits = []
    error = PermissionError("Persistent write failure")
    if winerror is not None:
        error.winerror = winerror

    def blocked(*args, **kwargs):
        raise error

    monkeypatch.setattr(site_power.os, "replace", blocked)
    monkeypatch.setattr(site_power, "sleep", waits.append)
    with pytest.raises(PermissionError) as caught:
        site_power.save(path, {"status": "armed"})
    assert caught.value is error
    assert sum(waits) <= 1.01
    assert bool(waits) == (winerror == 5)
    assert json.loads(path.read_text()) == {"status": "old"}
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.skipif(os.name != "nt", reason="Requires actual Windows reader sharing semantics")
def test_power_receipt_survives_actual_temporary_windows_read_handle(tmp_path):
    path = tmp_path / "watchdog.json"
    path.write_text('{"status":"old"}', encoding="utf-8")
    reader = path.open("r", encoding="utf-8")
    release = Timer(0.1, reader.close)
    release.start()
    try:
        site_power.save(path, {"status": "armed"})
    finally:
        reader.close()
        release.join()
    assert json.loads(path.read_text()) == {"status": "armed"}


@pytest.fixture
def power_site(monkeypatch, tmp_path):
    data = manifest()
    data["approvalReference"] = "test-only-power-mode"
    tags = {"managedBy": "smwtarget", "environment": lifecycle.CONFIG["environment"],
            "approval": data["approvalReference"]}
    prefix = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
              "/providers/Microsoft.Compute/virtualMachines/")
    vms = [{"name": "vm-tgt-" + role, "id": prefix + "vm-tgt-" + role,
            "tags": tags.copy(), "identity": {"principalId": str(uuid.uuid4())}}
           for role in site_power.ROLES]
    states = {vm["id"]: "PowerState/running" for vm in vms}
    states[prefix + "vm-tgt-operator"] = "PowerState/stopped"
    changes = []
    control = {"failOnce": False, "ignoreChange": False, "transitions": False,
               "observedTransitions": [], "nestedView": False}
    ticks = iter(range(10000))
    monkeypatch.setattr(site_power, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(site_power, "sleep", lambda _: None)
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(lifecycle, "context", lambda: {"user": {"type": "user"}})
    def azure(*args):
        if args[:2] == ("group", "show"):
            return {"name": lifecycle.GROUPS[0], "tags": tags}
        if args[:2] == ("vm", "list"):
            return vms
        identifier = args[args.index("--ids") + 1]
        if args[:2] == ("vm", "get-instance-view"):
            current = states[identifier]
            if control["transitions"] and current in ("PowerState/starting", "PowerState/deallocating"):
                control["observedTransitions"].append(current)
                states[identifier] = ("PowerState/running" if current == "PowerState/starting"
                                      else "PowerState/deallocated")
            view = {"statuses": [{"code": current}]}
            return {"instanceView": view} if control["nestedView"] else view
        assert args[:2] in (("vm", "start"), ("vm", "deallocate"))
        assert "--no-wait" in args
        if control["failOnce"] and identifier.endswith("vm-tgt-hmi"):
            control["failOnce"] = False
            raise RuntimeError("Test interrupted power operation")
        changes.append((args[1], identifier))
        if not control["ignoreChange"]:
            if control["transitions"]:
                states[identifier] = "PowerState/starting" if args[1] == "start" else "PowerState/deallocating"
            else:
                states[identifier] = "PowerState/running" if args[1] == "start" else "PowerState/deallocated"
    monkeypatch.setattr(lifecycle, "az", azure)
    return data, vms, states, changes, control, tmp_path / ".local" / "site-power.json"


def test_vm_only_pause_resume_retains_resources_and_does_not_start_previously_stopped_vm(power_site):
    data, vms, states, changes, _, path = power_site
    site_power.operate("pause", data)
    assert set(states.values()) == {"PowerState/deallocated"}
    assert json.loads(path.read_text())["status"] == "paused"
    site_power.operate("resume", data)
    assert [identifier for action, identifier in changes if action == "start"] == [
        vm["id"] for vm in vms if vm["name"] != "vm-tgt-operator"]
    assert states[next(vm["id"] for vm in vms if vm["name"] == "vm-tgt-operator")] == "PowerState/deallocated"
    assert json.loads(path.read_text())["status"] == "resumed"


def test_interrupted_pause_retry_preserves_original_running_intent(power_site):
    data, vms, states, changes, control, path = power_site
    control["failOnce"] = True
    with pytest.raises(RuntimeError, match="interrupted"):
        site_power.operate("pause", data)
    assert json.loads(path.read_text())["status"] == "pausing"
    site_power.operate("pause", data)
    site_power.operate("resume", data)
    assert states[vms[0]["id"]] == "PowerState/running"
    assert sum(action == "deallocate" and identifier == vms[0]["id"] for action, identifier in changes) == 1


def test_resume_rejects_recreated_identity_before_any_start(power_site):
    data, vms, _, changes, _, path = power_site
    site_power.operate("pause", data)
    before = path.read_text()
    vms[0]["identity"]["principalId"] = str(uuid.uuid4())
    with pytest.raises(ValueError, match="unchanged VM identities"):
        site_power.operate("resume", data)
    assert not any(action == "start" for action, _ in changes)
    assert path.read_text() == before


def test_interrupted_resume_retries_without_restarting_completed_vm(power_site):
    data, vms, _, changes, control, path = power_site
    site_power.operate("pause", data)
    control["failOnce"] = True
    with pytest.raises(RuntimeError, match="interrupted"):
        site_power.operate("resume", data)
    assert json.loads(path.read_text())["status"] == "resuming"
    site_power.operate("resume", data)
    assert json.loads(path.read_text())["status"] == "resumed"
    assert sum(action == "start" and identifier == vms[0]["id"] for action, identifier in changes) == 1


def test_power_waits_for_async_transitions_before_marking_complete(power_site):
    data, _, states, _, control, path = power_site
    control["transitions"] = True
    site_power.operate("pause", data)
    assert set(states.values()) == {"PowerState/deallocated"}
    assert json.loads(path.read_text())["status"] == "paused"
    site_power.operate("resume", data)
    assert set(control["observedTransitions"]) == {"PowerState/deallocating", "PowerState/starting"}
    assert json.loads(path.read_text())["status"] == "resumed"


def test_power_reads_actual_cli_nested_instance_view(power_site):
    data, _, states, _, control, path = power_site
    control["nestedView"] = True
    site_power.operate("pause", data)
    assert set(states.values()) == {"PowerState/deallocated"}
    assert json.loads(path.read_text())["status"] == "paused"
    site_power.operate("resume", data)
    assert json.loads(path.read_text())["status"] == "resumed"


def test_power_timeout_preserves_receipt_and_recovers_late_backend_completion(power_site):
    data, vms, states, changes, control, path = power_site
    control["ignoreChange"] = True
    with pytest.raises(RuntimeError, match="Timed out observing"):
        site_power.operate("pause", data)
    receipt = json.loads(path.read_text())
    assert receipt["status"] == "pausing"
    assert receipt["vms"][0]["wasRunning"] is True
    states[vms[0]["id"]] = "PowerState/deallocated"
    control["ignoreChange"] = False
    site_power.operate("resume", data)
    assert states[vms[0]["id"]] == "PowerState/running"
    assert [identifier for action, identifier in changes if action == "start"] == [vms[0]["id"]]
    assert json.loads(path.read_text())["status"] == "resumed"


def test_power_state_observed_after_deadline_is_not_claimed_within_wait_budget(monkeypatch):
    ticks = iter((0, 301))
    monkeypatch.setattr(site_power, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(site_power, "state", lambda vm, **kwargs: "PowerState/deallocated")
    with pytest.raises(RuntimeError, match="Timed out observing"):
        site_power.wait_state({"id": "test-only"}, "PowerState/deallocated")


@pytest.mark.parametrize("problem", ["missing-vm", "foreign-vm", "no-receipt", "transitional", "no-change"])
def test_power_mode_blocks_partial_or_unverified_success(power_site, problem):
    data, vms, states, changes, control, path = power_site
    operation = "pause"
    if problem == "missing-vm":
        vms.pop()
    elif problem == "foreign-vm":
        vms[0]["tags"]["managedBy"] = "not-target"
    elif problem == "no-receipt":
        operation = "resume"
    elif problem == "transitional":
        states[vms[0]["id"]] = "PowerState/starting"
    else:
        control["ignoreChange"] = True
    with pytest.raises((ValueError, RuntimeError)):
        site_power.operate(operation, data)
    if problem == "no-change":
        assert json.loads(path.read_text())["status"] == "pausing"
    else:
        assert not changes and not path.exists()


@pytest.mark.parametrize("arguments", [
    ["--name", "vm-tgt-plant"], ["--ids"],
    ["--ids", f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[2]}"
     "/providers/Microsoft.Compute/virtualMachines/vm-tgt-runner-12345-1"],
])
def test_power_command_guard_rejects_nonutility_or_unbounded_targets(arguments):
    with pytest.raises(ValueError, match="VM power operations"):
        lifecycle.guard_azure_command(["az", "vm", "deallocate", *arguments])


def test_defender_cyber_data_is_exact_https_and_utility_hosts_only():
    network = (ROOT / "infra" / "network.bicep").read_text()
    rule = network.split("name: 'defender-onboarding-cyber-data'", 1)[1].split("}, {", 1)[0]
    sources = re.search(r"sourceAddresses: \[([^\]]+)\]", rule)[1]
    destinations = re.search(r"targetFqdns: \[([^\]]+)\]", rule)[1]
    assert set(re.findall(r"'([^']+)'", sources)) == {"10.50.1.4", "10.50.2.4", "10.50.2.5", "10.50.4.4"}
    assert re.findall(r"'([^']+)'", destinations) == ["events.data.microsoft.com"]
    assert re.findall(r"protocolType: '([^']+)', port: (\d+)", rule) == [("Https", "443")]
    assert "ruleType: 'ApplicationRule'" in rule


@pytest.mark.parametrize("scope", ["exact", "foreign", "missing"])
def test_budget_cleanup_checks_raw_arm_filter_when_cli_omits_it(monkeypatch, scope):
    resource = f"/subscriptions/{lifecycle.SUBSCRIPTION}/providers/Microsoft.Consumption/budgets/swutgt-phase1"
    cli = {"name": "swutgt-phase1", "id": resource}
    dimensions = {"name": "ResourceGroupName", "operator": "In",
                  "values": lifecycle.GROUPS if scope == "exact" else ["unrelated"]}
    actual = {"id": resource, "properties": {"filter": {"dimensions": dimensions}}}
    if scope == "missing":
        actual["properties"] = {}
    calls = []
    def azure(*args):
        calls.append(args)
        return actual
    monkeypatch.setattr(lifecycle, "az", azure)
    if scope == "exact":
        lifecycle.assert_budget_owned(cli)
    else:
        with pytest.raises(ValueError, match="unexpected budget"):
            lifecycle.assert_budget_owned(cli)
    assert calls[0][:3] == ("rest", "--method", "get")


def manifest():
    return json.loads((ROOT / "config" / "deployment.example.json").read_text())


@pytest.mark.parametrize("reference", ["", " ", None, "a" * 257])
def test_invalid_approval_tag_blocks_normal_deployment_before_other_gates(reference):
    data = manifest()
    data["approvalReference"] = reference
    with pytest.raises(ValueError, match="approvalReference"):
        lifecycle.gates(data)


def retained_secret_manifest():
    data = manifest()
    vault = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/rg-swutgt-retained-secrets/providers/Microsoft.KeyVault/vaults/kv-test"
    for role in ("hmi", "edge"):
        data[f"{role}SecretResourceId"] = f"{vault}/secrets/{role}-runtime"
        data[f"{role}SecretUri"] = f"https://kv-test.vault.azure.net/secrets/{role}-runtime/" + "a" * 32
    return data, vault


def test_explicit_disposable_cost_approval_does_not_fake_other_prerequisites(monkeypatch):
    data = manifest()
    data.update(approvalReference="test-only-full-deployment", budgetContactEmails=["test@example.invalid"])
    data["costApproval"] = {
        "mode": "disposable-without-cost-ceiling",
        "approvalReference": "test-only-direct-user-cost-approval",
    }
    before = copy.deepcopy(data)
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No Azure mutation permitted"))
    with pytest.raises(ValueError, match="Unverified prerequisites:") as error:
        lifecycle.gates(data)
    assert "costEstimateReviewed" not in str(error.value)
    assert "vpnAppAssignmentAndMfaVerified" in str(error.value)
    assert "externalSecretBackupVerified" in str(error.value)
    assert data == before


@pytest.mark.parametrize("approval", [
    True, {}, {"mode": "ignore"},
    {"mode": "disposable-without-cost-ceiling", "approvalReference": " "},
])
def test_cost_waiver_requires_explicit_mode_and_provenance(approval):
    data = manifest()
    data["costApproval"] = approval
    with pytest.raises(ValueError, match="waiver"):
        lifecycle.cost_ceiling_waived(data)


def test_runtime_vault_is_derived_from_both_exact_versioned_secret_references():
    data, vault = retained_secret_manifest()
    assert lifecycle.runtime_vault(data) == vault


def test_private_preparation_defers_only_retrieval_and_checks_actual_recovery_source(monkeypatch):
    import restore_runtime_secrets
    data, _ = retained_secret_manifest()
    data.update(
        approvalReference="test-only-full-approval", budgetContactEmails=["test@example.invalid"],
        operatorGroupObjectId="1" * 36, administratorGroupObjectId="2" * 36, publisherObjectId="3" * 36,
        linuxImageVersion="24.04.202611170", windowsImageVersion="20348.5773.261025",
        costApproval={"mode": "disposable-without-cost-ceiling", "approvalReference": "test-only-cost-approval"},
        fullDeployment={"workspaceGeneration": "12345-1",
                        "workspaceAccessApprovalReference": "test-only-scoped-access-approval",
                        "workspaceNamingApprovalReference": "test-only-naming-approval"},
        prerequisites={key: key != "externalSecretBackupVerified" for key in lifecycle.APPROVALS})
    source_checks = []
    monkeypatch.setattr(restore_runtime_secrets, "checked_record", lambda: source_checks.append(True))
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No Azure operation during offline gates"))
    before = copy.deepcopy(data)
    assert lifecycle.preparation_gates(data) is data
    assert source_checks == [True]
    assert data == before
    with pytest.raises(ValueError, match="externalSecretBackupVerified"):
        lifecycle.gates(data)
    data["prerequisites"]["vpnAppAssignmentAndMfaVerified"] = False
    with pytest.raises(ValueError, match="vpnAppAssignmentAndMfaVerified"):
        lifecycle.preparation_gates(data)
    assert source_checks == [True]
    data["prerequisites"]["vpnAppAssignmentAndMfaVerified"] = True
    def changed_source():
        raise ValueError("Recovery source fingerprint mismatch")
    monkeypatch.setattr(restore_runtime_secrets, "checked_record", changed_source)
    with pytest.raises(ValueError, match="fingerprint"):
        lifecycle.preparation_gates(data)


def test_staging_is_not_available_to_legacy_or_foundation_only_manifests(monkeypatch):
    monkeypatch.setattr(lifecycle, "preflight", lambda *args, **kwargs: pytest.fail("No preflight or spending"))
    with pytest.raises(ValueError, match="Stopped utility-VM staging"):
        lifecycle.deploy(manifest(), "stage")


@pytest.mark.parametrize("missing", ["Microsoft.SecurityInsights", "Microsoft.OperationsManagement"])
def test_sentinel_registration_is_required_before_paid_full_foundation(monkeypatch, missing):
    data = manifest()
    data["enableSentinel"] = True
    monkeypatch.setattr(lifecycle, "gates", lambda data: None)
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    required = ["Microsoft.Network", "Microsoft.Compute", "Microsoft.Storage", "microsoft.insights",
                "Microsoft.OperationalInsights", "Microsoft.DocumentDB", "Microsoft.Search",
                "Microsoft.ContainerRegistry", "Microsoft.Consumption",
                "Microsoft.SecurityInsights", "Microsoft.OperationsManagement"]
    def azure(*args):
        assert args == ("provider", "list")
        return [{"namespace": name, "registrationState": "Registered"} for name in required if name != missing]
    monkeypatch.setattr(lifecycle, "az", azure)
    with pytest.raises(RuntimeError, match=missing):
        lifecycle.preflight(data)


@pytest.mark.parametrize("deploy_site", [False, True])
@pytest.mark.parametrize("explicit_audience", [False, True])
@pytest.mark.parametrize("generation", [None, "12345-1"])
def test_parameters_forward_configured_vpn_audience_without_overriding_bicep_default(
        tmp_path, monkeypatch, deploy_site, explicit_audience, generation):
    data, _ = retained_secret_manifest()
    if generation:
        data["fullDeployment"] = {
            "workspaceGeneration": generation,
            "workspaceAccessApprovalReference": "test-only-workspace-approval",
            "workspaceNamingApprovalReference": "test-only-generation-approval",
        }
    if explicit_audience:
        data["vpnAudience"] = "11111111-2222-4333-8444-555555555555"
    key = tmp_path / "test.pub"
    key.write_text("test-only-public-key")
    data["sshPublicKeyPath"] = str(key)
    monkeypatch.setenv("TARGET_WINDOWS_PASSWORD", "test-only-windows-password")
    monkeypatch.setenv("TARGET_TUNNEL_KEY", "test-only-tunnel-key-with-adequate-length")
    monkeypatch.setattr(bootstrap, "render", lambda *args: {})
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No Azure calls required"))
    before = copy.deepcopy(data)

    values = lifecycle.parameters(data, deploy_site=deploy_site)["parameters"]

    if explicit_audience:
        assert values["vpnAudience"] == {"value": data["vpnAudience"]}
    else:
        assert "vpnAudience" not in values
    if generation:
        from foundation_trial import workspace_name
        assert values["foundationWorkspaceName"] == {"value": workspace_name(data)}
    else:
        assert "foundationWorkspaceName" not in values
    assert data == before


@pytest.mark.parametrize("case", ["disposable", "different-vault", "unversioned", "foreign-subscription"])
def test_runtime_vault_rejects_unsafe_or_inconsistent_references(case):
    data, _ = retained_secret_manifest()
    if case == "disposable":
        for role in ("hmi", "edge"):
            data[f"{role}SecretResourceId"] = data[f"{role}SecretResourceId"].replace(
                "rg-swutgt-retained-secrets", lifecycle.GROUPS[1])
    elif case == "different-vault":
        data["edgeSecretResourceId"] = data["edgeSecretResourceId"].replace("kv-test", "kv-other")
        data["edgeSecretUri"] = data["edgeSecretUri"].replace("kv-test", "kv-other")
    elif case == "unversioned":
        data["hmiSecretUri"] = data["hmiSecretUri"].rsplit("/", 1)[0]
    else:
        data["hmiSecretResourceId"] = data["hmiSecretResourceId"].replace(
            lifecycle.SUBSCRIPTION, "00000000-0000-0000-0000-000000000000")
    with pytest.raises(ValueError, match="retained|Versioned|same reviewed"):
        lifecycle.runtime_vault(data)


def test_unknown_budget_period_blocks_before_any_azure_call(monkeypatch):
    calls = []
    monkeypatch.setattr(lifecycle, "az", lambda *args: calls.append(args))
    data = manifest()
    data["budgetPeriod"] = None
    with pytest.raises(ValueError, match="budget period"):
        lifecycle.preflight(data)
    assert calls == []


def test_confirmed_monthly_period_does_not_authorize_deployment(monkeypatch):
    calls = []
    monkeypatch.setattr(lifecycle, "az", lambda *args: calls.append(args))
    data = manifest()
    assert data["budgetPeriod"] == lifecycle.CONFIG["budgetPeriod"] == "Monthly"
    assert data["budgetAmount"] == lifecycle.CONFIG["budgetAmount"] == 1500
    assert data["budgetPeriodConfirmation"]
    assert data["estimate"]["period"] == "Monthly"
    assert data["estimate"]["allRequiredCostsIncluded"] is False
    assert data["prerequisites"]["costEstimateReviewed"] is False
    with pytest.raises(ValueError, match="deployment approval"):
        lifecycle.preflight(data)
    assert calls == []


def test_period_confirmation_cannot_bypass_incomplete_cost_review(monkeypatch):
    calls = []
    monkeypatch.setattr(lifecycle, "az", lambda *args: calls.append(args))
    data = manifest()
    data["approvalReference"] = "test-reference-not-real-approval"
    data["budgetContactEmails"] = ["test@example.invalid"]
    with pytest.raises(ValueError, match="all required"):
        lifecycle.preflight(data)
    assert calls == []


@pytest.mark.parametrize("kind,locations,restricted_zones,requested_zones,reason,available", [
    ("Location", ["WestUS3"], [], (), "NotAvailableForSubscription", False),
    ("Location", ["eastus2"], [], (), "NotAvailableForSubscription", True),
    ("Location", ["westus3"], [], (), "QuotaId", False),
    ("Zone", ["westus3"], ["1", "2"], (), "NotAvailableForSubscription", True),
    ("Zone", ["WESTUS3"], ["1", "2"], ("2",), "NotAvailableForSubscription", False),
    ("Zone", ["westus3"], ["1", "2"], ("3",), "NotAvailableForSubscription", True),
    ("Zone", ["eastus2"], ["1"], ("1",), "NotAvailableForSubscription", True),
    ("Zone", ["westus3"], [], ("1",), "NotAvailableForSubscription", False),
])
def test_sku_restrictions_apply_to_actual_location_and_requested_zones(
        kind, locations, restricted_zones, requested_zones, reason, available):
    sku = {"restrictions": [{"type": kind, "reasonCode": reason, "values": locations,
                             "restrictionInfo": {"locations": locations, "zones": restricted_zones}}]}
    assert lifecycle.sku_supports_deployment(sku, "westus3", requested_zones) is available


def test_zone_only_allowance_does_not_override_location_eligibility():
    sku = {"restrictions": [
        {"type": "Zone", "restrictionInfo": {"locations": ["westus3"], "zones": ["1"]}},
        {"type": "Location", "values": ["WestUS3"], "reasonCode": "QuotaId"},
    ]}
    assert lifecycle.sku_supports_deployment(sku, "westus3") is False
    assert lifecycle.sku_supports_deployment({"restrictions": [{"type": "Unknown"}]}, "westus3") is False


@pytest.fixture
def preflight_inputs(monkeypatch):
    data = manifest()
    data.update(linuxImageVersion="1.2.3", windowsImageVersion="1.2.3")
    calls = []
    providers = [{"namespace": name.lower(), "registrationState": "Registered"} for name in (
        "Microsoft.Network", "Microsoft.Compute", "Microsoft.Storage", "Microsoft.Insights",
        "Microsoft.OperationalInsights", "Microsoft.DocumentDB", "Microsoft.Search",
        "Microsoft.ContainerRegistry", "Microsoft.Consumption",
    )]
    zone_only = {"type": "Zone", "restrictionInfo": {"locations": ["westus3"], "zones": ["1", "2", "3"]}}
    skus = [{"name": name, "restrictions": [zone_only]}
            for name in dict.fromkeys((data["linuxVmSize"], data["windowsVmSize"]))]
    responses = {"providers": providers, "skus": skus, "deleted": {"value": []}}

    def az(*args):
        calls.append(args)
        if args[:2] == ("provider", "list"):
            return responses["providers"]
        if args[:1] == ("rest",):
            assert args == ("rest", "--method", "get", "--url",
                            f"https://management.azure.com/subscriptions/{lifecycle.SUBSCRIPTION}"
                            "/providers/Microsoft.OperationalInsights/deletedWorkspaces?api-version=2023-09-01")
            if isinstance(responses["deleted"], Exception):
                raise responses["deleted"]
            return responses["deleted"]
        if args[:2] == ("vm", "list-skus"):
            return responses["skus"]
        if args[:3] == ("vm", "image", "show"):
            return {}
        if args[:2] == ("group", "exists"):
            return False
        pytest.fail(f"Unexpected preflight call: {args}")

    monkeypatch.setattr(lifecycle, "gates", lambda data: None)
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(lifecycle, "az", az)
    return data, responses, calls


def test_regional_preflight_accepts_zone_only_sku_restrictions(preflight_inputs):
    data, responses, calls = preflight_inputs
    lifecycle.preflight(data)
    assert len([call for call in calls if call[:3] == ("vm", "image", "show")]) == 2
    skus = responses["skus"]
    skus[0]["restrictions"].append({"type": "Location", "values": ["westus3"]})
    with pytest.raises(RuntimeError, match="unavailable/restricted"):
        lifecycle.preflight(data)
    skus.clear()
    with pytest.raises(RuntimeError, match="unavailable/restricted"):
        lifecycle.preflight(data)
    responses["providers"][0]["registrationState"] = "NotRegistered"
    with pytest.raises(RuntimeError, match="registration"):
        lifecycle.preflight(data)


def test_trial_specific_workspace_does_not_recover_a_deleted_different_name(monkeypatch):
    prefix = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
              "/providers/Microsoft.OperationalInsights/workspaces/")
    monkeypatch.setattr(lifecycle, "az", lambda *args: {"value": [{"id": prefix + "law-old"}]})
    lifecycle.assert_no_recoverable_workspaces("law-new")
    with pytest.raises(RuntimeError, match="soft-deleted"):
        lifecycle.assert_no_recoverable_workspaces("law-old")
    with pytest.raises(RuntimeError, match="soft-deleted"):
        lifecycle.assert_no_recoverable_workspaces()


def test_unmocked_azure_calls_cannot_run_from_the_unit_suite():
    with pytest.raises(pytest.fail.Exception, match="live Azure access is prohibited"):
        lifecycle.run(["az", "group", "list", "--subscription", lifecycle.SUBSCRIPTION])


@pytest.mark.parametrize("subscription,group,blocked", [
    (lifecycle.SUBSCRIPTION.upper(), lifecycle.GROUPS[1].upper(), True),
    (lifecycle.SUBSCRIPTION, "unrelated-group", False),
    (lifecycle.SUBSCRIPTION, lifecycle.GROUPS[1] + "-other", False),
    ("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", lifecycle.GROUPS[1], False),
])
def test_recoverable_workspace_scope_blocks_before_foundation_writes(
        preflight_inputs, monkeypatch, subscription, group, blocked):
    data, responses, calls = preflight_inputs
    responses["deleted"] = {"value": [{
        "id": f"/subscriptions/{subscription}/resourcegroups/{group}"
              "/providers/microsoft.operationalinsights/workspaces/law-target-old",
    }]}
    monkeypatch.setattr(lifecycle, "compile_bicep", lambda: pytest.fail("No foundation preparation allowed"))
    if blocked:
        with pytest.raises(RuntimeError, match="Same-name ARM creation can recover old evidence"):
            lifecycle.deploy(data, "foundation")
        assert len(calls) == 2
    else:
        lifecycle.preflight(data)
        assert any(call[:2] == ("vm", "list-skus") for call in calls)
    assert not any("create" in call or "delete" in call or "recover" in call for call in calls)


@pytest.mark.parametrize("inventory", [
    None, {}, {"value": [None]}, {"value": [{"id": ""}]},
    {"value": [], "nextLink": "https://management.azure.com/more"},
])
def test_incomplete_deleted_workspace_inventory_fails_closed(preflight_inputs, inventory):
    data, responses, calls = preflight_inputs
    responses["deleted"] = inventory
    with pytest.raises(RuntimeError, match="[Dd]eleted workspace inventory"):
        lifecycle.preflight(data)
    assert len(calls) == 2


def test_deleted_workspace_read_failure_never_falls_back_to_empty_inventory(preflight_inputs, monkeypatch):
    data, responses, calls = preflight_inputs
    responses["deleted"] = RuntimeError("403 read denied")
    monkeypatch.setattr(lifecycle, "compile_bicep", lambda: pytest.fail("No foundation preparation allowed"))
    with pytest.raises(RuntimeError, match="deletedWorkspaces/read") as error:
        lifecycle.deploy(data, "foundation")
    assert str(error.value.__cause__) == "403 read denied"
    assert len(calls) == 2


def test_sku_availability_does_not_waive_the_quota_review_gate(monkeypatch):
    data = manifest()
    data.update(approvalReference="test-only", budgetContactEmails=["test@example.invalid"])
    data["estimate"].update(total=1000, allRequiredCostsIncluded=True)
    data["prerequisites"] = {name: True for name in lifecycle.APPROVALS}
    data["prerequisites"]["regionSkuQuotaValidated"] = False
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No Azure calls before quota review"))
    with pytest.raises(ValueError, match="regionSkuQuotaValidated"):
        lifecycle.preflight(data)


def test_context_never_uses_an_inherited_subscription(monkeypatch):
    monkeypatch.setattr(lifecycle, "az", lambda *args: {"id": "different", "tenantId": lifecycle.TENANT})
    with pytest.raises(RuntimeError, match="Wrong Azure context"):
        lifecycle.context()


def test_all_az_commands_have_explicit_subscription(monkeypatch):
    calls = []
    monkeypatch.setattr(lifecycle, "run", lambda args: calls.append(args) or "{}")
    lifecycle.az("group", "list")
    assert calls[0][calls[0].index("--subscription") + 1] == lifecycle.SUBSCRIPTION


@pytest.mark.parametrize("name,tags", [
    ("rg-existing-route-a", {"managedBy": "smwtarget", "environment": "swutgt-phase1"}),
    (lifecycle.GROUPS[0], {}),
    (lifecycle.GROUPS[1], {"managedBy": "other", "environment": "swutgt-phase1"}),
])
def test_destroy_rejects_nonowned_groups(name, tags):
    with pytest.raises(ValueError):
        lifecycle.assert_owned({"name": name, "tags": tags})


def test_destroy_requires_explicit_evidence_loss_confirmation(monkeypatch):
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No destructive call permitted"))
    with pytest.raises(ValueError, match="INCLUDING ALL RETAINED EVIDENCE"):
        lifecycle.destroy(manifest(), "yes")


def test_destroy_cannot_orphan_optional_sentinel_compute_or_erase_its_dependencies(monkeypatch):
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    calls = []

    def az(*args):
        calls.append(args)
        assert args == ("group", "exists", "--name", "rg-swutgt-sentinel-runtime")
        return True

    monkeypatch.setattr(lifecycle, "az", az)
    with pytest.raises(ValueError, match="sentinel_lifecycle.py down"):
        lifecycle.destroy(manifest(), "DELETE swutgt-phase1 INCLUDING ALL RETAINED EVIDENCE")
    assert len(calls) == 1


def test_context_rejects_unreviewed_publication_and_dangling_relationships():
    seed = json.loads((ROOT / "seed" / "context.json").read_text())
    validate(seed)
    with pytest.raises(ValueError, match="approval"):
        validate(seed, approved=True)
    broken = copy.deepcopy(seed)
    broken["relationships"][0]["target"] = "missing"
    with pytest.raises(ValueError, match="Dangling"):
        validate(broken)


def test_bootstrap_digest_pins_and_excludes_secret_values():
    data = manifest()
    registry = "acrtarget.azurecr.io"
    for field in ("runtimeImage", "openplcImage"):
        data[field] = registry + "/target@sha256:" + "a" * 64
    for name in ("hmi", "edge"):
        data[name + "SecretUri"] = "https://external.vault.azure.net/secrets/" + name + "/" + "a" * 32
        data[name + "SecretResourceId"] = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/external/providers/Microsoft.KeyVault/vaults/external/secrets/{name}"
    foundation = {"registry": registry, "dceEndpoint": "https://dce.example", "dcrImmutableId": "dcr-test"}
    rendered = bootstrap.render(data, foundation)
    assert set(rendered) == {"plant", "hmi", "gateway"}
    for value in rendered.values():
        decoded = base64.b64decode(value).decode()
        assert len(decoded.encode()) < 65536
        assert "HMI_SESSION_KEY=" not in decoded
    data["runtimeImage"] = registry + "/target:latest"
    with pytest.raises(ValueError, match="digest"):
        bootstrap.render(data, foundation)


def test_partial_deployment_cleanup_matches_only_owned_external_roles(monkeypatch):
    secret = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/external/providers/Microsoft.KeyVault/vaults/auth/secrets/hmi"
    principal = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    assignment = str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
                               "-".join((secret, principal, "runtime-secret"))))
    own = {"name": assignment, "principalId": principal,
           "roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6",
           "id": secret + "/providers/Microsoft.Authorization/roleAssignments/" + assignment}
    unrelated = {**own, "name": "unrelated", "id": "do-not-delete"}
    monkeypatch.setattr(lifecycle, "az", lambda *args: [own, unrelated])
    assert lifecycle.external_assignments({"hmiSecretResourceId": secret}, [
        {"name": "vm-tgt-hmi", "identity": {"principalId": principal}}
    ]) == [own["id"]]


def test_deployment_outputs_never_overwrite_the_recreation_manifest(tmp_path, monkeypatch):
    local = tmp_path / ".local"
    local.mkdir()
    file = local / "deployment.json"
    file.write_text('{"approvalReference":"preserve-me"}')
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(lifecycle, "preflight", lambda manifest: None)
    monkeypatch.setattr(lifecycle, "compile_bicep", lambda: None)
    monkeypatch.setattr(lifecycle, "bicep_template", lambda name: tmp_path / f"{name}.json")
    monkeypatch.setattr(lifecycle, "parameters", lambda *args: {})
    monkeypatch.setattr(lifecycle, "az", lambda *args: False if args[:2] == ("group", "exists") else None)
    monkeypatch.setattr(lifecycle, "outputs", lambda: {"foundation": {"registry": "test-registry"}})
    lifecycle.deploy({"location": "westus3"}, "foundation")
    assert json.loads(file.read_text()) == {"approvalReference": "preserve-me"}
    assert json.loads((local / "deployment-outputs.json").read_text())["foundation"]["registry"] == "test-registry"
