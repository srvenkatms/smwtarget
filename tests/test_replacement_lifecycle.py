import base64
from datetime import datetime, timedelta
import hashlib
import json

import pytest

import lifecycle
import paired_runtime_lifecycle as migration
import replacement_lifecycle as recovery
import replacement_pair as pair
import site_power


@pytest.mark.parametrize("mode,full_site,expected", [
    (None, False, "cloud"), ("cloud", True, "cloud"),
    ("hmi-first", True, "hmi-first"), ("hmi-first", False, None),
    ("ignore-all-failures", True, None),
])
def test_observation_mode_defaults_strict_and_rejects_unscoped_policy(mode, full_site, expected):
    value = {}
    if mode is not None:
        value["observationMode"] = mode
    if full_site:
        value["fullSiteBindings"] = {"plant": {"id": "plant"}}
    if expected is None:
        with pytest.raises(ValueError, match="Observation mode"):
            recovery.observation_mode(value)
    else:
        assert recovery.observation_mode(value) == expected


def test_hmi_first_prepare_requires_full_site_before_any_inventory(tmp_path, monkeypatch):
    monkeypatch.setattr(migration, "pending_path", lambda: tmp_path / "migration.json")
    with pytest.raises(ValueError, match="explicitly requested full-site"):
        recovery.prepare_window(None, None, tmp_path, hmi_first=True)


@pytest.mark.parametrize("arguments", [
    ["prepare-window", "--hmi-first"], ["resume", "--full-site", "--hmi-first"],
    ["resume", "--manual-shutdown-approval", "owner-approved"],
])
def test_cli_rejects_hmi_policy_switch_outside_fresh_full_site_preparation(
        tmp_path, monkeypatch, arguments):
    import sys
    from unittest.mock import MagicMock
    azure = MagicMock(side_effect=AssertionError("No Azure access before explicit policy admission"))
    monkeypatch.setattr(pair, "AzureRead", azure)
    monkeypatch.setattr(sys, "argv", ["replacement_lifecycle.py", *arguments,
                                   "--cli-python", "python.exe", "--directory", str(tmp_path)])
    with pytest.raises(SystemExit) as result:
        recovery.main()
    assert result.value.code == 2
    azure.assert_not_called()


@pytest.mark.parametrize("hmi_first", [False, True])
@pytest.mark.parametrize("manual_shutdown_approval", [None, "owner-approved-manual"])
def test_fresh_window_pins_explicit_mode_instead_of_inheriting_hmi_first(
        tmp_path, monkeypatch, hmi_first, manual_shutdown_approval):
    root = tmp_path / ".local"
    previous_dir = root / "previous"
    previous_dir.mkdir(parents=True)

    def binding(name):
        return {"id": pair.PREFIX + name, "vmId": name, "principalId": name, "osDiskId": "disk-" + name}

    current = {role: binding(name) for role, name in pair.CANDIDATES.items()}
    originals = {role: binding("vm-tgt-" + role) for role in ("hmi", "gateway", "plant", "operator")}
    previous = {"scope": {"tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION},
                "templates": {}, "inspection": {"originals": originals},
                "cost": {"planningTotalMonthlyUSD": lifecycle.CONFIG["budgetAmount"] - 20},
                "observationMode": "hmi-first", "shutdownMode": "manual",
                "manualShutdownApprovalReference": "previous-owner-approval"}
    site_power.save(previous_dir / "plan.json", previous)
    site_power.save(previous_dir / "state.json", {
        "status": "parked", "replacementVerified": True, "candidates": current})
    active_path = root / "active.json"
    site_power.save(active_path, {"activePair": current, "retainedOriginals": originals})
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(lifecycle, "replacement_binding_path", lambda: active_path)
    monkeypatch.setattr(recovery, "compiled_templates", lambda *args: {})
    monkeypatch.setattr(recovery, "source", lambda: "a" * 40)
    monkeypatch.setattr(recovery, "candidate", lambda azure, plan, role: current[role])
    monkeypatch.setattr(recovery, "active_plan_ancestor", lambda *args: None)
    monkeypatch.setattr(pair, "original_binding", lambda *args: None)
    monkeypatch.setattr(recovery, "parked_commands", lambda *args: [])
    monkeypatch.setattr(recovery, "additional_commands_closed", lambda *args: [])

    class Azure:
        def get(self, identifier):
            return {"value": [*current.values(), *originals.values()]}

    directory = root / "next"
    result = recovery.prepare_window(
        Azure(), previous_dir / "plan.json", directory, full_site=True, hmi_first=hmi_first,
        manual_shutdown_approval=manual_shutdown_approval)
    assert result["observationMode"] == ("hmi-first" if hmi_first else "cloud")
    assert recovery.read(directory / "plan.json") == result
    assert result["fullSiteBindings"] == {key: originals[key] for key in ("plant", "operator")}
    assert result["cost"]["planningTotalMonthlyUSD"] == lifecycle.CONFIG["budgetAmount"] - 17
    assert recovery.shutdown_mode(result) == ("manual" if manual_shutdown_approval else "automatic")
    assert result.get("manualShutdownApprovalReference") == manual_shutdown_approval
    assert datetime.fromisoformat(result["deadline"]) - datetime.fromisoformat(
        result["createdAt"]) <= timedelta(minutes=90, seconds=1)


@pytest.mark.parametrize("fault", [None, "agent-unready", "pending-command", "generation"])
def test_fresh_running_verification_does_not_reuse_expiry_or_start_vms(
        tmp_path, monkeypatch, fault):
    import paired_runtime_lifecycle as migration
    directory = tmp_path / ".local" / "old"
    directory.mkdir(parents=True)
    bindings = {role: {"id": pair.PREFIX + name, "vmId": role, "principalId": role}
                for role, name in pair.CANDIDATES.items()}
    previous = {"scope": {"tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION},
                "sourceSha": "a" * 40, "recordedCandidates": bindings,
                "approvalReference": "original-replacement", "expectedHashes": {},
                "vmParameters": {}, "runtimeMigration": {"expired": True},
                "deadline": (recovery.now() - timedelta(hours=4)).isoformat()}
    site_power.save(directory / "plan.json", previous)
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(migration, "guard_pending", lambda: None)
    monkeypatch.setattr(migration, "source_review", lambda *args: {})
    monkeypatch.setattr(recovery, "compiled_templates", lambda *args: {})
    monkeypatch.setattr(recovery, "source", lambda: "b" * 40)
    monkeypatch.setattr(recovery, "candidate", lambda azure, plan, role: {
        **bindings[role], "vmId": "changed" if fault == "generation" else role})

    def commands(azure, identifier):
        if fault == "pending-command":
            raise pair.CommandInFlight("Pending")
        return []
    monkeypatch.setattr(recovery, "commands", commands)

    class Azure:
        def get(self, identifier):
            return {"statuses": [{"code": "PowerState/running"}], "vmAgent": {
                "statuses": [{"code": "ProvisioningState/Unavailable" if fault == "agent-unready"
                              else "ProvisioningState/succeeded"}]}}

        def invoke(self, *args, **kwargs):
            pytest.fail("Preparation must not perform power or maintenance writes")

    target = tmp_path / ".local" / "verification"
    if fault:
        with pytest.raises(ValueError):
            recovery.prepare_verification(Azure(), directory / "plan.json", target, "new-owner-approval")
        assert not target.exists()
    else:
        plan = recovery.prepare_verification(
            Azure(), directory / "plan.json", target, "new-owner-approval")
        assert plan["verificationOnly"] is True and plan["resumeOnly"] is False
        assert "runtimeMigration" not in plan
        assert recovery.shutdown_mode(plan) == "manual"
        assert plan["sourceSha"] == "b" * 40
        assert plan["manualShutdownApprovalReference"] == "new-owner-approval"
        assert datetime.fromisoformat(plan["deadline"]) - datetime.fromisoformat(
            plan["createdAt"]) == timedelta(minutes=30)
        assert recovery.read(directory / "plan.json") == previous


@pytest.mark.parametrize("fail_health", [False, True])
def test_running_verification_is_single_use_and_never_parks_or_installs(
        plan, tmp_path, monkeypatch, fail_health):
    plan.update(verificationOnly=True, resumeOnly=False, shutdownMode="manual",
                manualShutdownApprovalReference="owner-approved")
    calls = []

    def maintenance(azure, directory, plan, role, operation):
        calls.append((role, operation))
        if fail_health and operation == "health":
            raise RuntimeError("Host services unhealthy")
        return {"operation": operation, "privateValueReadVerified": True}

    monkeypatch.setattr(recovery, "maintenance", maintenance)
    monkeypatch.setattr(recovery, "park", lambda *args: pytest.fail("No automatic shutdown"))
    confirmation = "VERIFY RUNNING REPLACEMENT PAIR " + pair.fingerprint(plan)
    if fail_health:
        with pytest.raises(RuntimeError, match="unhealthy"):
            recovery.verify_running(None, tmp_path, plan, confirmation)
    else:
        recovery.verify_running(None, tmp_path, plan, confirmation)
    state = recovery.read(tmp_path / "state.json")
    assert state["status"] == ("verification-failed" if fail_health else "verification-succeeded")
    assert state["parkingVerified"] is False and state["softwareInstalled"] is False
    assert state["manualShutdownRequired"] is True
    assert calls[:2] == [(role, "verify-secret") for role in pair.ROLES]
    with pytest.raises(ValueError, match="single-use"):
        recovery.verify_running(None, tmp_path, plan, confirmation)


@pytest.mark.parametrize("entry,operation,level", [
    ("replacement-maintenance", "activate", "group"),
    ("replacement-pair", "health", "sub"),
    ("session-firewall", "health", "sub"),
    ("replacement-maintenance", "health", "sub"),
])
def test_verification_deploy_rejects_nonverification_writes_before_azure(
        tmp_path, entry, operation, level):
    with pytest.raises(ValueError, match="Verification permits only"):
        recovery.deploy(None, tmp_path, {"verificationOnly": True}, entry, "test",
                        {"operation": operation}, level=level)


def test_verification_what_if_admits_only_known_maintenance_command():
    identifier = pair.PREFIX + pair.CANDIDATES["hmi"]
    plan = {"verificationOnly": True, "recordedCandidates": {"hmi": {"id": identifier}}}
    result = {"status": "Succeeded", "changes": [{
        "changeType": "Modify", "resourceId": identifier + "/runCommands/target-maintenance-v1"}]}
    recovery.admitted_changes(result, plan, "replacement-maintenance")
    result["changes"][0]["resourceId"] = identifier
    with pytest.raises(ValueError, match="out-of-scope"):
        recovery.admitted_changes(result, plan, "replacement-maintenance")


def test_verification_cannot_activate_guest_or_launch_after_deadline(plan, tmp_path):
    plan.update(verificationOnly=True, resumeOnly=False, shutdownMode="manual",
                manualShutdownApprovalReference="owner-approved")
    with pytest.raises(ValueError, match="must not activate"):
        recovery.maintenance(None, tmp_path, plan, "hmi", "activate")
    plan["deadline"] = (recovery.now() - timedelta(seconds=1)).isoformat()
    with pytest.raises(ValueError, match="expired"):
        recovery.verify_running(None, tmp_path, plan,
                                "VERIFY RUNNING REPLACEMENT PAIR " + pair.fingerprint(plan))
    assert not (tmp_path / "state.json").exists()


@pytest.fixture
def plan():
    return {
        "version": 1, "deadline": (recovery.now() + timedelta(minutes=60)).isoformat(),
        "scope": {"tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION},
        "foundation": {"registryName": "registry", "dcrName": "rule"},
        "accessParameters": {
            "hmiSecretResourceId": recovery.subscription_resource("Microsoft.KeyVault/vaults",
                "owned/secrets/hmi", "rg-swutgt-retained-secrets"),
            "edgeSecretResourceId": recovery.subscription_resource("Microsoft.KeyVault/vaults",
                "owned/secrets/edge", "rg-swutgt-retained-secrets"),
        },
    }


def test_what_if_admits_only_original_nic_address_transfer(plan):
    result = {"status": "Succeeded", "changes": [{
        "changeType": "Modify",
        "resourceId": pair.NETWORK_PREFIX + "networkInterfaces/nic-tgt-hmi"}]}
    recovery.admitted_changes(result, plan, "replacement-addresses")
    result["changes"][0]["resourceId"] = pair.PREFIX + "vm-tgt-plant"
    with pytest.raises(ValueError, match="out-of-scope"):
        recovery.admitted_changes(result, plan, "replacement-addresses")


@pytest.mark.parametrize("kind", ["Delete", "Unsupported", "Create"])
def test_destructive_unknown_or_unrelated_changes_are_not_admitted(plan, kind):
    with pytest.raises(ValueError, match="out-of-scope"):
        recovery.admitted_changes({"status": "Succeeded", "changes": [{
            "changeType": kind, "resourceId": pair.PREFIX + "vm-tgt-operator"}]},
            plan, "replacement-pair")


def test_replacement_does_not_adopt_an_existing_machine(plan):
    result = {"status": "Succeeded", "changes": [{
        "changeType": "Modify", "resourceId": pair.PREFIX + pair.CANDIDATES["hmi"]}]}
    with pytest.raises(ValueError, match="already-existing"):
        recovery.admitted_changes(result, plan, "replacement-pair")


def test_secret_grant_must_remain_under_the_exact_planned_secret(plan):
    identifier = plan["accessParameters"]["hmiSecretResourceId"] + "/providers/Microsoft.Authorization/roleAssignments/id"
    result = {"status": "Succeeded", "changes": [{"changeType": "Create", "resourceId": identifier}]}
    recovery.admitted_changes(result, plan, "replacement-access")
    result["changes"][0]["resourceId"] = identifier.replace("/secrets/hmi/", "/")
    with pytest.raises(ValueError, match="out-of-scope"):
        recovery.admitted_changes(result, plan, "replacement-access")


def test_both_private_comparisons_are_required_before_activation():
    successful = {"privateValueReadVerified": True, "operation": "verify-secret"}
    with pytest.raises(ValueError, match="Both"):
        recovery.pair_verified({"hmi": successful})
    with pytest.raises(ValueError, match="Both"):
        recovery.pair_verified({"hmi": successful, "gateway": {**successful, "operation": "activate"}})
    recovery.pair_verified({"hmi": successful, "gateway": successful})


@pytest.mark.parametrize("eventual_success", [True, False])
def test_provider_read_timeout_never_resubmits_or_assumes_a_deployment_canceled(
        plan, tmp_path, monkeypatch, eventual_success):
    identifier = recovery.deployment_id("sub", "existing-single-submission")
    monkeypatch.setattr(recovery, "deploy_arguments", lambda *args: (
        "existing-single-submission", ["deployment", "sub"]))
    monkeypatch.setattr(recovery.time, "sleep", lambda seconds: None)
    ticks = iter([0, 0, 2101])
    monkeypatch.setattr(recovery.time, "monotonic", lambda: next(ticks))

    class Azure:
        writes = 0
        reads = 0

        def invoke(self, *args, **kwargs):
            self.writes += 1

        def get(self, *args, **kwargs):
            self.reads += 1
            if self.reads == 1:
                return None
            if self.reads == 2 or not eventual_success:
                raise TimeoutError("Fixture read timeout, not a failed write")
            return {"properties": {"provisioningState": "Succeeded"}}

    azure = Azure()
    if eventual_success:
        result = recovery.deploy(azure, tmp_path, plan, "session-firewall", "firewall-on", {}, level="sub")
        assert result["properties"]["provisioningState"] == "Succeeded"
        assert recovery.read(tmp_path / "state.json")["pendingDeployment"] is None
    else:
        with pytest.raises(RuntimeError, match="not assumed canceled"):
            recovery.deploy(azure, tmp_path, plan, "session-firewall", "firewall-on", {}, level="sub")
        assert recovery.read(tmp_path / "state.json")["pendingDeployment"] == identifier
    assert azure.writes == 1
    assert all(recovery.read(path)["retryingReadOnly"] is True
               for path in tmp_path.glob("*-observation-timeout.json"))


@pytest.mark.parametrize("state,execution,request_id", [
    ("Succeeded", "Pending", "r"), ("Updating", "Succeeded", "r"), ("Succeeded", "Succeeded", "stale")])
def test_pending_exit_zero_and_stale_results_cannot_satisfy_maintenance(state, execution, request_id):
    result = {"properties": {"provisioningState": state, "instanceView": {
        "executionState": execution, "exitCode": 0, "startTime": recovery.now().isoformat(),
        "output": json.dumps({"vmId": "vm", "requestId": request_id, "operation": "verify-secret",
                             "payloadSha256": "hash", "privateValueReadVerified": True,
                             "servicesHealthy": False})}}}
    with pytest.raises(ValueError):
        recovery.maintenance_result(result, {"vmId": "vm"}, "verify-secret", "r", "hash",
                                    recovery.now().isoformat())


def test_expired_or_stale_watchdog_blocks_first_write(plan, tmp_path):
    with pytest.raises(FileNotFoundError):
        recovery.lease(tmp_path, plan)
    site_power.save(tmp_path / "watchdog.json", {
        "planSha256": pair.fingerprint(plan), "status": "armed",
        "observedAt": (recovery.now() - timedelta(seconds=31)).isoformat()})
    with pytest.raises(ValueError, match="independently armed"):
        recovery.lease(tmp_path, plan)
    site_power.save(tmp_path / "watchdog.json", {
        "planSha256": pair.fingerprint(plan), "status": "armed",
        "observedAt": recovery.now().isoformat()})
    recovery.lease(tmp_path, plan)


def test_manual_admission_needs_no_cost_watchdog_but_still_expires(plan, tmp_path):
    plan.update(resumeOnly=True, shutdownMode="manual",
                manualShutdownApprovalReference="owner-approved")
    recovery.lease(tmp_path, plan)
    assert not (tmp_path / "watchdog.json").exists()
    plan["deadline"] = (recovery.now() + timedelta(minutes=19)).isoformat()
    with pytest.raises(ValueError, match="expired or insufficient"):
        recovery.lease(tmp_path, plan)


@pytest.mark.parametrize("change", [
    {"manualShutdownApprovalReference": ""},
    {"manualShutdownApprovalReference": False},
    {"resumeOnly": False},
    {"shutdownMode": "ignore-checks"},
    {"shutdownMode": "automatic"},
])
def test_manual_shutdown_cannot_be_implicit_or_used_for_initial_replacement(plan, change):
    plan.update(resumeOnly=True, shutdownMode="manual",
                manualShutdownApprovalReference="owner-approved")
    plan.update(change)
    with pytest.raises(ValueError, match="Manual shutdown requires"):
        recovery.shutdown_mode(plan)


def test_manual_window_rejects_automatic_watch_before_any_receipt_or_azure_access(plan, tmp_path):
    plan.update(resumeOnly=True, shutdownMode="manual",
                manualShutdownApprovalReference="owner-approved")
    with pytest.raises(ValueError, match="Automatic VM parking is disabled"):
        recovery.watch(None, tmp_path, plan)
    assert not (tmp_path / "watchdog.json").exists()


@pytest.mark.parametrize("running", [True, False, "candidate-restarted", "additional-restarted"])
def test_manual_parking_requires_owner_deallocation_and_never_issues_vm_power(
        plan, tmp_path, monkeypatch, running):
    bindings = {role: {"id": pair.PREFIX + name, "vmId": name, "principalId": name}
                for role, name in pair.CANDIDATES.items()}
    originals = {role: {"id": pair.PREFIX + "vm-tgt-" + role,
                        "vmId": role, "principalId": role}
                 for role in ("plant", "hmi", "operator", "gateway")}
    plan.update(resumeOnly=True, shutdownMode="manual",
                manualShutdownApprovalReference="owner-approved",
                recordedCandidates=bindings, inspection={"originals": originals},
                fullSiteBindings={role: originals[role] for role in ("plant", "operator")})
    known = {binding["id"]: binding for binding in [*bindings.values(), *originals.values()]}
    monkeypatch.setattr(recovery, "candidate", lambda azure, plan, role, **kwargs: bindings[role])
    monkeypatch.setattr(recovery.firewall_power, "checked_firewall", lambda value: value)

    class Azure:
        reads = {}

        def get(self, identifier, *args, **kwargs):
            if identifier.endswith("/instanceView"):
                self.reads[identifier] = self.reads.get(identifier, 0) + 1
                restarted = ((running == "candidate-restarted"
                              and identifier == bindings["hmi"]["id"] + "/instanceView")
                             or (running == "additional-restarted"
                                 and identifier == originals["plant"]["id"] + "/instanceView"))
                active = running is True or (restarted and self.reads[identifier] > 1)
                return {"statuses": [{"code": "PowerState/running" if active
                                      else "PowerState/deallocated"}]}
            if "/azureFirewalls/" in identifier:
                return {"provisioningState": "Succeeded", "ipConfigurations": []}
            binding = known[identifier]
            return {"id": identifier, "properties": {"vmId": binding["vmId"]},
                    "identity": {"principalId": binding["principalId"]}}

        def invoke(self, *args, **kwargs):
            pytest.fail("Manual shutdown must never issue VM power operations")

    if running:
        with pytest.raises(recovery.ParkingBlocked, match="Owner must deallocate|VM restarted"):
            recovery.park(Azure(), tmp_path, plan)
        state = recovery.read(tmp_path / "state.json")
        assert state["parkingVerified"] is False
        assert state["status"] == "awaiting-manual-shutdown"
    else:
        recovery.park(Azure(), tmp_path, plan)
        assert recovery.read(tmp_path / "state.json")["parkingVerified"] is True


@pytest.mark.parametrize("provider", [None, {"properties": {"provisioningState": "Running"}}])
def test_parking_never_preempts_an_inflight_or_unobserved_deployment(tmp_path, plan, provider):
    site_power.save(tmp_path / "state.json", {"pendingDeployment": "provider-id"})

    class Azure:
        def get(self, *args, **kwargs):
            return provider

        def invoke(self, *args, **kwargs):
            pytest.fail("No power operation may preempt a pending provider deployment")

    with pytest.raises(recovery.ParkingBlocked):
        recovery.park(Azure(), tmp_path, plan)
    assert recovery.read(tmp_path / "state.json")["status"] == "parking-blocked"


def test_replacement_cost_includes_additional_security_hosts_and_retained_disks():
    review = {"tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION,
              "monthlyCostCandidate": {"costCoverageReviewed": True}, "proposedMonthlyTotalUSD": 1365}
    result = recovery.replacement_cost(review)
    assert result["planningTotalMonthlyUSD"] == 1408
    with pytest.raises(ValueError, match="exceeds"):
        recovery.replacement_cost({**review, "proposedMonthlyTotalUSD": 1460})


@pytest.mark.parametrize("fail_gateway", [False, True])
def test_controller_requires_both_comparisons_and_always_parks(
        plan, tmp_path, monkeypatch, fail_gateway):
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    directory = tmp_path / ".local" / "replacement"
    directory.mkdir(parents=True)
    plan.update(inspection={"originals": {}}, vmParameters={}, originalApprovalReference="original")
    site_power.save(directory / "what-if-admitted.json", {
        "planSha256": pair.fingerprint(plan), "allThreeScopesAdmitted": True})
    monkeypatch.setattr(pair, "inspect", lambda *args: plan["inspection"])
    monkeypatch.setattr(recovery, "lease", lambda *args: None)
    monkeypatch.setattr(recovery, "deploy", lambda *args, **kwargs: None)
    monkeypatch.setattr(recovery, "addresses_parameters", lambda *args: {})
    monkeypatch.setattr(recovery, "review_scope", lambda *args: None)
    monkeypatch.setattr(recovery, "candidate", lambda azure, plan, role: {
        "id": role, "vmId": "generation-" + role, "principalId": "identity-" + role})
    monkeypatch.setattr(recovery.firewall_power, "checked_firewall", lambda *args: {
        "provisioningState": "Succeeded", "ipConfigurations": [{"properties": {"privateIPAddress": "10.50.0.4"}}]})
    actions = []

    def maintenance(azure, directory, plan, role, operation):
        actions.append((role, operation))
        if role == "gateway" and operation == "verify-secret" and fail_gateway:
            raise RuntimeError("Private comparison failed")
        return {"operation": operation, "privateValueReadVerified": True}

    class Azure:
        def get(self, *args, **kwargs):
            return {}

    monkeypatch.setattr(recovery, "maintenance", maintenance)
    monkeypatch.setattr(recovery, "park", lambda *args: actions.append(("pair", "park")))
    if fail_gateway:
        with pytest.raises(RuntimeError, match="Private comparison"):
            recovery.apply(Azure(), directory, plan, {}, "REPLACE HMI AND GATEWAY " + pair.fingerprint(plan))
        assert not any(operation == "activate" for role, operation in actions)
        assert not (tmp_path / ".local" / "replacement-active.json").exists()
    else:
        recovery.apply(Azure(), directory, plan, {}, "REPLACE HMI AND GATEWAY " + pair.fingerprint(plan))
        assert actions[:4] == [("hmi", "verify-secret"), ("gateway", "verify-secret"),
                               ("hmi", "activate"), ("gateway", "activate")]
        assert recovery.read(directory / "state.json")["replacementVerified"] is True
    assert actions[-1] == ("pair", "park")


def test_worktree_wide_lock_prevents_different_windows_from_overlapping(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    (tmp_path / ".local").mkdir()
    with recovery.lock(tmp_path / "window-one"):
        with pytest.raises(BlockingIOError):
            with recovery.lock(tmp_path / "window-two"):
                pytest.fail("Different evidence directories must not permit parallel VM/command operations")


def test_active_generation_blocks_legacy_start_but_allows_exact_candidate_parking(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    site_power.save(tmp_path / ".local" / "replacement-active.json", {"version": 1})
    with pytest.raises(ValueError, match="superseded"):
        lifecycle.guard_azure_command(["az", "vm", "start", "--ids", pair.PREFIX + "vm-tgt-hmi"])
    lifecycle.guard_azure_command(["az", "vm", "deallocate", "--ids",
                                   pair.PREFIX + pair.CANDIDATES["hmi"]])


def test_guest_fingerprint_matches_delivered_cloud_init_not_windows_checkout_line_endings(plan):
    delivered = b"print('staged')\n"
    config = {"role": "hmi", "runtimeImage": "pinned", "secretUri": "versioned"}
    document = "#cloud-config\n" + json.dumps({"write_files": [
        {"path": "/opt/target/bootstrap.py", "encoding": "b64",
         "content": base64.b64encode(delivered).decode()},
        {"path": "/opt/target/config.json", "content": json.dumps(config)},
    ]})
    plan["vmParameters"] = {"linuxCustomData": {
        "hmi": base64.b64encode(document.encode()).decode()}}
    binding = recovery.staged_binding(plan, "hmi")
    assert binding == {**config, "bootstrapSha256": hashlib.sha256(delivered).hexdigest()}
    assert binding["bootstrapSha256"] != hashlib.sha256(delivered.replace(b"\n", b"\r\n")).hexdigest()


def test_incomplete_retry_cannot_skip_successful_permissions_or_completed_parking(plan, tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    previous = tmp_path / ".local" / "previous"
    previous.mkdir(parents=True)
    plan["templates"] = {}
    site_power.save(previous / "plan.json", plan)
    site_power.save(previous / "state.json", {
        "status": "parked", "candidates": {"hmi": {}, "gateway": {}}})
    monkeypatch.setattr(recovery, "compiled_templates", lambda *args: {})
    with pytest.raises(ValueError, match="verified"):
        recovery.prepare_window(None, previous / "plan.json", tmp_path / ".local" / "next")
    with pytest.raises(ValueError, match="access deployment"):
        recovery.prepare_window(None, previous / "plan.json", tmp_path / ".local" / "next",
                                retry_incomplete=True)


def test_offline_pending_projection_admits_only_startup_with_unchanged_archived_success(tmp_path, monkeypatch):
    binding = {"id": pair.PREFIX + pair.CANDIDATES["hmi"], "vmId": "generation"}
    resource = {"id": binding["id"] + "/runCommands/target-maintenance-v1", "properties": {
        "provisioningState": "Succeeded",
        "parameters": [{"name": "request", "value": "original-request"}],
        "instanceView": {"executionState": "Succeeded", "exitCode": 0,
                         "output": json.dumps({"vmId": "generation"})}}}
    site_power.save(tmp_path / "archived-resource.json", resource)
    parked = json.loads(json.dumps(resource))
    parked["properties"]["instanceView"] = {"executionState": "Pending", "exitCode": 0}
    monkeypatch.setattr(recovery, "read_commands", lambda *args: [parked])
    witness = recovery.parked_commands(None, binding, tmp_path)
    assert witness[0]["admittedOnlyForVmStartup"]
    assert witness[0]["freshExecutionVerified"] is False
    with pytest.raises(pair.CommandInFlight):
        recovery.commands(None, binding["id"])
    parked["properties"]["parameters"][0]["value"] = "unobserved-request"
    with pytest.raises(ValueError, match="unchanged archived"):
        recovery.parked_commands(None, binding, tmp_path)


def test_updating_provider_resource_cannot_use_an_old_success_witness(tmp_path, monkeypatch):
    binding = {"id": pair.PREFIX + pair.CANDIDATES["hmi"], "vmId": "generation"}
    monkeypatch.setattr(recovery, "read_commands", lambda *args: [{
        "id": binding["id"] + "/runCommands/target-maintenance-v1",
        "properties": {"provisioningState": "Updating"}}])
    with pytest.raises(ValueError, match="closed provider"):
        recovery.parked_commands(None, binding, tmp_path)


@pytest.mark.parametrize("drift", ["none", "generation", "disk"])
def test_resource_id_casing_is_not_identity_drift_but_recreated_vm_or_disk_is(drift):
    original = {"hmi": {"id": pair.PREFIX + pair.CANDIDATES["hmi"], "vmId": "generation",
                       "principalId": "identity", "osDiskId": "/resourceGroups/owned/disks/original"}}
    actual = json.loads(json.dumps(original))
    actual["hmi"]["osDiskId"] = "/resourceGroups/OWNED/disks/original"
    if drift == "generation":
        actual["hmi"]["vmId"] = "new-generation"
    elif drift == "disk":
        actual["hmi"]["osDiskId"] = "/resourceGroups/OWNED/disks/different"
    assert (recovery.canonical_bindings(actual) == recovery.canonical_bindings(original)) is (drift == "none")


def test_full_site_without_bounded_observer_cannot_start(plan, tmp_path, monkeypatch):
    monkeypatch.setattr(migration, "pending_path", lambda: tmp_path / "migration.json")
    plan.update(resumeOnly=True, fullSiteBindings={"plant": {"id": "plant"}})
    with pytest.raises(ValueError, match="observer"):
        recovery.resume(None, tmp_path, plan, "RESUME REPLACEMENT PAIR " + pair.fingerprint(plan))


@pytest.mark.parametrize("drift", [None, "hash", "unverified", "pending", "outside"])
def test_parked_observation_failures_keep_a_verified_lineage_without_rebinding_history(
        tmp_path, monkeypatch, drift):
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    root = tmp_path / ".local" / "active" / "plan.json"
    original = {"resumeOnly": False}
    site_power.save(root, original)
    site_power.save(root.parent / "state.json", {
        "status": "parked", "replacementVerified": True, "planSha256": pair.fingerprint(original)})
    active = {"planPath": str(root), "planSha256": pair.fingerprint(original)}
    previous_path, previous = root, original
    for name in ("failed-observation-1", "failed-observation-2"):
        path = tmp_path / ".local" / name / "plan.json"
        plan = {"resumeOnly": True, "previousEvidenceDirectory": str(previous_path.parent),
                "previousPlanSha256": pair.fingerprint(previous)}
        site_power.save(path, plan)
        site_power.save(path.parent / "state.json", {
            "status": "parked", "replacementVerified": True, "planSha256": pair.fingerprint(plan),
            "operationError": {"type": "gaierror", "message": "synthetic query failure"}})
        previous_path, previous = path, plan
    if drift in ("hash", "outside"):
        previous["previousPlanSha256" if drift == "hash" else "previousEvidenceDirectory"] = (
            "changed" if drift == "hash" else str(tmp_path / "outside"))
        site_power.save(path, previous)
        state = recovery.read(path.parent / "state.json")
        state["planSha256"] = pair.fingerprint(previous)
        site_power.save(path.parent / "state.json", state)
    elif drift in ("unverified", "pending"):
        state = recovery.read(path.parent / "state.json")
        state["replacementVerified" if drift == "unverified" else "pendingDeployment"] = (
            False if drift == "unverified" else "unfinished-provider-operation")
        site_power.save(path.parent / "state.json", state)
    if drift:
        with pytest.raises(ValueError, match="lineage"):
            recovery.active_plan_ancestor(active, path)
    else:
        recovery.active_plan_ancestor(active, path)
        assert recovery.read(root) == original
        assert active == {"planPath": str(root), "planSha256": pair.fingerprint(original)}


def test_additional_command_provider_operation_blocks_power(monkeypatch):
    from types import SimpleNamespace
    binding = {"id": pair.PREFIX + "vm-tgt-plant"}
    azure = SimpleNamespace(get=lambda *args: {"value": [{
        "id": binding["id"] + "/runCommands/old",
        "properties": {"provisioningState": "Updating"}}]})
    with pytest.raises(pair.CommandInFlight, match="unresolved"):
        recovery.additional_commands_closed(azure, binding)


def test_missing_startup_power_is_observed_until_explicit_running(monkeypatch, capsys):
    from types import SimpleNamespace
    views = iter([
        {"statuses": [{"code": "ProvisioningState/updating"}]},
        {"statuses": [{"code": "PowerState/starting"}]},
        {"statuses": [{"code": "PowerState/running"}]},
    ])
    sleeps = []
    monkeypatch.setattr(recovery.time, "sleep", sleeps.append)
    recovery.wait_running(SimpleNamespace(get=lambda *args: next(views)), "owned-vm")
    assert sleeps == [10, 10]
    assert "waiting-for-vm-power-state" in capsys.readouterr().out


@pytest.mark.parametrize("ambiguous", [False, True])
def test_missing_power_times_out_but_ambiguous_power_fails_closed(monkeypatch, ambiguous):
    from types import SimpleNamespace
    ticks = iter([0, 601])
    monkeypatch.setattr(recovery.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(recovery.time, "sleep", lambda *args: pytest.fail("No unbounded power wait"))
    statuses = ([{"code": "PowerState/running"}, {"code": "PowerState/stopped"}]
                if ambiguous else [])
    azure = SimpleNamespace(get=lambda *args: {"statuses": statuses})
    with pytest.raises(ValueError if ambiguous else RuntimeError,
                       match="unambiguous" if ambiguous else "explicit running"):
        recovery.wait_running(azure, "owned-vm")


def test_additional_boot_commands_must_close_before_observation(monkeypatch):
    from types import SimpleNamespace
    states = iter(["Updating", "Succeeded"])
    binding = {"id": pair.PREFIX + "vm-tgt-plant"}
    azure = SimpleNamespace(get=lambda *args: {"value": [{
        "id": binding["id"] + "/runCommands/old",
        "properties": {"provisioningState": next(states)}}]})
    sleeps = []
    monkeypatch.setattr(recovery.time, "sleep", sleeps.append)
    result = recovery.wait_additional_commands_terminal(azure, binding)
    assert sleeps == [5]
    assert result[0]["provisioningState"] == "Succeeded"


def test_additional_provider_block_is_durable_and_never_deallocated(plan, tmp_path, monkeypatch):
    binding = {"id": pair.PREFIX + "vm-tgt-plant"}
    plan["fullSiteBindings"] = {"plant": binding}
    monkeypatch.setattr(pair, "unchanged_generation", lambda *args: None)

    class Azure:
        def get(self, identifier):
            if identifier.endswith("/instanceView"):
                return {"statuses": [{"code": "PowerState/running"}]}
            return {"value": [{"id": binding["id"] + "/runCommands/old",
                               "properties": {"provisioningState": "Updating"}}]}

        def invoke(self, *args, **kwargs):
            pytest.fail("An unresolved command must never be interrupted")

    with pytest.raises(recovery.ParkingBlocked, match="vm-tgt-plant"):
        recovery.park(Azure(), tmp_path, plan)
    assert recovery.read(tmp_path / "state.json")["status"] == "parking-blocked"


@pytest.mark.parametrize("error_type", [recovery.ParkingBlocked, pair.CommandInFlight])
def test_watchdog_retries_provider_guard_without_changing_deadline(
        plan, tmp_path, monkeypatch, error_type):
    import contextlib
    observed = recovery.now()
    plan["deadline"] = (observed - timedelta(minutes=1)).isoformat()
    digest = pair.fingerprint(plan)
    attempts = []
    monkeypatch.setattr(recovery, "now", lambda: observed)
    monkeypatch.setattr(recovery, "lock", lambda *args: contextlib.nullcontext())
    monkeypatch.setattr(recovery.time, "sleep", lambda *args: None)

    def park(*args):
        attempts.append(True)
        if len(attempts) == 1:
            raise error_type("vm-tgt-plant provider command remains unresolved")
        assert recovery.read(tmp_path / "state.json")["status"] == "parking-blocked"

    monkeypatch.setattr(recovery, "park", park)
    recovery.watch(None, tmp_path, plan)
    assert len(attempts) == 2
    assert recovery.read(tmp_path / "watchdog.json")["status"] == "parked"
    assert list(tmp_path.glob("*-watchdog-waiting-provider.json"))
    assert pair.fingerprint(plan) == digest


def test_watchdog_persists_failed_cleanup_after_existing_retry_bound(plan, tmp_path, monkeypatch):
    import contextlib
    observed = recovery.now()
    plan["deadline"] = (observed - timedelta(minutes=31)).isoformat()
    monkeypatch.setattr(recovery, "now", lambda: observed)
    monkeypatch.setattr(recovery, "lock", lambda *args: contextlib.nullcontext())

    def park(*args):
        raise pair.CommandInFlight("vm-tgt-plant provider command remains unresolved")

    monkeypatch.setattr(recovery, "park", park)
    with pytest.raises(recovery.ParkingBlocked, match="intervention required"):
        recovery.watch(None, tmp_path, plan)
    report = recovery.read(tmp_path / "watchdog.json")
    assert report["status"] == "parking-failed"
    assert report["retryUntil"] == (
        datetime.fromisoformat(plan["deadline"]) + timedelta(minutes=30)).isoformat()
    assert "vm-tgt-plant" in report["message"]
    assert list(tmp_path.glob("*-watchdog-parking-failed.json"))


@pytest.mark.parametrize("changed", [
    "infra/replacement-machines.bicep", "scripts/vm_bootstrap.py",
    "infra/firewall-service.bicep", "infra/secret-role.bicep",
    "infra/target-profile.bicep", "config/environment.json", "infra/unknown.bicep",
])
def test_demo_adoption_cannot_silently_upgrade_replacement_or_bootstrap(changed, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(recovery.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(stdout=changed + "\n"))
    with pytest.raises(ValueError, match="upgrade review"):
        recovery.compatible_demo_sources({"sourceSha": "a" * 40})


def test_demo_adoption_records_only_known_cloud_only_changes(monkeypatch):
    from types import SimpleNamespace
    changes = ["config/demo-cyber-reviewers.json", "infra/cyber-impact-agent.bicep",
               "infra/monitoring-services.bicep",
               "infra/monitoring-model-deployment.bicep", "infra/monitoring-model-update.bicep",
               "infra/security-detections.bicep", "infra/workspace.bicep",
               "config/agentic-demo-runtime.example.json", "config/exposure-assessor-agent.json",
               "config/operator-coach-agent.json", "config/response-coordinator-agent.json",
               "infra/entra/target-role-groups.bicep", "infra/entra/target-role-group-owners.bicep",
               "infra/target-role-groups.bicep", "infra/evidence-environment.bicep",
               "infra/evidence-email-egress.bicep", "infra/evidence-foundry-egress.bicep",
               "config/monitoring-worker.example.json", "config/plant-assessment-agent.json",
               "infra/evidence-portal.bicep", "infra/evidence-native-security-egress.bicep",
               "infra/native-security-read-access.bicep", "infra/native-security-role.bicep",
               "infra/monitoring-agent-update.bicep", "infra/monitoring-invocation-access.bicep",
               "infra/procedure-library-access.bicep", "infra/procedure-library-role.bicep"]
    monkeypatch.setattr(recovery.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(stdout="\n".join(changes)))
    monkeypatch.setattr(recovery, "source", lambda: "b" * 40)
    result = recovery.compatible_demo_sources({"sourceSha": "a" * 40})
    assert result == {"fromSourceSha": "a" * 40, "toSourceSha": "b" * 40,
                      "nonSiteInputChanges": sorted(changes)}


def test_measured_latency_cannot_substitute_an_unrelated_cloud_event():
    from demo_monitor import latency_records
    row = ["one", "2026-12-02T00:00:00Z", "2026-12-02T00:00:04Z"]
    assert latency_records([row], ["one"]) == {"one": 4.0}
    with pytest.raises(ValueError, match="verified operator"):
        latency_records([row], ["different"])
    with pytest.raises(RuntimeError, match="missing"):
        latency_records([], ["one"])


@pytest.mark.parametrize("fail_comparison", [False, True])
@pytest.mark.parametrize("manual", [False, True])
@pytest.mark.parametrize("migrating", [False, True])
def test_full_site_starts_after_private_comparisons_and_respects_shutdown_owner(
        plan, tmp_path, monkeypatch, fail_comparison, manual, migrating):
    import paired_runtime_lifecycle as migration
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    bindings = {role: {"id": pair.PREFIX + name, "vmId": role, "principalId": role}
                for role, name in pair.CANDIDATES.items()}
    extra = {role: {"id": pair.PREFIX + "vm-tgt-" + role, "vmId": role, "principalId": role}
             for role in ("plant", "operator")}
    plan.update(resumeOnly=True, recordedCandidates=bindings, fullSiteBindings=extra,
                originalApprovalReference="original",
                inspection={"originals": extra}, previousEvidenceDirectory=str(tmp_path))
    if manual:
        plan.update(shutdownMode="manual", manualShutdownApprovalReference="owner-approved")
    actions = []
    if migrating:
        plan.update(runtimeMigration={}, maintenanceOnly=True)
        site_power.save(tmp_path / "what-if-admitted.json", {
            "planSha256": pair.fingerprint(plan), "coordinatedRuntimeScopesAdmitted": True})
        monkeypatch.setattr(migration, "validate_window", lambda *args: None)
        monkeypatch.setattr(migration, "execute", lambda *args: actions.append("migration"))
        monkeypatch.setattr(migration, "finish_parked",
                            lambda *args: pytest.fail("No migration adoption without real parked evidence"))
    monkeypatch.setattr(recovery, "candidate", lambda azure, plan, role: bindings[role])
    monkeypatch.setattr(pair, "original_binding", lambda *args: None)
    monkeypatch.setattr(recovery, "lease", lambda *args: None)
    monkeypatch.setattr(recovery, "review_scope", lambda *args: None)
    monkeypatch.setattr(recovery, "deploy", lambda *args, **kwargs: None)
    monkeypatch.setattr(recovery, "parked_commands", lambda *args: [])
    monkeypatch.setattr(recovery, "wait_commands_terminal", lambda *args: [])
    monkeypatch.setattr(recovery, "additional_commands_closed", lambda *args: [])
    monkeypatch.setattr(recovery.firewall_power, "checked_firewall", lambda *args: {
        "ipConfigurations": [{"properties": {"privateIPAddress": "10.50.0.4"}}]})
    monkeypatch.setattr(recovery, "park", lambda *args: actions.append("park"))

    def maintenance(azure, directory, plan, role, operation):
        actions.append(role + ":" + operation)
        if fail_comparison and role == "gateway" and operation == "verify-secret":
            raise RuntimeError("comparison failure")
        return {"operation": operation, "privateValueReadVerified": True}

    monkeypatch.setattr(recovery, "maintenance", maintenance)

    class Azure:
        def get(self, *args, **kwargs):
            return {"statuses": [{"code": "PowerState/running"}]}

        def invoke(self, *args):
            actions.append(args[args.index("--ids") + 1])

    def observer(*args):
        actions.append("observe")
        return {"humanControlVerified": False}

    confirmation = ("MIGRATE REPLACEMENT PAIR " if migrating
                    else "RESUME REPLACEMENT PAIR ") + pair.fingerprint(plan)
    if fail_comparison:
        with pytest.raises(RuntimeError, match="comparison"):
            recovery.resume(Azure(), tmp_path, plan, confirmation, acceptance=observer)
        assert not any(binding["id"] in actions for binding in extra.values())
        assert "observe" not in actions
    else:
        recovery.resume(Azure(), tmp_path, plan, confirmation, acceptance=observer)
        if migrating:
            assert "migration" in actions
            assert "observe" not in actions
            assert not (tmp_path / ".local" / "replacement-active.json").exists()
        else:
            assert actions.index(extra["plant"]["id"]) > actions.index("gateway:health")
            assert actions.index("observe") > actions.index(extra["operator"]["id"])
        state = recovery.read(tmp_path / "state.json")
        if not migrating:
            assert state["demoObservation"]["humanControlVerified"] is False
        assert state["endToEndDemoVerified"] is False
    if manual:
        assert "park" not in actions
        state = recovery.read(tmp_path / "state.json")
        assert state["status"] == "awaiting-manual-shutdown"
        assert state["parkingVerified"] is False
    else:
        assert actions[-1] == "park"
