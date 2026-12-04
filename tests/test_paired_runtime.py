import base64
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import types
import zlib

import pytest

import lifecycle
import paired_runtime as contract
import paired_runtime_guest as guest
import paired_runtime_lifecycle as controller
import replacement_lifecycle as recovery
import site_power
from test_hmi_update import DockerFixture


OLD = "acrtgtfixture.azurecr.io/target-runtime@sha256:" + "1" * 64
NEW = "acrtgtfixture.azurecr.io/target-runtime@sha256:" + "2" * 64
TIME = datetime(2026, 12, 3, 10, tzinfo=timezone.utc)
SCOPE = {"tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION}
PREFIX = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/rg-swutgt-u001-site/providers/"


@pytest.fixture
def migration(tmp_path, monkeypatch):
    spec = {
        "version": 1, "scope": SCOPE, "transactionId": "a" * 32,
        "sourceSha": "b" * 40, "imageSourceSha": "c" * 40, "basePlanSha256": "d" * 64,
        "networkSha256": contract.fingerprint({"fixture": True}),
        "guestBundleSha256": hashlib.sha256(b"synthetic-guest-bundle").hexdigest(),
        "createdAt": TIME.isoformat(), "expiresAt": (TIME + timedelta(minutes=45)).isoformat(),
        "rollbackUntil": (TIME + timedelta(minutes=55)).isoformat(),
        "previousImage": OLD, "targetImage": NEW,
        "registryDataEndpoints": ["acrtgtfixture.westus3.data.azurecr.io"],
        "imageApprovalReference": "synthetic-offline-fixture-not-a-live-approval",
        "runtimeFiles": {name: "e" * 64 for name in
                         ("hmi.py", "hmi_server.py", "collector.py", "relay.py")},
        "bindings": {}}
    roots, engines, metadata = {}, {}, {}
    for role, index in (("hmi", 1), ("gateway", 2)):
        root = tmp_path / role
        root.mkdir()
        (root / "secrets").mkdir()
        config = {"role": role, "registry": "acrtgtfixture.azurecr.io",
                  "runtimeImage": OLD, "secretUri": "https://fixture.vault.azure.net/secrets/runtime/version"}
        (root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        for name, value in (("bootstrap.py", "fixture-bootstrap"),
                            ("runtime.env", "FIXTURE_CREDENTIAL=synthetic-only"),
                            ("secrets/client.key", "synthetic-key-not-a-real-credential"),
                            ("unit.service", "[Service]\nExecStart=/fixture/bootstrap.py\n"),
                            ("bootstrap-complete", OLD)):
            (root / name).write_text(value, encoding="utf-8")
        binding = {
            "id": PREFIX + "Microsoft.Compute/virtualMachines/vm-tgt-" + role + "-r1",
            "nicId": PREFIX + "Microsoft.Network/networkInterfaces/nic-tgt-" + role + "-r1",
            "osDiskId": PREFIX + "Microsoft.Compute/disks/fixture-" + role,
            "vmId": f"00000000-0000-4000-8000-{index:012d}",
            "principalId": f"00000000-0000-4000-8001-{index:012d}",
            "privateIP": contract.ADDRESSES[role],
            "configSha256": guest.digest(root / "config.json"),
            "bootstrapSha256": guest.digest(root / "bootstrap.py"), "payloadSha256": "f" * 64}
        binding["bootUnitSha256"] = guest.digest(root / "unit.service")
        spec["bindings"][role] = binding
        verification = {"vmId": binding["vmId"], "role": role, "payloadSha256": "f" * 64,
                        "secretUri": config["secretUri"], "runtimeImage": OLD,
                        "bootstrapSha256": binding["bootstrapSha256"]}
        (root / "replacement-verification.json").write_text(json.dumps(verification), encoding="utf-8")
        engine = DockerFixture()
        original = engine.containers["original"]
        original["Config"]["Image"] = OLD
        original["HostConfig"]["RestartPolicy"] = {"Name": "unless-stopped", "MaximumRetryCount": 0}
        engine.containers = {}
        for number, name in enumerate(guest.SERVICES[role]):
            value = copy.deepcopy(original)
            value["Id"], value["Name"] = f"{role}-old-{number}", "/" + name
            if name != "target-hmi":
                value["Config"].update(
                    Entrypoint=["python", "-m"], Cmd=[{
                        "target-audit": "target.audit_server", "target-collector": "target.collector",
                        "target-relay": "target.relay"}[name]],
                    User="10002:10001" if name == "target-relay" else "10001:10001")
                value["HostConfig"]["CapAdd"] = []
            if name == "target-relay":
                value["HostConfig"]["Binds"] = ["/var/lib/target:/data"]
            engine.containers[value["Id"]] = value
        roots[role], engines[role] = root, engine
        metadata[role] = {
            "compute": {"vmId": binding["vmId"], "resourceId": binding["id"],
                        "subscriptionId": SCOPE["subscriptionId"]},
            "network": {"interface": [{"ipv4": {"ipAddress": [
                {"privateIpAddress": binding["privateIP"]}]}}]}}
    model = types.SimpleNamespace(
        spec=spec, roots=roots, engines=engines, metadata=metadata,
        now=TIME + timedelta(minutes=1), on_pull=lambda: None,
        fail_health=None, calls=[], reports=[],
        original_configs={role: (root / "config.json").read_bytes() for role, root in roots.items()})

    def invoke(role, action, request=None):
        root, engine = roots[role], engines[role]
        with monkeypatch.context() as patch:
            patch.setattr(guest, "ROOT", root)
            patch.setattr(guest, "UNIT", root / "unit.service")
            patch.setattr(guest.shared, "ROOT", root)
            patch.setattr(guest.shared, "HOOK", root / "foreign-hook")
            patch.setattr(guest.shared, "UNIT", root / "foreign-unit")
            patch.setattr(guest, "metadata", lambda: metadata[role])
            patch.setattr(guest.shared, "pull", lambda value: model.on_pull())
            patch.setattr(guest, "image_source", lambda value: None)
            patch.setattr(guest, "file_identity", lambda value: {"synthetic-persistent-db": [1, 42]})
            def health(value, actual_role, nonce):
                if model.fail_health == role:
                    raise RuntimeError("Synthetic health failure")
                config = json.loads((root / "config.json").read_text())
                expected_image = config["runtimeImage"]
                assert (root / "bootstrap-complete").read_text() == expected_image
                assert json.loads((root / "replacement-verification.json").read_text())["runtimeImage"] == expected_image
                for name in guest.SERVICES[role]:
                    observed = engine.inspect(name)
                    assert observed["Config"]["Image"] == expected_image and observed["State"]["Running"]
            patch.setattr(guest, "health", health)
            if os.name == "nt":
                # The guest is Linux-only; Windows unit tests model its file/lock syscalls.
                patch.setitem(sys.modules, "fcntl", types.SimpleNamespace(
                    LOCK_EX=1, LOCK_NB=2, flock=lambda *args: None))
                patch.setattr(guest, "write", lambda path, content: path.write_bytes(content))
            return guest.run(spec, SCOPE, role, action, request or "1" * 32,
                             engine=engine, clock=lambda: model.now)

    class Transport:
        def preflight(self, value):
            assert value is spec

        def run(self, value, role, action, request):
            model.calls.append((role, action))
            return invoke(role, action, request)

    model.invoke = invoke
    model.transact = lambda: contract.transact(
        spec, SCOPE, Transport(), lambda report: model.reports.append(copy.deepcopy(report)),
        clock=lambda: model.now)
    return model


def assert_images(model, image):
    for role, root in model.roots.items():
        assert json.loads((root / "config.json").read_text())["runtimeImage"] == image
        assert (root / "bootstrap-complete").read_text() == image
        for name in guest.SERVICES[role]:
            value = model.engines[role].inspect(name)
            assert value["State"]["Running"] is True and value["Config"]["Image"] == image


def test_transaction_updates_all_four_preserves_settings_and_retains_rollback(migration):
    report = migration.transact()
    assert report["status"] == "verified-awaiting-parking-and-adoption"
    assert report["acceptedForNormalStartup"] is False
    assert migration.calls == [(role, action) for action in ("stage", "apply", "verify")
                               for role in contract.ROLES]
    assert_images(migration, NEW)
    for role, engine in migration.engines.items():
        for number, name in enumerate(guest.SERVICES[role]):
            old = engine.inspect(f"{role}-old-{number}")
            assert old["Name"] == "/" + name + "-rollback-" + migration.spec["transactionId"]
            assert old["State"]["Running"] is False and old["Config"]["Image"] == OLD
        assert "synthetic-only" in (migration.roots[role] / "runtime.env").read_text()
    assert "FIXTURE_CREDENTIAL" not in json.dumps(report)
    assert "synthetic-key" not in json.dumps(report)


def test_late_image_preparation_cannot_begin_container_changes(migration):
    migration.on_pull = lambda: setattr(
        migration, "now", contract.instant(migration.spec["expiresAt"]) + timedelta(seconds=1))
    with pytest.raises(contract.MigrationFailed) as result:
        migration.transact()
    assert result.value.receipt["rollbackVerified"] is True
    assert not any(action == "apply" for _, action in migration.calls)
    assert_images(migration, OLD)
    assert all(not engine.calls for engine in migration.engines.values())


def test_expiry_between_stop_and_rename_rolls_back_without_late_forward_operations(migration):
    engine = migration.engines["hmi"]
    call = engine.call
    def expires(method, path, body=None):
        result = call(method, path, body)
        if "/stop?" in path:
            migration.now = contract.instant(migration.spec["expiresAt"]) + timedelta(seconds=1)
        return result
    engine.call = expires
    with pytest.raises(contract.MigrationFailed) as result:
        migration.transact()
    assert result.value.receipt["rollbackVerified"] is True
    assert not any("-rollback-" in path for _, path in engine.calls)
    assert_images(migration, OLD)


@pytest.mark.parametrize("lose_response", [False, True])
def test_partial_second_host_failure_restores_both_original_hosts(migration, lose_response):
    engine = migration.engines["gateway"]
    call = engine.call
    if lose_response:
        engine.lose_create_response = True
    else:
        def fails_once(method, path, body=None):
            if path.endswith("/start") and "candidate-" in path:
                engine.call = call
                raise RuntimeError("Synthetic candidate start failure")
            return call(method, path, body)
        engine.call = fails_once
    with pytest.raises(contract.MigrationFailed) as result:
        migration.transact()
    assert result.value.receipt["rollbackVerified"] is True
    assert_images(migration, OLD)
    for role, engine in migration.engines.items():
        assert set(engine.containers) == {f"{role}-old-0", f"{role}-old-1"}


def test_failed_rollback_is_explicit_and_never_accepted(migration):
    migration.fail_health = "gateway"
    with pytest.raises(contract.MigrationFailed) as result:
        migration.transact()
    receipt = result.value.receipt
    assert receipt["rollbackVerified"] is False
    assert receipt["rollback"]["gateway"]["verified"] is False
    assert receipt["acceptedForNormalStartup"] is False and receipt["status"] == "failed"
    assert "failureType" in receipt["rollback"]["gateway"]


def test_settings_drift_during_preparation_cannot_be_called_unchanged_rollback(migration):
    migration.on_pull = lambda: (migration.roots["hmi"] / "runtime.env").write_text("foreign-change")
    with pytest.raises(contract.MigrationFailed) as result:
        migration.transact()
    assert result.value.receipt["rollbackVerified"] is False
    assert result.value.receipt["rollback"]["hmi"]["verified"] is False
    assert not any(action == "apply" for _, action in migration.calls)


@pytest.mark.parametrize("field,value", [
    ("expiresAt", (TIME + timedelta(seconds=1)).isoformat()),
    ("previousImage", NEW),
    ("targetImage", "acrtgtother.azurecr.io/target-runtime@sha256:" + "2" * 64),
    ("imageApprovalReference", ""),
])
def test_invalid_or_expired_plan_is_rejected_without_transport(migration, field, value):
    migration.spec[field] = value
    with pytest.raises(ValueError):
        migration.transact()
    assert migration.calls == []


@pytest.mark.parametrize("change", ["vm", "network", "config", "bootstrap", "unit", "overlay"])
def test_stale_guest_bindings_are_rejected_before_container_mutation(migration, change):
    if change == "vm":
        migration.metadata["hmi"]["compute"]["vmId"] = "foreign"
    elif change == "network":
        migration.metadata["hmi"]["network"]["interface"][0]["ipv4"]["ipAddress"][0]["privateIpAddress"] = "10.50.2.14"
    else:
        name = {"config": "config.json", "bootstrap": "bootstrap.py",
                "unit": "unit.service", "overlay": "foreign-hook"}[change]
        (migration.roots["hmi"] / name).write_text("{}")
    with pytest.raises(ValueError):
        migration.invoke("hmi", "stage")
    assert migration.engines["hmi"].calls == []


def test_a_staged_transaction_cannot_be_rebound_to_a_new_source_or_replayed(migration):
    migration.invoke("hmi", "stage")
    with pytest.raises(ValueError, match="unused transaction"):
        migration.invoke("hmi", "stage")
    migration.spec["sourceSha"] = "9" * 40
    with pytest.raises(ValueError, match="different transaction"):
        migration.invoke("hmi", "apply")
    assert migration.engines["hmi"].calls == []


def test_another_transaction_cannot_overlap_unresolved_guest_state(migration):
    original_id = migration.spec["transactionId"]
    migration.invoke("hmi", "stage")
    migration.spec["transactionId"] = "2" * 32
    with pytest.raises(ValueError, match="unresolved or unexpired"):
        migration.invoke("hmi", "stage")
    migration.spec["transactionId"] = original_id
    migration.invoke("hmi", "rollback")
    migration.spec["transactionId"] = "2" * 32
    migration.invoke("hmi", "stage")


def test_rollback_after_its_absolute_deadline_is_rejected(migration):
    migration.transact()
    migration.now = contract.instant(migration.spec["rollbackUntil"])
    calls = copy.deepcopy(migration.engines["hmi"].calls)
    with pytest.raises(ValueError, match="expired"):
        migration.invoke("hmi", "rollback")
    assert migration.engines["hmi"].calls == calls


@pytest.mark.parametrize("mutation", ["request", "image", "secret", "flag", "timestamp"])
def test_stale_or_secret_bearing_receipts_are_rejected(migration, mutation):
    receipt = migration.invoke("hmi", "stage")
    if mutation == "request":
        receipt["requestId"] = "2" * 32
    elif mutation == "image":
        receipt["runtimeImage"] = NEW
    elif mutation == "secret":
        receipt["environment"] = "must-never-be-a-receipt"
    elif mutation == "flag":
        receipt["verified"] = 1
    else:
        receipt["observedAt"] = None
    with pytest.raises(ValueError):
        contract.validate_receipt(migration.spec, "hmi", "stage", "1" * 32, receipt)


def test_pulled_image_source_is_checked_in_an_isolated_container(migration, monkeypatch):
    calls = []
    def command(*args, **kwargs):
        calls.append(args)
        return json.dumps({})
    monkeypatch.setattr(guest.shared, "command", command)
    with pytest.raises(ValueError, match="reviewed runtime"):
        guest.image_source(migration.spec)
    args = calls[0]
    assert args[args.index("--network") + 1] == "none"
    assert "--read-only" in args and "--env-file" not in args and "-v" not in args


def test_pending_migration_blocks_prepare_and_resume_but_not_parking_entry(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    site_power.save(controller.pending_path(), {"status": "pending"})
    with pytest.raises(ValueError, match="unresolved"):
        recovery.prepare_window(None, None, tmp_path / "next")
    with pytest.raises(ValueError, match="unresolved"):
        recovery.resume(None, tmp_path, {}, "")


@pytest.fixture(params=[False, True])
def parked_migration(migration, tmp_path, monkeypatch, request):
    root = tmp_path / "host"
    directory = root / ".local" / "window"
    directory.mkdir(parents=True)
    monkeypatch.setattr(lifecycle, "ROOT", root)
    monkeypatch.setattr(lifecycle, "replacement_binding_path", lambda: root / ".local" / "replacement-active.json")
    report = migration.transact()
    configurations = {}
    for role in contract.ROLES:
        configurations[role] = base64.b64encode(("#cloud-config\n" + json.dumps({
            "write_files": [
                {"path": "/opt/target/config.json", "content": migration.original_configs[role].decode()},
                {"path": "/opt/target/bootstrap.py", "encoding": "b64",
                 "content": base64.b64encode((migration.roots[role] / "bootstrap.py").read_bytes()).decode()},
                {"path": "/etc/systemd/system/target-bootstrap.service",
                 "content": (migration.roots[role] / "unit.service").read_text()}]
        })).encode()).decode()
    candidates = {role: {key: value for key, value in binding.items()
                         if key in ("id", "vmId", "principalId", "osDiskId")}
                  for role, binding in migration.spec["bindings"].items()}
    plan = {"runtimeMigration": migration.spec, "maintenanceOnly": True,
            "templates": {controller.ENTRY: {}}, "recordedCandidates": candidates,
            "inspection": {"originals": {}}, "vmParameters": {"linuxCustomData": configurations}}
    if request.param:
        plan.update(resumeOnly=True, shutdownMode="manual",
                    manualShutdownApprovalReference="owner-approved")
    site_power.save(directory / "plan.json", plan)
    site_power.save(directory / "state.json", {
        "status": "parked", "pendingDeployment": None, "planSha256": contract.fingerprint(plan)})
    site_power.save(directory / "runtime-migration.json", report)
    site_power.save(controller.pending_path(), {
        "status": "pending", "specSha256": contract.fingerprint(migration.spec),
        "windowPlanSha256": contract.fingerprint(plan)})
    monkeypatch.setattr(controller, "network_snapshot", lambda azure: {"fixture": True})
    monkeypatch.setattr(recovery.firewall_power, "checked_firewall", lambda value: value)
    class Azure:
        running = False
        def get(self, identifier, *args, **kwargs):
            if identifier.endswith("/fw-site"):
                return {"ipConfigurations": [], "provisioningState": "Succeeded"}
            if identifier.endswith("/instanceView"):
                return {"statuses": [{"code": "PowerState/running" if self.running else "PowerState/deallocated"}]}
            binding = next(value for value in candidates.values() if value["id"] == identifier)
            return {"id": identifier, "identity": {"principalId": binding["principalId"]},
                    "properties": {"vmId": binding["vmId"], "storageProfile": {
                        "osDisk": {"managedDisk": {"id": binding["osDiskId"]}}}}}
    return migration, directory, plan, Azure()


def test_adoption_creates_new_immutable_lineage_only_after_verified_parking(parked_migration):
    migration, directory, plan, azure = parked_migration
    historical = (directory / "plan.json").read_bytes()
    accepted = controller.finish_parked(azure, directory, plan)
    assert (directory / "plan.json").read_bytes() == historical
    assert "runtimeMigration" not in accepted and "maintenanceOnly" not in accepted
    assert controller.ENTRY not in accepted["templates"]
    for role in contract.ROLES:
        _, item = controller.staged_config(accepted, role)
        assert item["content"].encode() == (migration.roots[role] / "config.json").read_bytes()
        binding = recovery.staged_binding(accepted, role)
        verification = json.loads((migration.roots[role] / "replacement-verification.json").read_text())
        assert all(verification[key] == value for key, value in binding.items())
    pointer = recovery.read(lifecycle.replacement_binding_path())
    assert pointer["planSha256"] == contract.fingerprint(accepted)
    assert recovery.read(controller.pending_path())["status"] == "accepted"
    assert accepted["migrationAcceptance"]["humanControlVerified"] is False
    assert accepted["migrationAcceptance"]["equipmentReadsVerified"] is False


@pytest.mark.parametrize("fault", [None, "route", "nsg", "wrong-attachment",
                                  "extra-attachment", "missing-before", "changed-before"])
def test_parked_adoption_allows_only_hash_bound_firewall_attachment_removal(
        parked_migration, monkeypatch, fault):
    _, directory, plan, azure = parked_migration
    vnet_id = controller.pair.NETWORK_PREFIX + "virtualNetworks/vnet-site"
    attachment_id = (controller.pair.NETWORK_PREFIX
                     + "azureFirewalls/FW-SITE/azureFirewallIpConfigurations/FIREWALL")
    before = {
        vnet_id.casefold(): {"properties": {"subnets": [{
            "id": vnet_id + "/subnets/AzureFirewallSubnet",
            "properties": {"addressPrefix": "10.50.0.0/26",
                           "ipConfigurations": [{"id": attachment_id}]}}]}},
        "routes": {"nextHopIpAddress": "10.50.0.4"},
        "nsg": {"access": "Deny"},
    }
    if fault == "wrong-attachment":
        before[vnet_id.casefold()]["properties"]["subnets"][0]["properties"][
            "ipConfigurations"][0]["id"] = attachment_id + "-foreign"
    if fault == "extra-attachment":
        before[vnet_id.casefold()]["properties"]["subnets"][0]["properties"][
            "ipConfigurations"].append({"id": attachment_id + "-foreign"})
    after = copy.deepcopy(before)
    del after[vnet_id.casefold()]["properties"]["subnets"][0]["properties"]["ipConfigurations"]
    plan["runtimeMigration"]["networkSha256"] = contract.fingerprint(before)
    for path in (directory / "state.json", controller.pending_path(), directory / "runtime-migration.json"):
        data = recovery.read(path)
        if "planSha256" in data:
            data["planSha256"] = contract.fingerprint(plan)
        if "windowPlanSha256" in data:
            data["windowPlanSha256"] = contract.fingerprint(plan)
        if "specSha256" in data:
            data["specSha256"] = contract.fingerprint(plan["runtimeMigration"])
        for receipt in data.get("receipts", []):
            receipt["specSha256"] = contract.fingerprint(plan["runtimeMigration"])
        site_power.save(path, data)
    if fault == "route":
        after["routes"]["nextHopIpAddress"] = "10.50.0.5"
    if fault == "nsg":
        after["nsg"]["access"] = "Allow"
    if fault == "changed-before":
        before["nsg"]["access"] = "Allow"
    if fault != "missing-before":
        site_power.save(directory / "network-before.json", before)
    monkeypatch.setattr(controller, "network_snapshot", lambda azure: after)
    if fault is None:
        controller.finish_parked(azure, directory, plan)
        proof = recovery.read(directory / "network-parking-verification.json")
        assert proof["firewallAttachmentRemoved"] is True
        assert recovery.read(controller.pending_path())["status"] == "accepted"
    else:
        with pytest.raises(ValueError):
            controller.finish_parked(azure, directory, plan)
        assert not lifecycle.replacement_binding_path().exists()
        assert recovery.read(controller.pending_path())["status"] == "pending"


@pytest.mark.parametrize("fault", ["running", "missing-receipt", "pending-deployment"])
def test_adoption_never_accepts_partial_or_unparked_evidence(parked_migration, fault):
    migration, directory, plan, azure = parked_migration
    if fault == "running":
        azure.running = True
    elif fault == "missing-receipt":
        report = recovery.read(directory / "runtime-migration.json")
        report["receipts"].pop()
        site_power.save(directory / "runtime-migration.json", report)
    else:
        state = recovery.read(directory / "state.json")
        site_power.save(directory / "state.json", {**state, "pendingDeployment": "in-flight"})
    with pytest.raises(ValueError):
        controller.finish_parked(azure, directory, plan)
    assert not lifecycle.replacement_binding_path().exists()
    assert recovery.read(controller.pending_path())["status"] == "pending"


def test_verified_pair_rollback_accepts_old_image_without_rewriting_history(parked_migration):
    migration, directory, plan, azure = parked_migration
    rollback = {role: migration.invoke(role, "rollback") for role in contract.ROLES}
    report = recovery.read(directory / "runtime-migration.json")
    site_power.save(directory / "runtime-migration.json", {
        **report, "status": "failed", "rollbackVerified": True, "rollback": rollback})
    old_plan = (directory / "plan.json").read_bytes()
    accepted = controller.finish_parked(azure, directory, plan)
    assert (directory / "plan.json").read_bytes() == old_plan
    assert accepted["migrationAcceptance"]["updated"] is False
    assert recovery.read(controller.pending_path())["status"] == "rolled-back"
    for role in contract.ROLES:
        _, item = controller.staged_config(accepted, role)
        assert item["content"].encode() == migration.original_configs[role]
    assert_images(migration, OLD)


def test_prepare_binds_one_time_source_image_and_exact_existing_configurations(
        parked_migration, monkeypatch):
    migration, directory, historical, _ = parked_migration
    site_power.save(controller.pending_path(), {"status": "rolled-back"})
    base = copy.deepcopy(historical)
    base.pop("runtimeMigration")
    base.pop("maintenanceOnly")
    base.update(createdAt=TIME.isoformat(), deadline=(TIME + timedelta(minutes=90)).isoformat(),
                sourceSha=migration.spec["sourceSha"], scope=SCOPE, templates={}, resumeOnly=True,
                expectedHashes={role: "f" * 64 for role in contract.ROLES})
    approval = {"image": NEW, "sourceSha": migration.spec["imageSourceSha"],
                "approvalReference": "synthetic-explicit-review"}
    def prepare(azure, previous, destination, **kwargs):
        assert kwargs["save_plan"] is False and kwargs["upgrade_review"] == approval["approvalReference"]
        destination.mkdir()
        return copy.deepcopy(base)
    def git(args, **kwargs):
        if "ls-tree" in args:
            return types.SimpleNamespace(stdout="\n".join(
                "site/target/" + name for name in ("hmi.py", "hmi_server.py", "collector.py", "relay.py")))
        if "show" in args:
            return types.SimpleNamespace(stdout=b"synthetic-source")
        return types.SimpleNamespace(stdout="")
    monkeypatch.setattr(recovery, "prepare_window", prepare)
    monkeypatch.setattr(recovery, "now", lambda: migration.now)
    monkeypatch.setattr(recovery, "source", lambda: migration.spec["sourceSha"])
    monkeypatch.setattr(controller.subprocess, "run", git)
    monkeypatch.setattr(controller, "template_binding", lambda: {"path": "synthetic", "sha256": "1" * 64})
    monkeypatch.setattr(controller, "guest_bundle", lambda: b"synthetic-guest-bundle")
    result = controller.prepare_window(None, directory / "plan.json", directory / "proposed", approval)
    controller.validate_window(result)
    assert result["maintenanceOnly"] is True
    for role in contract.ROLES:
        assert result["runtimeMigration"]["bindings"][role]["configSha256"] == hashlib.sha256(
            migration.original_configs[role]).hexdigest()
    result["runtimeMigration"]["targetImage"] = OLD
    with pytest.raises(ValueError):
        controller.validate_window(result)


@pytest.mark.parametrize("provider,guest_state,exit_code,stale", [
    ("Updating", "Succeeded", 0, False),
    ("Succeeded", "Pending", 0, False),
    ("Succeeded", "Succeeded", False, False),
    ("Succeeded", "Succeeded", 0, True),
])
def test_transport_rejects_pending_exit_zero_and_stale_provider_results(
        migration, tmp_path, monkeypatch, provider, guest_state, exit_code, stale):
    directory = tmp_path / "transport"
    directory.mkdir()
    site_power.save(directory / "state.json", {})
    monkeypatch.setattr(recovery, "now", lambda: migration.now)
    monkeypatch.setattr(recovery, "commands", lambda *args: [])
    monkeypatch.setattr(recovery, "review_scope", lambda *args: None)
    monkeypatch.setattr(recovery, "deploy", lambda *args, **kwargs: None)
    monkeypatch.setattr(controller, "guest_bundle", lambda: b"synthetic-guest-bundle")
    class Azure:
        def get(self, *args, **kwargs):
            return {"properties": {"provisioningState": provider, "instanceView": {
                "executionState": guest_state, "exitCode": exit_code,
                "startTime": (migration.now - timedelta(minutes=5) if stale else migration.now).isoformat(),
                "output": "{}"}}}
    transport = controller.Transport(Azure(), directory, {
        "runtimeMigration": migration.spec, "approvalReference": "synthetic"})
    monkeypatch.setattr(transport, "preflight", lambda spec: None)
    with pytest.raises(ValueError, match="provider and guest"):
        transport.run(migration.spec, "hmi", "stage", "1" * 32)


def test_late_maintenance_window_rejected_before_startup_review_or_azure(migration, monkeypatch):
    spec = copy.deepcopy(migration.spec)
    base = {"sourceSha": spec["sourceSha"], "maintenanceOnly": True, "resumeOnly": True,
            "templates": {controller.ENTRY: {"path": "synthetic", "sha256": "1" * 64}},
            "deadline": (TIME + timedelta(minutes=90)).isoformat()}
    spec["basePlanSha256"] = contract.fingerprint(base)
    base["runtimeMigration"] = spec
    monkeypatch.setattr(recovery, "source", lambda: spec["sourceSha"])
    monkeypatch.setattr(recovery, "now", lambda: TIME + timedelta(minutes=20))
    monkeypatch.setattr(controller, "template_binding", lambda: base["templates"][controller.ENTRY])
    monkeypatch.setattr(controller, "guest_bundle", lambda: b"synthetic-guest-bundle")
    with pytest.raises(ValueError, match="before any paid startup"):
        controller.validate_window(base)


@pytest.mark.parametrize("fault", [None, "source-hash", "oversize", "unexpected-module"])
def test_actual_bicep_guest_loader_executes_only_the_bounded_source_bound_bundle(fault):
    template = (Path(__file__).resolve().parents[1] / "infra" / "paired-runtime-maintenance.bicep").read_text()
    loader = re.search(r"var loader = replace\('''\n(.*?)\n'''", template, re.S)[1]
    sources = {name: "" for name in controller.GUEST_MODULES}
    sources["paired_runtime_guest"] = (
        "def run(spec, scope, role, operation, request):\n"
        "    assert role == 'hmi' and operation == 'stage' and request == '1' * 32\n"
        "    return {'boundedFixtureLoaderExecuted': True}\n")
    if fault == "oversize":
        sources["hmi_update_guest"] = "#" * 256001
    elif fault == "unexpected-module":
        sources["foreign"] = "raise RuntimeError('must never execute')"
    bundle = zlib.compress(json.dumps(sources).encode())
    digest = hashlib.sha256(bundle).hexdigest() if fault != "source-hash" else "0" * 64
    env = {**os.environ,
           "TARGET_MIGRATION_SPEC": base64.b64encode(json.dumps({"guestBundleSha256": digest}).encode()).decode(),
           "TARGET_MIGRATION_SCOPE": json.dumps(SCOPE), "TARGET_MIGRATION_ROLE": "hmi",
           "TARGET_MIGRATION_OPERATION": "stage", "TARGET_MIGRATION_REQUEST": "1" * 32}
    result = subprocess.run(
        [sys.executable, "-c", loader.replace("__SOURCES__", base64.b64encode(bundle).decode())],
        capture_output=True, text=True, timeout=20, env=env)
    if fault is None:
        assert result.returncode == 0
        assert json.loads(result.stdout) == {"boundedFixtureLoaderExecuted": True}
    else:
        assert result.returncode != 0 and not result.stdout
