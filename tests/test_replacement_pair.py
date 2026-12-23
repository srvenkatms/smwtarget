import copy
import json
import sys
from types import SimpleNamespace

import pytest

import lifecycle
import replacement_guest as guest
import replacement_pair as pair


@pytest.fixture
def nic():
    return {
        "id": pair.NETWORK_PREFIX + "networkInterfaces/nic-tgt-hmi",
        "name": "nic-tgt-hmi", "location": "westus3",
        "tags": {"managedBy": "smwtarget"},
        "properties": {
            "enableIPForwarding": False, "enableAcceleratedNetworking": False,
            "disableTcpStateTracking": False, "auxiliaryMode": "None", "auxiliarySku": "None",
            "hostedWorkloads": [], "tapConfigurations": [], "nicType": "Standard",
            "allowPort25Out": True,
            "ipConfigurations": [{"name": "private", "properties": {
                "privateIPAddress": pair.SERVICE_IPS["hmi"], "privateIPAllocationMethod": "Static",
                "privateIPAddressVersion": "IPv4", "primary": True,
                "subnet": {"id": pair.NETWORK_PREFIX
                           + "virtualNetworks/vnet-site/subnets/snet-supervisory"}}}],
        },
    }


def test_retention_moves_only_private_address_without_writing_service_controlled_properties(nic):
    original = copy.deepcopy(nic)
    result = pair.retained_nic(nic, "hmi")
    assert nic == original
    assert result["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] == "10.50.2.14"
    assert result["tags"] == nic["tags"]
    assert "allowPort25Out" not in result["properties"]


@pytest.mark.parametrize("change", ["forwarding", "ip", "subnet", "dns", "nsg", "pool", "secondary"])
def test_unknown_or_changed_nic_dependencies_block_address_transfer(nic, change):
    properties = nic["properties"]
    ip = properties["ipConfigurations"][0]["properties"]
    if change == "forwarding":
        properties["enableIPForwarding"] = True
    elif change == "ip":
        ip["privateIPAddress"] = "10.50.2.5"
    elif change == "subnet":
        ip["subnet"]["id"] = "unexpected"
    elif change == "dns":
        properties["dnsSettings"] = {"dnsServers": ["1.1.1.1"]}
    elif change == "nsg":
        properties["networkSecurityGroup"] = {"id": "unexpected"}
    elif change == "pool":
        ip["loadBalancerBackendAddressPools"] = [{"id": "unexpected"}]
    else:
        properties["ipConfigurations"].append(copy.deepcopy(properties["ipConfigurations"][0]))
    with pytest.raises(ValueError):
        pair.retained_nic(nic, "hmi")


def maintenance(state="Succeeded", execution="Succeeded"):
    return {"id": pair.PREFIX + pair.CANDIDATES["hmi"] + "/runCommands/target-maintenance-v1",
            "properties": {"provisioningState": state, "instanceView": {"executionState": execution}}}


@pytest.mark.parametrize("items", [
    [maintenance("Updating")], [maintenance(execution="Pending")],
    [maintenance(execution="Running")], [maintenance(execution=None)],
    [maintenance(), maintenance()],
    [{"id": "unknown", "properties": {"provisioningState": "Succeeded"}}],
])
def test_only_one_known_and_demonstrably_terminal_command_can_be_reused(items):
    with pytest.raises(ValueError):
        pair.command_admission(items, pair.PREFIX + pair.CANDIDATES["hmi"])


def test_reusing_terminal_resource_does_not_consume_new_command_names():
    pair.command_admission([], pair.PREFIX + pair.CANDIDATES["hmi"])
    pair.command_admission([maintenance()], pair.PREFIX + pair.CANDIDATES["hmi"])


@pytest.mark.parametrize("mutation", ["identity", "generation", "power"])
def test_original_generation_or_power_drift_blocks_replacement(mutation):
    expected = {"id": pair.PREFIX + "vm-tgt-hmi", "vmId": "generation", "principalId": "identity"}
    vm = {"id": expected["id"], "properties": {"vmId": expected["vmId"]},
          "identity": {"principalId": expected["principalId"]}}
    view = {"statuses": [{"code": "PowerState/deallocated"}]}
    if mutation == "power":
        view["statuses"][0]["code"] = "PowerState/running"
    elif mutation == "identity":
        vm["identity"]["principalId"] = "different"
    else:
        vm["properties"]["vmId"] = "different"
    with pytest.raises(ValueError):
        pair.original_binding(vm, view, expected)


@pytest.fixture
def installed(tmp_path, monkeypatch):
    config = {"role": "hmi", "secretUri": "versioned-private-secret",
              "runtimeImage": "pinned-image"}
    (tmp_path / "config.json").write_text(json.dumps(config))
    (tmp_path / "bootstrap.py").write_text("installed bootstrap")
    monkeypatch.setattr(guest, "ROOT", tmp_path)
    monkeypatch.setattr(guest, "vm_id", lambda: "a" * 36)
    monkeypatch.setitem(sys.modules, "site_command", SimpleNamespace(
        verify_secret=lambda *args: "b" * 64,
        main=lambda *args: pytest.fail("Activation must not precede the verified binding")))
    return tmp_path


def test_guest_stores_fresh_identity_bound_private_hash_receipt(installed):
    result = guest.run("verify-secret", "c" * 32, "a" * 36, "b" * 64)
    assert result["privateValueReadVerified"]
    assert not result["servicesHealthy"]
    assert not result["endToEndTelemetryVerified"]
    assert json.loads((installed / "replacement-verification.json").read_text())["vmId"] == "a" * 36


def test_guest_refuses_stale_or_missing_private_comparison(installed):
    with pytest.raises(FileNotFoundError):
        guest.run("activate", "c" * 32, "a" * 36, "b" * 64)
    guest.run("verify-secret", "c" * 32, "a" * 36, "b" * 64)
    with pytest.raises(ValueError, match="absent or changed"):
        guest.run("activate", "c" * 32, "a" * 36, "d" * 64)


def test_guest_rejects_recreated_vm_before_reading_private_payload(installed, monkeypatch):
    monkeypatch.setattr(guest, "vm_id", lambda: "d" * 36)
    with pytest.raises(ValueError, match="generation"):
        guest.run("verify-secret", "c" * 32, "a" * 36, "b" * 64)


def test_guest_refuses_service_success_for_an_unpinned_container(installed, monkeypatch):
    guest.run("verify-secret", "c" * 32, "a" * 36, "b" * 64)
    (installed / "bootstrap-complete").write_text("pinned-image")

    def command(*args):
        if args[:2] == ("docker", "ps"):
            return "target-hmi\ntarget-audit"
        if args[:2] == ("docker", "inspect"):
            return json.dumps([{"Config": {"Image": "different-image"}}])
        return "active"

    monkeypatch.setattr(guest, "command", command)
    with pytest.raises(RuntimeError, match="identity, state or confinement"):
        guest.run("health", "c" * 32, "a" * 36, "b" * 64)


def test_original_disk_drift_blocks_retention():
    expected = {"id": pair.PREFIX + "vm-tgt-hmi", "vmId": "generation",
                "principalId": "identity", "osDiskId": "original-disk"}
    vm = {"id": expected["id"], "properties": {"vmId": "generation",
          "storageProfile": {"osDisk": {"managedDisk": {"id": "different-disk"}}}},
          "identity": {"principalId": "identity"}}
    with pytest.raises(ValueError, match="OS disk"):
        pair.original_binding(vm, {"statuses": [{"code": "PowerState/deallocated"}]}, expected)


def test_scoped_replacement_power_cannot_expand_to_other_role_or_target():
    lifecycle.guard_azure_command(["az", "vm", "deallocate", "--ids",
                                   pair.PREFIX + pair.CANDIDATES["hmi"]])
    for identifier in (pair.PREFIX + "vm-tgt-plant-r1", pair.PREFIX + "vm-tgt-hmi-r4",
                       "/subscriptions/other/vm-tgt-hmi-r1"):
        with pytest.raises(ValueError, match="VM power operations"):
            lifecycle.guard_azure_command(["az", "vm", "deallocate", "--ids", identifier])
