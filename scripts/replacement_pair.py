"""Exact-scope replacement planning; never adopts or deletes an original VM."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import lifecycle
import site_power

ROLES = ("hmi", "gateway")
CANDIDATES = {"hmi": "vm-tgt-hmi-r1", "gateway": "vm-tgt-gateway-r1"}
SERVICE_IPS = {"hmi": "10.50.2.4", "gateway": "10.50.4.4"}
RETAINED_IPS = {"hmi": "10.50.2.14", "gateway": "10.50.4.14"}
PREFIX = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
          "/providers/Microsoft.Compute/virtualMachines/")
NETWORK_PREFIX = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
                  "/providers/Microsoft.Network/")


class CommandInFlight(ValueError):
    pass


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def power(view):
    states = [s.get("code") for s in view.get("statuses", [])
              if s.get("code", "").startswith("PowerState/")]
    if len(states) != 1:
        raise ValueError("An explicit unambiguous VM power state is required")
    return states[0]


def retained_nic(nic, role):
    expected_id = NETWORK_PREFIX + "networkInterfaces/nic-tgt-" + role
    properties = nic.get("properties", {})
    configurations = properties.get("ipConfigurations")
    if (nic.get("id", "").casefold() != expected_id.casefold()
            or nic.get("location") != "westus3"
            or not isinstance(configurations, list) or len(configurations) != 1
            or properties.get("enableIPForwarding") is not False):
        raise ValueError("Only the exact original single-IP, nonforwarding NIC may be retained")
    configuration = configurations[0]
    ip = configuration.get("properties", {})
    if (ip.get("privateIPAddress") != SERVICE_IPS[role]
            or ip.get("privateIPAllocationMethod") != "Static"
            or ip.get("publicIPAddress")
            or ip.get("subnet", {}).get("id", "").casefold()
            != (NETWORK_PREFIX + "virtualNetworks/vnet-site/subnets/snet-"
                + ("supervisory" if role == "hmi" else "dmz")).casefold()):
        raise ValueError("Original service IP/subnet or private-only NIC differs")
    allowed = {"provisioningState", "resourceGuid", "ipConfigurations", "dnsSettings",
               "enableIPForwarding", "enableAcceleratedNetworking", "virtualMachine",
               "disableTcpStateTracking", "auxiliaryMode", "auxiliarySku", "vnetEncryptionSupported",
               "hostedWorkloads", "tapConfigurations", "nicType", "defaultOutboundConnectivityEnabled",
               "primary", "macAddress"}
    allowed.add("allowPort25Out")
    if set(properties) - allowed:
        raise ValueError("Unexpected NIC settings require separate preservation review")
    if (properties.get("disableTcpStateTracking") is not False
            or properties.get("auxiliaryMode") != "None"
            or properties.get("auxiliarySku") != "None"
            or properties.get("hostedWorkloads") or properties.get("tapConfigurations")
            or properties.get("nicType") != "Standard"):
        raise ValueError("Nonstandard NIC features require separate preservation review")
    if set(ip) - {"provisioningState", "privateIPAddress", "privateIPAllocationMethod",
                  "subnet", "primary", "privateIPAddressVersion"}:
        raise ValueError("Additional IP configuration dependencies must be preserved explicitly")
    dns = properties.get("dnsSettings", {})
    if dns.get("dnsServers") or dns.get("internalDnsNameLabel"):
        raise ValueError("Custom NIC DNS requires separate preservation review")
    return {
        "name": nic["name"],
        "location": nic["location"],
        "tags": nic.get("tags", {}),
        "properties": {
            "enableIPForwarding": False,
            "enableAcceleratedNetworking": properties.get("enableAcceleratedNetworking", False),
            "ipConfigurations": [{
                "name": configuration["name"],
                "properties": {
                    "privateIPAllocationMethod": "Static",
                    "privateIPAddress": RETAINED_IPS[role],
                    "privateIPAddressVersion": "IPv4",
                    "subnet": {"id": ip["subnet"]["id"]},
                    "primary": ip.get("primary", True),
                },
            }],
        },
    }


def unchanged_generation(vm, expected):
    if (vm.get("id", "").casefold() != expected["id"].casefold()
            or vm.get("properties", {}).get("vmId") != expected["vmId"]
            or vm.get("identity", {}).get("principalId") != expected["principalId"]):
        raise ValueError("Original VM generation/identity must be unchanged")
    if ("osDiskId" in expected
            and vm.get("properties", {}).get("storageProfile", {}).get("osDisk", {})
            .get("managedDisk", {}).get("id", "").casefold() != expected["osDiskId"].casefold()):
        raise ValueError("Preserved VM OS disk binding changed")


def original_binding(vm, view, expected):
    unchanged_generation(vm, expected)
    if power(view) != "PowerState/deallocated":
        raise ValueError("Original VM generation/identity must be unchanged and deallocated")
    return {key: expected[key] for key in ("id", "vmId", "principalId")}


def command_admission(items, expected_vm_id):
    if not isinstance(items, list) or len(items) > 1:
        raise ValueError("Replacement maintenance must retain bounded command headroom")
    expected = (expected_vm_id + "/runCommands/target-maintenance-v1").casefold()
    for item in items:
        if item.get("id", "").casefold() != expected:
            raise ValueError("Unknown replacement command must not be overwritten")
        state = item.get("properties", {}).get("provisioningState")
        execution = (item.get("properties", {}).get("instanceView") or {}).get("executionState")
        if state not in ("Succeeded", "Failed", "Canceled") or execution not in (
                "Succeeded", "Failed", "Canceled", "TimedOut"):
            raise CommandInFlight("Previous maintenance operation is not demonstrably terminal")


class AzureRead:
    def __init__(self, cli):
        self.cli = cli
        account = self.invoke("account", "show")
        if (account.get("id", "").lower() != lifecycle.SUBSCRIPTION
                or account.get("tenantId", "").lower() != lifecycle.TENANT
                or account.get("state") != "Enabled"):
            raise ValueError("Expected enabled tenant/subscription is required")
        auth = self.invoke("account", "get-access-token", "--resource-type", "arm")
        if auth.get("tenant", "").lower() != lifecycle.TENANT:
            raise ValueError("Unexpected Azure token tenant")
        self.token = auth["accessToken"]
        self.token_acquired = time.monotonic()

    def invoke(self, *args, timeout=40):
        command = ["az", *args, "--subscription", lifecycle.SUBSCRIPTION,
                   "--only-show-errors", "-o", "json"]
        lifecycle.guard_azure_command(command)
        result = subprocess.run(
            [str(self.cli), "-m", "azure.cli", *command[1:]], capture_output=True,
            text=True, timeout=timeout, check=False)
        if result.returncode:
            raise RuntimeError(f"Scoped Azure {' '.join(args[:3])} failed; raw output withheld")
        return json.loads(result.stdout) if result.stdout.strip() else None

    def get(self, identifier, version="2024-07-01", missing=False, query=None):
        if not identifier.casefold().startswith(
                f"/subscriptions/{lifecycle.SUBSCRIPTION}/".casefold()):
            raise ValueError("Unexpected Azure read scope")
        if time.monotonic() - self.token_acquired > 1800:
            auth = self.invoke("account", "get-access-token", "--resource-type", "arm")
            if auth.get("tenant", "").lower() != lifecycle.TENANT:
                raise ValueError("Unexpected refreshed Azure token tenant")
            self.token = auth["accessToken"]
            self.token_acquired = time.monotonic()
        request = urllib.request.Request(
            "https://management.azure.com" + identifier + "?"
            + urllib.parse.urlencode({"api-version": version, **(query or {})}),
            headers={"Authorization": "Bearer " + self.token}, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if missing and error.code == 404:
                return None
            raise


def inspect(azure, baseline):
    result = {
        "observedAt": datetime.now(timezone.utc).isoformat(),
        "scope": {"tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION},
        "originals": {}, "candidates": {}, "azureMutationsAttempted": 0,
        "replacementAuthorizedByReceipt": False,
    }
    original_by_id = {v["id"].casefold(): v for v in baseline["vmBindings"]}
    for role in ("plant", "hmi", "operator", "gateway"):
        identifier = PREFIX + "vm-tgt-" + role
        vm = azure.get(identifier)
        view = azure.get(identifier + "/instanceView")
        binding = original_binding(vm, view, original_by_id[identifier.casefold()])
        result["originals"][role] = {
            **binding, "powerState": power(view),
            "osDiskId": vm["properties"]["storageProfile"]["osDisk"]["managedDisk"]["id"],
        }
        if role in ROLES:
            nic = azure.get(NETWORK_PREFIX + "networkInterfaces/nic-tgt-" + role, "2023-11-01")
            retained = retained_nic(nic, role)
            if (nic["properties"].get("virtualMachine", {}).get("id", "").casefold()
                    != identifier.casefold()
                    or vm["properties"]["networkProfile"]["networkInterfaces"]
                    != [{"id": nic["id"], "properties": {"deleteOption": "Delete"}}]):
                raise ValueError("Original VM/NIC attachment differs from the preserved blueprint")
            result["originals"][role].update(
                retainedNic=retained, nicFingerprint=fingerprint(nic),
                imageReference=vm["properties"]["storageProfile"]["imageReference"],
                vmSize=vm["properties"]["hardwareProfile"]["vmSize"],
                adminUsername=vm["properties"]["osProfile"]["adminUsername"],
                sshPublicKeys=vm["properties"]["osProfile"]["linuxConfiguration"]["ssh"]["publicKeys"],
                tags=vm.get("tags", {}))
            associations = azure.get(
                identifier + "/providers/Microsoft.Insights/dataCollectionRuleAssociations",
                "2023-03-11")
            if associations.get("nextLink"):
                raise ValueError("Monitoring association inventory is incomplete")
            result["originals"][role]["monitoringAssociations"] = [{
                "name": item["name"], "properties": {
                    key: value for key, value in item["properties"].items()
                    if key in ("dataCollectionRuleId", "dataCollectionEndpointId")
                }} for item in associations["value"]]
            available = azure.get(
                NETWORK_PREFIX + "virtualNetworks/vnet-site/checkIpAddressAvailability",
                "2023-11-01", query={"ipAddress": RETAINED_IPS[role]})
            if available.get("available") is not True:
                raise ValueError("Retained original NIC address is already reserved")
    for role, name in CANDIDATES.items():
        existing = azure.get(PREFIX + name, missing=True)
        if azure.get(NETWORK_PREFIX + "networkInterfaces/nic-tgt-" + role + "-r1",
                     "2023-11-01", missing=True) is not None:
            raise ValueError("Candidate NIC already exists; no implicit adoption")
        result["candidates"][role] = {"name": name, "exists": existing is not None}
    result["addressPlan"] = {
        role: {"serviceIp": SERVICE_IPS[role], "retainedOriginalIp": RETAINED_IPS[role]}
        for role in ROLES}
    if any(v["exists"] for v in result["candidates"].values()):
        raise ValueError("Candidate generation already exists; inspect its receipt rather than adopting it")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect",))
    parser.add_argument("--cli-python", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    extension_path = lifecycle.ROOT / ".local" / "replacement-cli-extensions"
    extension_path.mkdir(exist_ok=True)
    os.environ["AZURE_EXTENSION_DIR"] = str(extension_path)
    try:
        if args.receipt.exists():
            raise ValueError("Existing replacement evidence cannot be overwritten")
        result = inspect(AzureRead(args.cli_python), json.loads(args.baseline.read_text()))
        site_power.save(args.receipt, result)
        print(json.dumps({key: result[key] for key in (
            "observedAt", "candidates", "addressPlan", "azureMutationsAttempted")}, indent=2))
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        parser.exit(1, f"BLOCKED: {error}\n")


if __name__ == "__main__":
    main()
