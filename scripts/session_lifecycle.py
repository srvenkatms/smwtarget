"""Human-approved network idle/recreation. No group, evidence or hosting deletion."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from time import monotonic, sleep

import cost_estimate
import lifecycle
import site_power
from target_profile import check

VPN_AUDIENCE = "c632b3df-fb67-4d84-bdcf-b95ad541b5c8"


def vpn_audience(manifest):
    audience = manifest.get("vpnAudience", VPN_AUDIENCE)
    if not isinstance(audience, str) or str(uuid.UUID(audience)) != audience or uuid.UUID(audience).int == 0:
        raise ValueError("Reviewed canonical human VPN audience required")
    if audience != VPN_AUDIENCE:
        import vpn_access
        apps = vpn_access.collection(f"/applications?$filter=appId%20eq%20'{audience}'")
        if (len(apps) != 1 or apps[0].get("uniqueName") != "smwtarget-phase1-human-vpn"
                or apps[0].get("signInAudience") != "AzureADMyOrg"
                or not (apps[0].get("notes") or "").startswith(
                    "managedBy=smwtarget; environment=swutgt-authentication;")
                or apps[0].get("passwordCredentials") or apps[0].get("keyCredentials")):
            raise ValueError("Custom audience must identify the existing managed credential-free Target VPN application")
    return audience


def resource(group, kind, name, version="2023-11-01"):
    parts, names = kind.split("/"), name.split("/")
    if len(parts) != len(names):
        raise ValueError("Resource type/name segments must match")
    path = "/".join(segment for pair in zip(parts, names) for segment in pair)
    return {"id": f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{group}/"
                  f"providers/Microsoft.Network/{path}", "type": f"Microsoft.Network/{kind}",
            "apiVersion": version}


def resources():
    site, _, cloud = lifecycle.GROUPS
    return [
        resource(site, "connections", "site-cloud-ipsec"),
        resource(cloud, "connections", "site-cloud-ipsec"),
        resource(site, "virtualNetworkGateways", "vpn-site"),
        resource(cloud, "virtualNetworkGateways", "vpn-cloud"),
        resource(site, "azureFirewalls", "fw-site"),
        resource(cloud, "dnsResolvers/inboundEndpoints", "dns-cloud/private-inbound", "2022-07-01"),
        resource(cloud, "dnsResolvers", "dns-cloud", "2022-07-01"),
    ]


def disposable_ids():
    return {item["id"].casefold() for item in resources()} | {
        (item["id"] + "/providers/Microsoft.Insights/diagnosticSettings/target-evidence").casefold()
        for item in resources()[2:5]}


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def safe_path(path):
    path = Path(path).absolute()
    if any(item.is_symlink() or getattr(item, "is_junction", lambda: False)()
           for item in (path, *path.parents)):
        raise ValueError("Lifecycle files cannot traverse links or junctions")
    return path


def read(path):
    path = safe_path(path)
    if not 0 < path.stat().st_size <= 1024 * 1024:
        raise ValueError("Lifecycle JSON must be bounded")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate lifecycle JSON field")
            result[key] = value
        return result
    def constant(_):
        raise ValueError("Nonfinite lifecycle JSON")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs, parse_constant=constant)


def source():
    check()
    if lifecycle.run(["git", "status", "--porcelain", "--untracked-files=no"]).strip():
        raise ValueError("Lifecycle operations require clean, committed source")
    sha = lifecycle.run(["git", "rev-parse", "HEAD"]).strip()
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError("Immutable source commit required")
    return sha


def receipt_path():
    return safe_path(lifecycle.ROOT / ".local" / "network-idle.json")


def blueprint(policy=None):
    return {
        "mode": "retained-site-network-idle", "scope": check(),
        "deleteOrder": resources(), "power": [f"vm-tgt-{role}" for role in site_power.ROLES],
        "dependentRecreation": ["target-evidence diagnostics on both VPN gateways and the firewall"],
        "retained": ["all three resource groups", "VMs, identities, NICs and disks",
                     "VNets, NSGs, route tables, public IPs and firewall policy/rules",
                     "private endpoints/DNS zones, storage, logs, indexes and context",
                     "external secrets, images, tenant configuration and licenses",
                     "portal app/environment, identities, DNS and managed infrastructure"],
        "cost": cost_estimate.on_demand(policy) if policy is not None else None,
        "deploymentAuthorized": False, "inventoryVerified": False,
        "cloudRestoreVerified": False,
        "limitations": ["Full local-site maintenance outage, not powered/offline plant acceptance.",
                        "Retained services continue billing; no zero-cost or hard-cap claim.",
                        "Portal hosting teardown and full-group destruction are not supported by this mode.",
                        "Recreation preserves resource metadata; evidence backup and live health remain separate."],
    }


def details(item):
    return lifecycle.az("rest", "--method", "get", "--url",
                        f"https://management.azure.com{item['id']}?api-version={item['apiVersion']}")


def catalog(manifest):
    account = lifecycle.context()
    if account.get("user", {}).get("type") != "user":
        raise ValueError("Network idle/recreation requires existing authorized human access")
    items = {}
    for group in lifecycle.GROUPS:
        actual = lifecycle.az("group", "show", "--name", group)
        lifecycle.assert_owned(actual)
        if (actual.get("tags", {}).get("approval") != manifest["approvalReference"]
                or actual.get("location") != manifest["location"]):
            raise ValueError("Managed group approval/location changed")
        for item in lifecycle.az("resource", "list", "--resource-group", group):
            identifier = item["id"].casefold()
            prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{group}/providers/".casefold()
            if not identifier.startswith(prefix) or identifier in items:
                raise ValueError("Resource inventory has unexpected scope or duplicate IDs")
            items[identifier] = item
    resolver = resources()[-1]
    if resolver["id"].casefold() in items:
        outbound = lifecycle.az("rest", "--method", "get", "--url",
                               f"https://management.azure.com{resolver['id']}/outboundEndpoints?api-version=2022-07-01")
        if outbound.get("value") != [] or outbound.get("nextLink"):
            raise ValueError("Additional/outbound DNS dependencies block resolver deletion")
        endpoints = lifecycle.az("rest", "--method", "get", "--url",
                                f"https://management.azure.com{resolver['id']}/inboundEndpoints?api-version=2022-07-01")
        if not isinstance(endpoints.get("value"), list) or endpoints.get("nextLink"):
            raise ValueError("DNS endpoint inventory must be complete")
        for endpoint in endpoints["value"]:
            if endpoint["id"].casefold() != resources()[-2]["id"].casefold():
                raise ValueError("Additional DNS endpoints block parent resolver deletion")
            items[endpoint["id"].casefold()] = endpoint
    return items


def configured_network(manifest, items):
    result = {}
    audience = vpn_audience(manifest)
    expected_tags = {"managedBy": "smwtarget", "environment": lifecycle.CONFIG["environment"],
                     "approval": manifest["approvalReference"]}
    if any(item.get("type", "").casefold() == "microsoft.network/connections"
           and identifier not in disposable_ids() for identifier, item in items.items()):
        raise ValueError("Additional connections block this single-utility maintenance mode")
    for item in resources():
        identifier = item["id"].casefold()
        if identifier not in items:
            continue
        actual = details(item)
        if (actual.get("id", "").casefold() != identifier or actual.get("type", "").casefold() != item["type"].casefold()
                or actual.get("location") != manifest["location"]):
            raise ValueError("Network resource scope/type/location changed")
        if item["type"].endswith("/inboundEndpoints"):
            parent = items.get(resources()[-1]["id"].casefold(), {})
            tags = parent.get("tags", {})
        else:
            tags = actual.get("tags", {})
        if any(tags.get(key) != value for key, value in expected_tags.items()):
            raise ValueError("Network resource ownership/approval changed")
        properties = actual["properties"]
        facts = {"generation": properties.get("resourceGuid")}
        if item["type"].endswith("/virtualNetworkGateways"):
            site = item["id"] == resources()[2]["id"]
            group = lifecycle.GROUPS[0 if site else 2]
            prefix = "site" if site else "cloud"
            configurations = properties.get("ipConfigurations", [])
            if (properties.get("gatewayType") != "Vpn" or properties.get("vpnType") != "RouteBased"
                    or properties.get("activeActive") is not False or properties.get("enableBgp") is not True
                    or properties.get("sku", {}).get("name") != "VpnGw1AZ"
                    or properties.get("sku", {}).get("tier") != "VpnGw1AZ"
                    or properties.get("ipsecPolicies")
                    or properties.get("bgpSettings", {}).get("asn") != (65010 if site else 65521)
                    or len(configurations) != 1
                    or configurations[0].get("properties", {}).get("subnet", {}).get("id", "").casefold()
                    != (resource(group, "virtualNetworks", f"vnet-{prefix}")["id"] + "/subnets/GatewaySubnet").casefold()
                    or configurations[0].get("properties", {}).get("publicIPAddress", {}).get("id", "").casefold()
                    != resource(group, "publicIPAddresses", f"pip-vpn-{prefix}")["id"].casefold()):
                raise ValueError("Gateway configuration differs from the reviewed network blueprint")
        if item["type"].endswith("/connections"):
            own = resources()[2 if item == resources()[0] else 3]["id"]
            peer = resources()[3 if item == resources()[0] else 2]["id"]
            if (properties.get("connectionType") != "Vnet2Vnet" or properties.get("enableBgp") is not True
                    or properties.get("connectionProtocol") != "IKEv2"
                    or properties.get("virtualNetworkGateway1", {}).get("id", "").casefold() != own.casefold()
                    or properties.get("virtualNetworkGateway2", {}).get("id", "").casefold() != peer.casefold()):
                raise ValueError("Only the reviewed two-way lab tunnel may be recreated")
        if item["id"] == resources()[3]["id"]:
            config = properties.get("vpnClientConfiguration", {})
            if (config.get("aadTenant") != f"https://login.microsoftonline.com/{lifecycle.TENANT}/"
                    or config.get("aadIssuer") != f"https://sts.windows.net/{lifecycle.TENANT}/"
                    or config.get("aadAudience") != audience
                    or config.get("vpnClientProtocols") != ["OpenVPN"]
                    or config.get("vpnAuthenticationTypes") != ["AAD"]
                    or config.get("vpnClientAddressPool", {}).get("addressPrefixes") != ["10.250.0.0/24"]):
                raise ValueError("Existing reviewed human VPN configuration required; no implicit authentication change")
            facts["vpnAudience"] = audience
        result[identifier] = facts
    return result


def diagnostics(items, workspace_id=None):
    destinations = set()
    for item in resources()[2:5]:
        if item["id"].casefold() not in items:
            continue
        values = lifecycle.az("rest", "--method", "get", "--url",
                              f"https://management.azure.com{item['id']}/providers/Microsoft.Insights/diagnosticSettings"
                              "?api-version=2021-05-01-preview")
        if (not isinstance(values.get("value"), list) or len(values["value"]) != 1 or values.get("nextLink")
                or values["value"][0].get("name") != "target-evidence"):
            raise ValueError("Exactly the supported network diagnostic setting is required")
        properties = values["value"][0]["properties"]
        logs = properties.get("logs", [])
        supported_logs = (
            isinstance(logs, list) and 1 <= len(logs) <= 2 and all(isinstance(log, dict) for log in logs)
            and sum(log.get("categoryGroup") == "allLogs" and log.get("enabled") is True for log in logs) == 1
            and all(log.get("categoryGroup") == "allLogs" and log.get("enabled") is True
                    or log.get("categoryGroup") == "Audit" and log.get("enabled") is False for log in logs))
        destination = properties.get("workspaceId", "")
        prefix = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/"
                  "providers/Microsoft.OperationalInsights/workspaces/").casefold()
        if (not destination.casefold().startswith(prefix) or destination.casefold() not in items
                or destination.count("/") != 8
                or not supported_logs or len(properties.get("metrics", [])) != 1
                or not any(log.get("categoryGroup") == "allLogs" and log.get("enabled") is True for log in properties.get("logs", []))
                or not any(metric.get("category") == "AllMetrics" and metric.get("enabled") is True for metric in properties.get("metrics", []))
                or properties.get("storageAccountId") or properties.get("eventHubAuthorizationRuleId")
                or properties.get("eventHubName") or properties.get("marketplacePartnerId")):
            raise ValueError("Network diagnostics must retain the exact owned Log Analytics destination")
        destinations.add(destination.casefold())
    if len(destinations) > 1 or workspace_id is not None and destinations and destinations != {workspace_id.casefold()}:
        raise ValueError("Network diagnostic destination changed")
    if workspace_id is None:
        if not destinations:
            raise ValueError("Existing diagnostic destination required")
        return next(iter(destinations))


def retained_config(items):
    # Keep traffic policy and stable public addresses, not transient subnet attachments.
    keys = {
        "microsoft.network/virtualnetworks": ("addressSpace", "dhcpOptions"),
        "microsoft.network/publicipaddresses": ("publicIPAllocationMethod", "ipAddress"),
        "microsoft.network/routetables": ("disableBgpRoutePropagation", "routes"),
        "microsoft.network/networksecuritygroups": ("securityRules",),
        "microsoft.network/firewallpolicies": ("sku", "threatIntelMode"),
    }
    def stable(value):
        if isinstance(value, dict):
            return {key: stable(child) for key, child in value.items()
                    if key not in ("etag", "provisioningState", "resourceGuid")}
        if isinstance(value, list):
            return [stable(child) for child in value]
        return value
    result = {}
    for identifier, item in items.items():
        kind = item.get("type", "").casefold()
        if kind not in keys:
            continue
        actual = details({**item, "apiVersion": "2023-11-01"})
        properties = actual["properties"]
        value = {key: properties.get(key) for key in keys[kind]}
        if kind == "microsoft.network/virtualnetworks":
            value["subnets"] = [{"name": subnet["name"], **{key: subnet.get("properties", {}).get(key) for key in (
                "addressPrefix", "networkSecurityGroup", "routeTable", "delegations",
                "privateEndpointNetworkPolicies")}} for subnet in properties.get("subnets", [])]
        if kind == "microsoft.network/firewallpolicies":
            rules = lifecycle.az("rest", "--method", "get", "--url",
                                 f"https://management.azure.com{item['id']}/ruleCollectionGroups?api-version=2023-11-01")
            if not isinstance(rules.get("value"), list) or rules.get("nextLink"):
                raise ValueError("Firewall rule inventory must be complete")
            value["rules"] = rules["value"]
        result[identifier] = fingerprint(stable(value))
    site, _, cloud = lifecycle.GROUPS
    required = [resource(site, "virtualNetworks", "vnet-site"), resource(cloud, "virtualNetworks", "vnet-cloud"),
                resource(site, "publicIPAddresses", "pip-vpn-site"), resource(cloud, "publicIPAddresses", "pip-vpn-cloud"),
                resource(site, "publicIPAddresses", "pip-site-firewall"), resource(site, "firewallPolicies", "policy-site")]
    if any(item["id"].casefold() not in result for item in required):
        raise ValueError("Required retained network foundations are missing")
    return result


def vm_bindings(manifest):
    result = []
    for vm in site_power.inventory(manifest):
        actual = lifecycle.az("vm", "show", "--ids", vm["id"])
        generation = actual.get("vmId")
        if not isinstance(generation, str) or not re.fullmatch(r"[a-fA-F0-9-]{36}", generation):
            raise ValueError("VM generation ID required")
        result.append({**vm, "vmId": generation})
    return result


def inspect(manifest, *, allow_completed_vm_pause=False):
    lifecycle.validate_approval_reference(manifest)
    site_power.assert_no_network_idle()
    site_power.assert_no_firewall_pause()
    power_path = lifecycle.ROOT / ".local" / "site-power.json"
    if power_path.exists() and read(power_path).get("status") != "resumed":
        if not allow_completed_vm_pause:
            raise ValueError("Existing VM-only pause must be resolved before capturing new running intent")
        site_power.verify_paused_receipt(manifest)
    sha = source()
    items = catalog(manifest)
    network = configured_network(manifest, items)
    if set(network) != {item["id"].casefold() for item in resources()}:
        raise ValueError("Inspect requires a complete existing site network")
    vms = vm_bindings(manifest)
    return {"version": 1, "sourceSha": sha, "scope": check(), "approvalReference": manifest["approvalReference"],
            "createdAt": datetime.now(timezone.utc).isoformat(),
            "vms": [{**vm, "initialPower": site_power.state(vm)} for vm in vms],
            "network": network,
            "workspaceResourceId": diagnostics(items),
            "retainedIds": sorted(set(items) - disposable_ids()),
            "retainedConfig": retained_config(items)}


def checked_plan_shape(plan, expected, manifest):
    if (not re.fullmatch(r"[a-f0-9]{64}", expected or "") or fingerprint(plan) != expected
            or set(plan) != {"version", "sourceSha", "scope", "approvalReference", "createdAt",
                             "vms", "network", "retainedIds", "retainedConfig", "workspaceResourceId"}
            or plan["version"] != 1 or plan["scope"] != check()
            or not re.fullmatch(r"[a-f0-9]{40}", plan["sourceSha"])
            or plan["approvalReference"] != manifest["approvalReference"]
            or set(plan["network"]) != {item["id"].casefold() for item in resources()}):
        raise ValueError("Matching immutable source, exact target and independently reviewed plan fingerprint required")
    return plan


def checked_plan(plan, expected, manifest):
    checked_plan_shape(plan, expected, manifest)
    if plan["sourceSha"] != source():
        raise ValueError("Matching immutable source, exact target and independently reviewed plan fingerprint required")
    return plan


def preserved(plan, manifest):
    items = catalog(manifest)
    network = configured_network(manifest, items)
    if (sorted(set(items) - disposable_ids()) != plan["retainedIds"]
            or retained_config(items) != plan["retainedConfig"]
            or vm_bindings(manifest) != [{key: vm[key] for key in ("id", "principalId", "vmId")} for vm in plan["vms"]]):
        raise ValueError("Retained inventory, traffic policy, public addresses or VM generation changed")
    return items, network


def save_receipt(receipt):
    site_power.save(receipt_path(), receipt)


def idle(manifest, plan, expected, confirmation):
    site_power.assert_no_firewall_pause()
    checked_plan(plan, expected, manifest)
    if confirmation != f"IDLE swutgt-phase1 STOP ALL LOCAL OPERATIONS {expected}":
        raise ValueError("Exact full-site-maintenance confirmation required")
    if manifest.get("prerequisites", {}).get("externalSecretBackupVerified") is not True:
        raise ValueError("Reviewed retained-data/credential recovery policy required before removal")
    path = receipt_path()
    receipt = read(path) if path.exists() else None
    if receipt is None or receipt.get("status") == "resumed":
        site_power.assert_no_network_idle()
        created = datetime.fromisoformat(plan["createdAt"])
        age = datetime.now(timezone.utc) - created
        if created.utcoffset() != timedelta(0) or not timedelta(0) <= age <= timedelta(hours=1):
            raise ValueError("Initial idle requires a freshly inspected plan, at most one hour old")
        _, network = preserved(plan, manifest)
        if (network != plan["network"]
                or any(site_power.state(vm) != vm["initialPower"] for vm in plan["vms"])):
            raise ValueError("Network generation or initial VM power state changed; inspect again")
        receipt = {"planSha256": expected, "status": "idling", "deletedIds": [],
                   "cloudRestoreVerified": False, "liveHealthVerified": False}
    if receipt.get("planSha256") != expected or receipt.get("status") not in ("idling", "idle"):
        raise ValueError("Matching incomplete/idle receipt required")
    save_receipt(receipt)
    items, _ = preserved(plan, manifest)
    diagnostics(items, plan["workspaceResourceId"])
    for vm in plan["vms"]:
        if site_power.state(vm) != "PowerState/deallocated":
            lifecycle.az("vm", "deallocate", "--ids", vm["id"], "--no-wait")
        site_power.wait_state(vm, "PowerState/deallocated")
    for item in resources():
        items, network = preserved(plan, manifest)
        diagnostics(items, plan["workspaceResourceId"])
        if any(site_power.state(vm) != "PowerState/deallocated" for vm in plan["vms"]):
            raise ValueError("Every VM must remain deallocated before each network deletion")
        identifier = item["id"].casefold()
        if identifier in items:
            if network[identifier] != plan["network"][identifier]:
                raise ValueError("Network generation changed before deletion")
            lifecycle.az("resource", "delete", "--ids", item["id"], "--api-version", item["apiVersion"])
            deadline = monotonic() + 600
            while identifier in catalog(manifest):
                if monotonic() >= deadline:
                    raise RuntimeError("Deletion is not verified absent; receipt remains incomplete")
                sleep(5)
        if item["id"] not in receipt["deletedIds"]:
            receipt["deletedIds"].append(item["id"])
        save_receipt(receipt)
    items, _ = preserved(plan, manifest)
    if (any(item["id"].casefold() in items for item in resources())
            or any(site_power.state(vm) != "PowerState/deallocated" for vm in plan["vms"])):
        raise RuntimeError("Network idle is incomplete")
    receipt["status"] = "idle"
    save_receipt(receipt)
    return receipt


def deploy_network(manifest, workspace_id):
    prefix = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/"
              "providers/Microsoft.OperationalInsights/workspaces/")
    if not isinstance(workspace_id, str) or not re.fullmatch(re.escape(prefix) + r"[a-z0-9-]{4,63}", workspace_id, re.IGNORECASE):
        raise ValueError("Exact owned retained workspace resource ID required")
    key = os.environ.get("TARGET_TUNNEL_KEY", "")
    if len(key) < 32 or any(ord(char) < 32 for char in key):
        raise ValueError("External retained TARGET_TUNNEL_KEY of at least 32 characters required")
    values = {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
              "location": manifest["location"], "recreateApproved": True,
              "approvalReference": manifest["approvalReference"], "tunnelKey": key,
              "vpnAudience": vpn_audience(manifest),
              "workspaceName": workspace_id.rsplit("/", 1)[1]}
    template = lifecycle.bicep_template("session-network")
    with tempfile.TemporaryDirectory(prefix="target-network-parameters-") as directory:
        path = Path(directory) / "secure.parameters.json"
        with path.open("x", encoding="utf-8") as stream:
            os.chmod(path, 0o600)
            json.dump({"parameters": {name: {"value": value} for name, value in values.items()}}, stream)
        command = ["az", "deployment", "sub", "create", "--name", "smwtarget-session-network",
                   "--location", manifest["location"], "--template-file", str(template), "--parameters", f"@{path}",
                   "--subscription", lifecycle.SUBSCRIPTION, "--only-show-errors", "-o", "json"]
        lifecycle.guard_azure_command(command)
        executable = shutil.which("az")
        if not executable:
            raise RuntimeError("Required Azure CLI is missing")
        environment = {name: value for name, value in os.environ.items() if name != "TARGET_TUNNEL_KEY"}
        result = subprocess.run([executable, *command[1:]], cwd=lifecycle.ROOT, env=environment,
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError("Network IaC deployment failed; secure output suppressed")


def network_ready(manifest, workspace_id):
    deadline = monotonic() + 900
    while True:
        items = catalog(manifest)
        if {item["id"].casefold() for item in resources()} <= set(items):
            configured_network(manifest, items)
            objects = [details(item)["properties"] for item in resources()]
            if any(value.get("provisioningState") == "Failed" for value in objects):
                raise RuntimeError("Network provisioning failed; VMs remain parked")
            if not all(value.get("provisioningState") == "Succeeded" for value in objects):
                if monotonic() >= deadline:
                    raise RuntimeError("Network provisioning timed out; VMs remain parked")
                sleep(10)
                continue
            firewall, endpoint = objects[4:6]
            if ([ip.get("properties", {}).get("privateIPAddress") for ip in firewall.get("ipConfigurations", [])] != ["10.50.0.4"]
                    or [ip.get("privateIpAddress") for ip in endpoint.get("ipConfigurations", [])] != ["10.60.3.4"]):
                raise ValueError("Recreated firewall/DNS address does not match retained routes; VMs remain parked")
            if all(details(item)["properties"].get("connectionStatus") == "Connected" for item in resources()[:2]):
                diagnostics(items, workspace_id)
                return
        if monotonic() >= deadline:
            raise RuntimeError("Network/tunnel readiness timed out; retained VMs are not automatically started")
        sleep(10)


def check_financial_budget(manifest, policy):
    estimate = cost_estimate.on_demand(policy)
    if (any(policy[key] <= 0 for key in ("sessionHours", "rebuildHours", "retainedMonthlyUSD",
                                       "sessionHourlyUSD", "rebuildHourlyUSD"))
            or manifest.get("budgetPeriod") != "Monthly" or manifest.get("budgetAmount") != lifecycle.CONFIG["budgetAmount"]
            or estimate["budgetComparison"] != "within-estimated-budget" or manifest.get("costApproval")):
        raise ValueError("Reviewed within-budget monthly session estimate required; no disposable-cost waiver")
    if manifest.get("location") != "westus3":
        raise ValueError("Only the reviewed candidate region can be resumed")
    return estimate


def check_session_budget(manifest, policy):
    estimate = check_financial_budget(manifest, policy)
    missing = [key for key in lifecycle.APPROVALS if manifest.get("prerequisites", {}).get(key) is not True]
    if missing:
        raise ValueError("Unverified recreation prerequisites: " + ", ".join(missing))
    return estimate


def recreate(manifest, plan, expected, confirmation, policy):
    site_power.assert_no_firewall_pause()
    checked_plan(plan, expected, manifest)
    if confirmation != f"RECREATE swutgt-phase1 NETWORK ONLY {expected}":
        raise ValueError("Exact network-only recreation approval required")
    check_session_budget(manifest, policy)
    path = receipt_path()
    receipt = read(path)
    if (receipt.get("planSha256") != expected or receipt.get("status") not in (
            "idling", "idle", "recreating", "resuming", "resumed")):
        raise ValueError("Matching idle/incomplete recreation receipt required")
    preserved(plan, manifest)
    if receipt["status"] not in ("resuming", "resumed"):
        if any(site_power.state(vm) != "PowerState/deallocated" for vm in plan["vms"]):
            raise ValueError("Recreation requires all four unchanged VMs to remain deallocated")
        providers = lifecycle.az("provider", "list")
        if not any(item["namespace"] == "Microsoft.Network" and item["registrationState"] == "Registered" for item in providers):
            raise ValueError("Microsoft.Network requires separately authorized registration")
        receipt["status"] = "recreating"
        receipt["estimateReference"] = policy["estimateReference"]
        save_receipt(receipt)
        deploy_network(manifest, plan["workspaceResourceId"])
    network_ready(manifest, plan["workspaceResourceId"])
    preserved(plan, manifest)
    if any(vm["initialPower"] != "PowerState/running" and site_power.state(vm) != "PowerState/deallocated"
           for vm in plan["vms"]):
        raise ValueError("A previously stopped VM was independently started; no further automatic starts")
    receipt["status"] = "resuming"
    save_receipt(receipt)
    for vm in plan["vms"]:
        preserved(plan, manifest)
        if vm["initialPower"] == "PowerState/running":
            if site_power.state(vm) != "PowerState/running":
                lifecycle.az("vm", "start", "--ids", vm["id"], "--no-wait")
            site_power.wait_state(vm, "PowerState/running")
    receipt["status"] = "resumed"
    save_receipt(receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("plan", "inspect", "idle", "recreate"))
    parser.add_argument("--manifest")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--expected-sha256")
    parser.add_argument("--confirm")
    parser.add_argument("--cost-policy", type=Path)
    args = parser.parse_args()
    try:
        policy = read(args.cost_policy) if args.cost_policy else None
        if args.operation == "plan":
            print(json.dumps(blueprint(policy), indent=2))
            return
        if not args.manifest:
            raise ValueError("--manifest is required")
        manifest = lifecycle.load_manifest(args.manifest)
        if args.operation == "inspect":
            if not args.output:
                raise ValueError("Inspect requires a new --output file")
            path = safe_path(args.output)
            plan = inspect(manifest)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x", encoding="utf-8") as stream:
                json.dump(plan, stream, indent=2)
            print(f"Read-only inventory plan SHA256: {fingerprint(plan)}; not mutation authorization.")
            return
        if not args.plan:
            raise ValueError("--plan is required")
        plan = read(args.plan)
        result = (idle(manifest, plan, args.expected_sha256, args.confirm) if args.operation == "idle"
                  else recreate(manifest, plan, args.expected_sha256, args.confirm, policy))
        print(json.dumps(result, indent=2))
        print("Resource metadata/power state only; live health, retained costs and cloud backup remain separate checks.")
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as error:
        parser.exit(1, f"BLOCKED: {error}\n")


if __name__ == "__main__":
    main()
