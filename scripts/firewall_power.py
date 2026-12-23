"""Guarded native firewall allocation; never deletes resources or bypasses routes."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import sys
from time import monotonic, sleep

import lifecycle
import session_lifecycle as session
import site_power


def receipt_path():
    original = session.safe_path(lifecycle.ROOT / ".local" / "firewall-power.json")
    recovery = session.safe_path(lifecycle.ROOT / ".local" / "firewall-power-recovery.json")
    if recovery.exists():
        old, active = session.read(original), session.read(recovery)
        provenance = active.get("revalidation", {}) if isinstance(active, dict) else None
        if (not isinstance(old, dict) or not isinstance(provenance, dict)
                or old.get("version") != 1 or old.get("status") != "paused"
                or provenance.get("originalReceiptSha256") != session.fingerprint(old)
                or provenance.get("originalPlanSha256") != old.get("planSha256")):
            raise ValueError("Recovery receipt must preserve its unchanged original paused receipt")
        return recovery
    return original


def revalidate_paused(manifest, plan, expected, confirmation):
    if confirmation != f"REVALIDATE swutgt-phase1 PAUSED FIREWALL {expected}":
        raise ValueError("Exact paused-firewall revalidation confirmation required")
    site_power.assert_no_network_idle()
    if (set(plan) != {"version", "mode", "networkPlan"} or plan.get("version") != 1
            or plan.get("mode") != "native-firewall-power" or session.fingerprint(plan) != expected):
        raise ValueError("Original inspected firewall plan required")
    old = session.checked_plan_shape(plan["networkPlan"], session.fingerprint(plan["networkPlan"]), manifest)
    if any(vm["initialPower"] != "PowerState/deallocated" for vm in old["vms"]):
        raise ValueError("Only originally parked VM intent is supported by this revalidation path")
    source = session.source()
    lifecycle.run(["git", "merge-base", "--is-ancestor", old["sourceSha"], source])
    if lifecycle.run(["git", "diff", old["sourceSha"], source, "--",
                      "config/environment.json", "infra/session-firewall.bicep"]).strip():
        raise ValueError("Target or firewall IaC changed; paused-plan revalidation is not admitted")
    original_path = session.safe_path(lifecycle.ROOT / ".local" / "firewall-power.json")
    recovery_path = session.safe_path(lifecycle.ROOT / ".local" / "firewall-power-recovery.json")
    if recovery_path.exists():
        raise ValueError("An existing recovery receipt must not be replaced or rebound")
    receipt = session.read(original_path)
    if receipt.get("version") != 1 or receipt.get("status") != "paused" or receipt.get("planSha256") != expected:
        raise ValueError("Unchanged completed original pause receipt required")
    properties = preserved(old, manifest)
    if (properties.get("provisioningState") != "Succeeded" or properties["ipConfigurations"]
            or any(site_power.state(vm) != "PowerState/deallocated" for vm in old["vms"])):
        raise ValueError("Revalidation requires an unchanged deallocated firewall and all four parked VMs")
    site_power.verify_paused_receipt(manifest)
    items = session.catalog(manifest)
    network = session.configured_network(manifest, items)
    fresh = {
        "version": 1, "sourceSha": source, "scope": session.check(),
        "approvalReference": manifest["approvalReference"], "createdAt": datetime.now(timezone.utc).isoformat(),
        "vms": [{**vm, "initialPower": site_power.state(vm)} for vm in session.vm_bindings(manifest)],
        "network": network, "workspaceResourceId": session.diagnostics(items),
        "retainedIds": sorted(set(items) - session.disposable_ids()), "retainedConfig": session.retained_config(items),
    }
    if (network != old["network"] or fresh["vms"] != [
            {**vm, "initialPower": "PowerState/deallocated"} for vm in old["vms"]]
            or fresh["retainedIds"] != old["retainedIds"] or fresh["retainedConfig"] != old["retainedConfig"]
            or fresh["workspaceResourceId"] != old["workspaceResourceId"]):
        raise ValueError("Retained facts changed during independent paused revalidation")
    new_plan = {"version": 1, "mode": "native-firewall-power", "networkPlan": fresh}
    session.checked_plan(fresh, session.fingerprint(fresh), manifest)
    recovery = {
        "version": 1, "planSha256": session.fingerprint(new_plan), "status": "paused",
        "liveHealthVerified": False, "cloudRestoreVerified": False,
        "revalidation": {
            "originalPlanSha256": expected, "originalSourceSha": old["sourceSha"],
            "originalReceiptSha256": session.fingerprint(receipt),
            "revalidatedSourceSha": source, "revalidatedAt": fresh["createdAt"],
            "revalidatedPlan": new_plan,
        },
    }
    if session.fingerprint(session.read(original_path)) != session.fingerprint(receipt):
        raise ValueError("Original receipt changed during revalidation")
    recovery_path.parent.mkdir(parents=True, exist_ok=True)
    with recovery_path.open("x", encoding="utf-8") as stream:
        json.dump(recovery, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    return new_plan


def firewall_state():
    return checked_firewall(session.details(session.resources()[4]))


def checked_firewall(actual):
    properties = actual["properties"]
    group = lifecycle.GROUPS[0]
    policy = session.resource(group, "firewallPolicies", "policy-site")["id"]
    unsupported = set(properties) - {
        "sku", "firewallPolicy", "threatIntelMode", "additionalProperties", "ipConfigurations",
        "provisioningState", "resourceGuid", "applicationRuleCollections",
        "networkRuleCollections", "natRuleCollections",
    }
    if (unsupported or actual.get("zones") or actual.get("extendedLocation")
            or properties.get("sku") != {"name": "AZFW_VNet", "tier": "Standard"}
            or properties.get("firewallPolicy", {}).get("id", "").casefold() != policy.casefold()
            or properties.get("threatIntelMode") != "Alert"
            or properties.get("additionalProperties") != {}
            or any(properties.get(key) for key in (
                "applicationRuleCollections", "networkRuleCollections", "natRuleCollections"))):
        raise ValueError("Firewall differs from supported policy-backed Standard blueprint; no power update admitted")
    configurations = properties.get("ipConfigurations")
    if not isinstance(configurations, list) or len(configurations) > 1:
        raise ValueError("Only the retained single-IP firewall or its deallocated state is supported")
    if configurations:
        config = configurations[0]
        values = config.get("properties", {})
        subnet = session.resource(group, "virtualNetworks", "vnet-site")["id"] + "/subnets/AzureFirewallSubnet"
        public_ip = session.resource(group, "publicIPAddresses", "pip-site-firewall")["id"]
        if (config.get("name") != "firewall"
                or values.get("subnet", {}).get("id", "").casefold() != subnet.casefold()
                or values.get("publicIPAddress", {}).get("id", "").casefold() != public_ip.casefold()):
            raise ValueError("Firewall IP bindings changed; no power update admitted")
    return properties


def inspect(manifest):
    site_power.assert_no_firewall_pause()
    network = session.inspect(manifest, allow_completed_vm_pause=True)
    properties = firewall_state()
    if (properties.get("provisioningState") != "Succeeded"
            or [item["properties"].get("privateIPAddress") for item in properties["ipConfigurations"]] != ["10.50.0.4"]):
        raise ValueError("Inspection requires the healthy allocated firewall at the reviewed route address")
    return {"version": 1, "mode": "native-firewall-power", "networkPlan": network}


def checked(plan, expected, manifest):
    if (not isinstance(plan, dict) or set(plan) != {"version", "mode", "networkPlan"}
            or plan["version"] != 1 or plan["mode"] != "native-firewall-power"
            or session.fingerprint(plan) != expected):
        raise ValueError("Exact inspected firewall-power plan fingerprint required")
    session.checked_plan(plan["networkPlan"], session.fingerprint(plan["networkPlan"]), manifest)
    site_power.assert_no_network_idle()
    return plan["networkPlan"]


def preserved(network, manifest):
    items, bindings = session.preserved(network, manifest)
    if bindings != network["network"] or not {item["id"].casefold() for item in session.resources()} <= set(items):
        raise ValueError("Native firewall power must retain all network resources and bindings")
    session.diagnostics(items, network["workspaceResourceId"])
    return firewall_state()


def save(receipt):
    path = receipt_path()
    if path.name == "firewall-power-recovery.json":
        receipt = {**receipt, "revalidation": session.read(path)["revalidation"]}
    site_power.save(path, receipt)


def deploy(manifest, allocated):
    values = {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
              "location": manifest["location"], "approvalReference": manifest["approvalReference"],
              "powerChangeApproved": True, "allocated": allocated}
    arguments = [f"{key}={json.dumps(value) if isinstance(value, bool) else value}" for key, value in values.items()]
    lifecycle.az("deployment", "sub", "create", "--name", "smwtarget-session-firewall",
                 "--location", manifest["location"], "--template-file",
                 str(lifecycle.bicep_template("session-firewall")), "--parameters", *arguments)


def wait_firewall(manifest, network, allocated):
    deadline = monotonic() + 900
    while True:
        properties = preserved(network, manifest)
        state = properties.get("provisioningState")
        if state == "Failed":
            raise RuntimeError("Firewall provisioning failed; receipt remains incomplete and VMs stay parked")
        configurations = properties["ipConfigurations"]
        if state == "Succeeded" and bool(configurations) == allocated:
            if allocated and configurations[0]["properties"].get("privateIPAddress") != "10.50.0.4":
                raise ValueError("Allocated firewall private IP changed; retained routes are not bypassed and VMs stay parked")
            return
        if monotonic() >= deadline:
            raise RuntimeError("Firewall power observation timed out; receipt remains incomplete")
        sleep(10)


def pause(manifest, plan, expected, confirmation):
    network = checked(plan, expected, manifest)
    if confirmation != f"PAUSE swutgt-phase1 FIREWALL AND DEPENDENT VMS {expected}":
        raise ValueError("Exact firewall and dependent-VM maintenance confirmation required")
    power_path = lifecycle.ROOT / ".local" / "site-power.json"
    if power_path.exists() and session.read(power_path).get("status") != "resumed":
        site_power.verify_paused_receipt(manifest)
    path = receipt_path()
    receipt = session.read(path) if path.exists() else None
    if receipt is None or receipt.get("status") == "resumed":
        created = datetime.fromisoformat(network["createdAt"])
        age = datetime.now(timezone.utc) - created
        if created.utcoffset() != timedelta(0) or not timedelta(0) <= age <= timedelta(hours=1):
            raise ValueError("Initial pause requires a fresh inspected plan, at most one hour old")
        properties = preserved(network, manifest)
        if (properties.get("provisioningState") != "Succeeded" or not properties["ipConfigurations"]
                or any(site_power.state(vm) != vm["initialPower"] for vm in network["vms"])):
            raise ValueError("Firewall allocation or initial VM power changed; inspect again")
        receipt = {"version": 1, "planSha256": expected, "status": "pausing",
                   "liveHealthVerified": False, "cloudRestoreVerified": False}
    if receipt.get("version") != 1 or receipt.get("planSha256") != expected or receipt.get("status") not in ("pausing", "paused"):
        raise ValueError("Matching incomplete/paused firewall receipt required")
    save(receipt)
    preserved(network, manifest)
    for vm in network["vms"]:
        if site_power.state(vm) != "PowerState/deallocated":
            lifecycle.az("vm", "deallocate", "--ids", vm["id"], "--no-wait")
        site_power.wait_state(vm, "PowerState/deallocated")
    properties = preserved(network, manifest)
    if any(site_power.state(vm) != "PowerState/deallocated" for vm in network["vms"]):
        raise ValueError("All dependent VMs must remain parked before firewall deallocation")
    if properties["ipConfigurations"] or properties.get("provisioningState") != "Succeeded":
        deploy(manifest, False)
    wait_firewall(manifest, network, False)
    if any(site_power.state(vm) != "PowerState/deallocated" for vm in network["vms"]):
        raise ValueError("A dependent VM was independently started; pause is not accepted")
    receipt["status"] = "paused"
    save(receipt)
    return receipt


def resume(manifest, plan, expected, confirmation, policy):
    network = checked(plan, expected, manifest)
    if confirmation != f"RESUME swutgt-phase1 PROTECTED FIREWALL {expected}":
        raise ValueError("Exact protected firewall resume confirmation required")
    session.check_session_budget(manifest, policy)
    receipt = session.read(receipt_path())
    if (receipt.get("version") != 1 or receipt.get("planSha256") != expected
            or receipt.get("status") not in ("pausing", "paused", "allocating", "resuming", "resumed")):
        raise ValueError("Matching incomplete/paused firewall receipt required")
    preserved(network, manifest)
    if receipt["status"] not in ("resuming", "resumed"):
        if any(site_power.state(vm) != "PowerState/deallocated" for vm in network["vms"]):
            raise ValueError("Allocation requires all dependent VMs parked; finish interrupted pause first")
        provider = lifecycle.az("provider", "show", "--namespace", "Microsoft.Network")
        if provider.get("registrationState") != "Registered":
            raise ValueError("Microsoft.Network requires separately authorized registration")
        receipt["status"] = "allocating"
        receipt["estimateReference"] = policy["estimateReference"]
        save(receipt)
        deploy(manifest, True)
    wait_firewall(manifest, network, True)
    session.network_ready(manifest, network["workspaceResourceId"])
    if any(vm["initialPower"] != "PowerState/running" and site_power.state(vm) != "PowerState/deallocated"
           for vm in network["vms"]):
        raise ValueError("A previously stopped VM was independently started")
    receipt["status"] = "resuming"
    save(receipt)
    for vm in network["vms"]:
        wait_firewall(manifest, network, True)
        if vm["initialPower"] == "PowerState/running":
            if site_power.state(vm) != "PowerState/running":
                lifecycle.az("vm", "start", "--ids", vm["id"], "--no-wait")
            site_power.wait_state(vm, "PowerState/running")
    receipt["status"] = "resumed"
    save(receipt)
    return receipt


def rollback_pause(manifest, plan, expected, confirmation):
    network = checked(plan, expected, manifest)
    if confirmation != f"PARK swutgt-phase1 TRIAL FIREWALL AND FOUR VMS {expected}":
        raise ValueError("Exact trial rollback-to-parked confirmation required")
    receipt = session.read(receipt_path())
    if (receipt.get("version") != 1 or receipt.get("planSha256") != expected
            or receipt.get("status") not in ("paused", "pausing", "allocating", "resuming", "resumed")):
        raise ValueError("Matching trial allocation receipt required for rollback")
    preserved(network, manifest)
    receipt.update(status="pausing", trialRollback=True)
    save(receipt)
    return pause(manifest, plan, expected,
                 f"PAUSE swutgt-phase1 FIREWALL AND DEPENDENT VMS {expected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("inspect", "pause", "resume"))
    parser.add_argument("--manifest", type=str, required=True)
    parser.add_argument("--plan", type=str, required=True)
    parser.add_argument("--plan-sha256")
    parser.add_argument("--confirmation")
    parser.add_argument("--cost-policy", type=str)
    args = parser.parse_args()
    try:
        manifest = lifecycle.load_manifest(args.manifest)
        if args.operation == "inspect":
            path = session.safe_path(args.plan)
            if path.exists():
                raise ValueError("Inspection requires a new plan path; no previous plan overwritten")
            plan = inspect(manifest)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x", encoding="utf-8") as stream:
                json.dump(plan, stream, indent=2)
            print("Read-only firewall plan SHA-256:", session.fingerprint(plan))
        else:
            plan = session.read(args.plan)
            if args.operation == "pause":
                pause(manifest, plan, args.plan_sha256, args.confirmation)
            else:
                if not args.cost_policy:
                    raise ValueError("Reviewed on-demand cost policy required for protected resume")
                resume(manifest, plan, args.plan_sha256, args.confirmation, session.read(args.cost_policy))
            print("Firewall allocation and VM power state verified; live process health remains a separate check.")
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
