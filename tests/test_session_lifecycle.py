import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import lifecycle
import firewall_power
import session_lifecycle as session
import site_power
import vpn_access


@pytest.fixture
def lab(monkeypatch, tmp_path):
    manifest = {**lifecycle.CONFIG, "location": "westus3", "approvalReference": "fixture-maintenance",
                "prerequisites": {key: True for key in lifecycle.APPROVALS}}
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(session, "source", lambda: "a" * 40)
    tags = {"managedBy": "smwtarget", "environment": lifecycle.CONFIG["environment"],
            "approval": manifest["approvalReference"]}
    objects, mutations, states = {}, [], {}
    vms = []
    for index, role in enumerate(site_power.ROLES):
        identifier = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}/"
                      f"providers/Microsoft.Compute/virtualMachines/vm-tgt-{role}")
        vms.append({"id": identifier, "name": f"vm-tgt-{role}", "tags": tags,
                    "identity": {"principalId": f"11111111-1111-4111-8111-{index:012d}"},
                    "vmId": f"22222222-2222-4222-8222-{index:012d}"})
        states[identifier] = "PowerState/running" if role != "operator" else "PowerState/stopped"
        objects[identifier.casefold()] = {"id": identifier, "type": "Microsoft.Compute/virtualMachines", "tags": tags}
    site, _, cloud = lifecycle.GROUPS
    definitions = [session.resource(site, "virtualNetworks", "vnet-site"),
                   session.resource(cloud, "virtualNetworks", "vnet-cloud"),
                   session.resource(site, "publicIPAddresses", "pip-vpn-site"),
                   session.resource(cloud, "publicIPAddresses", "pip-vpn-cloud"),
                   session.resource(site, "publicIPAddresses", "pip-site-firewall"),
                   session.resource(site, "firewallPolicies", "policy-site"), *session.resources()]
    for item in definitions:
        objects[item["id"].casefold()] = {**item, "location": "westus3", "tags": tags,
                                         "properties": {"provisioningState": "Succeeded"}}
    for index, item in enumerate(session.resources()[:2]):
        objects[item["id"].casefold()]["properties"].update({
            "connectionType": "Vnet2Vnet", "connectionProtocol": "IKEv2", "enableBgp": True,
            "virtualNetworkGateway1": {"id": session.resources()[2 + index]["id"]},
            "virtualNetworkGateway2": {"id": session.resources()[3 - index]["id"]},
            "connectionStatus": "Connected", "sharedKey": "never-export-this-fixture-secret",
        })
    for index, item in enumerate(session.resources()[2:4]):
        group, prefix = (site, "site") if index == 0 else (cloud, "cloud")
        objects[item["id"].casefold()]["properties"].update({
            "gatewayType": "Vpn", "vpnType": "RouteBased", "activeActive": False, "enableBgp": True,
            "sku": {"name": "VpnGw1AZ", "tier": "VpnGw1AZ"},
            "bgpSettings": {"asn": 65010 if index == 0 else 65521},
            "ipConfigurations": [{"properties": {
                "subnet": {"id": session.resource(group, "virtualNetworks", f"vnet-{prefix}")["id"] + "/subnets/GatewaySubnet"},
                "publicIPAddress": {"id": session.resource(group, "publicIPAddresses", f"pip-vpn-{prefix}")["id"]},
            }}],
        })
    objects[session.resources()[3]["id"].casefold()]["properties"]["vpnClientConfiguration"] = {
        "aadTenant": f"https://login.microsoftonline.com/{lifecycle.TENANT}/",
        "aadIssuer": f"https://sts.windows.net/{lifecycle.TENANT}/", "aadAudience": session.VPN_AUDIENCE,
        "vpnClientProtocols": ["OpenVPN"], "vpnAuthenticationTypes": ["AAD"],
        "vpnClientAddressPool": {"addressPrefixes": ["10.250.0.0/24"]},
    }
    objects[session.resources()[4]["id"].casefold()]["properties"].update({
        "sku": {"name": "AZFW_VNet", "tier": "Standard"}, "threatIntelMode": "Alert",
        "additionalProperties": {},
        "firewallPolicy": {"id": session.resource(site, "firewallPolicies", "policy-site")["id"]},
        "ipConfigurations": [{"name": "firewall", "properties": {
            "privateIPAddress": "10.50.0.4",
            "subnet": {"id": session.resource(site, "virtualNetworks", "vnet-site")["id"] + "/subnets/AzureFirewallSubnet"},
            "publicIPAddress": {"id": session.resource(site, "publicIPAddresses", "pip-site-firewall")["id"]},
        }}],
    })
    objects[session.resources()[5]["id"].casefold()]["properties"]["ipConfigurations"] = [
        {"privateIpAddress": "10.60.3.4"}]
    store = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/providers/Microsoft.Storage/storageAccounts/fixture"
    objects[store.casefold()] = {"id": store, "type": "Microsoft.Storage/storageAccounts"}
    workspace = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/providers/Microsoft.OperationalInsights/workspaces/fixture-law"
    objects[workspace.casefold()] = {"id": workspace, "type": "Microsoft.OperationalInsights/workspaces"}
    original = copy.deepcopy(objects)
    controls = {"failDelete": None, "outbound": [], "extraInbound": [], "failPause": None}

    def az(*args):
        if args[:2] == ("account", "show"):
            return {"id": lifecycle.SUBSCRIPTION, "tenantId": lifecycle.TENANT, "state": "Enabled", "user": {"type": "user"}}
        if args[:2] == ("group", "show"):
            return {"name": args[args.index("--name") + 1], "tags": tags, "location": "westus3"}
        if args[:2] == ("resource", "list"):
            prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{args[args.index('--resource-group') + 1]}/".casefold()
            return [value for key, value in objects.items() if key.startswith(prefix)
                    and key != session.resources()[5]["id"].casefold()]
        if args[:2] == ("vm", "list"):
            return vms
        if args[:2] == ("vm", "show"):
            return next(vm for vm in vms if vm["id"] == args[args.index("--ids") + 1])
        if args[:2] == ("vm", "get-instance-view"):
            return {"statuses": [{"code": states[args[args.index("--ids") + 1]]}]}
        if args[0] == "rest":
            identifier = args[args.index("--url") + 1].split("https://management.azure.com", 1)[1].split("?")[0].casefold()
            if identifier.endswith("/outboundendpoints"):
                return {"value": controls["outbound"]}
            if identifier.endswith("/inboundendpoints"):
                endpoint = objects.get(session.resources()[5]["id"].casefold())
                return {"value": ([endpoint] if endpoint else []) + controls["extraInbound"]}
            if identifier.endswith("/rulecollectiongroups"):
                return {"value": [{"name": "reviewed-conduits", "properties": {"priority": 100}}]}
            if identifier.endswith("/diagnosticsettings"):
                return {"value": [{"name": "target-evidence", "properties": {
                    "workspaceId": workspace, "logs": [{"categoryGroup": "allLogs", "enabled": True}],
                    "metrics": [{"category": "AllMetrics", "enabled": True}]}}]}
            return objects[identifier]
        if args[:2] in (("vm", "deallocate"), ("vm", "start")):
            identifier = args[args.index("--ids") + 1]
            if controls["failPause"] == identifier:
                raise RuntimeError("Fixture interrupted pause")
            mutations.append((args[1], identifier))
            states[identifier] = "PowerState/deallocated" if args[1] == "deallocate" else "PowerState/running"
            return None
        if args[:2] == ("resource", "delete"):
            assert all(value == "PowerState/deallocated" for value in states.values())
            identifier = args[args.index("--ids") + 1]
            if controls["failDelete"] == identifier:
                raise RuntimeError("Fixture interrupted deletion")
            mutations.append(("delete", identifier))
            del objects[identifier.casefold()]
            return None
        if args[:2] == ("provider", "list"):
            return [{"namespace": "Microsoft.Network", "registrationState": "Registered"}]
        if args[:2] == ("provider", "show"):
            return {"namespace": "Microsoft.Network", "registrationState": "Registered"}
        pytest.fail(f"Unexpected Azure command {args}")

    def deploy(_, workspace_id):
        assert workspace_id == workspace.casefold()
        mutations.append(("deploy", "session-network"))
        for item in session.resources():
            objects[item["id"].casefold()] = copy.deepcopy(original[item["id"].casefold()])
    monkeypatch.setattr(lifecycle, "az", az)
    monkeypatch.setattr(session, "deploy_network", deploy)
    monkeypatch.setattr(site_power, "sleep", lambda _: None)
    plan = session.inspect(manifest)
    return SimpleNamespace(manifest=manifest, objects=objects, original=original, mutations=mutations,
                           states=states, vms=vms, controls=controls, plan=plan, sha=session.fingerprint(plan),
                           idle=lambda: session.idle(manifest, plan, session.fingerprint(plan),
                               f"IDLE swutgt-phase1 STOP ALL LOCAL OPERATIONS {session.fingerprint(plan)}"))


def policy():
    return {"billingHours": 720, "sessions": 2, "sessionHours": 8, "rebuildHours": 4,
            "retainedMonthlyUSD": 400, "sessionHourlyUSD": 2, "rebuildHourlyUSD": 2,
            "additionalMonthlyUSD": 25, "costCoverageReviewed": True, "estimateReference": "fixture rates, not an Azure estimate"}


def recreate(lab, costs=None):
    return session.recreate(lab.manifest, lab.plan, lab.sha,
                            f"RECREATE swutgt-phase1 NETWORK ONLY {lab.sha}", costs or policy())


@pytest.fixture
def native_lab(lab, monkeypatch):
    plan = firewall_power.inspect(lab.manifest)
    sha = session.fingerprint(plan)
    lab.controls["failFirewall"] = False
    lab.controls["allocatedAddress"] = "10.50.0.4"

    def deploy(_, allocated):
        assert all(state == "PowerState/deallocated" for state in lab.states.values())
        lab.mutations.append(("firewall", allocated))
        if lab.controls["failFirewall"]:
            raise RuntimeError("Fixture interrupted firewall update")
        properties = lab.objects[session.resources()[4]["id"].casefold()]["properties"]
        properties["ipConfigurations"] = (
            copy.deepcopy(lab.original[session.resources()[4]["id"].casefold()]["properties"]["ipConfigurations"])
            if allocated else [])
        if allocated:
            properties["ipConfigurations"][0]["properties"]["privateIPAddress"] = lab.controls["allocatedAddress"]

    monkeypatch.setattr(firewall_power, "deploy", deploy)
    lab.native_plan, lab.native_sha = plan, sha
    lab.native_pause = lambda: firewall_power.pause(lab.manifest, plan, sha,
        f"PAUSE swutgt-phase1 FIREWALL AND DEPENDENT VMS {sha}")
    lab.native_resume = lambda costs=None: firewall_power.resume(lab.manifest, plan, sha,
        f"RESUME swutgt-phase1 PROTECTED FIREWALL {sha}", costs or policy())
    return lab


def test_native_firewall_cycle_retains_every_resource_and_stopped_intent(native_lab):
    lab = native_lab
    original = copy.deepcopy(lab.objects)
    assert lab.native_pause()["status"] == "paused"
    assert set(lab.objects) == set(original)
    assert not any(action == "delete" for action, _ in lab.mutations)
    assert all(state == "PowerState/deallocated" for state in lab.states.values())
    assert lab.native_resume()["status"] == "resumed"
    assert lab.objects == original
    assert sum(action == "start" for action, _ in lab.mutations) == 3
    assert lab.states[lab.vms[2]["id"]] == "PowerState/deallocated"
    receipt = session.read(firewall_power.receipt_path())
    assert receipt["liveHealthVerified"] is False and receipt["cloudRestoreVerified"] is False


def parked_native(lab):
    for identifier in lab.states:
        lab.states[identifier] = "PowerState/deallocated"
    site_power.operate("pause", lab.manifest)
    plan = firewall_power.inspect(lab.manifest)
    sha = session.fingerprint(plan)
    firewall_power.pause(lab.manifest, plan, sha,
                         f"PAUSE swutgt-phase1 FIREWALL AND DEPENDENT VMS {sha}")
    return plan, sha


def test_paused_revalidation_preserves_old_receipt_and_never_rewrites_running_intent(native_lab, monkeypatch):
    lab = native_lab
    plan, sha = parked_native(lab)
    original = firewall_power.receipt_path()
    old_bytes = original.read_bytes()
    monkeypatch.setattr(session, "source", lambda: "b" * 40)
    monkeypatch.setattr(lifecycle, "run", lambda *args: "")
    before = list(lab.mutations)
    fresh = firewall_power.revalidate_paused(
        lab.manifest, plan, sha, f"REVALIDATE swutgt-phase1 PAUSED FIREWALL {sha}")
    assert lab.mutations == before and original.read_bytes() == old_bytes
    assert fresh["networkPlan"]["sourceSha"] == "b" * 40
    assert all(vm["initialPower"] == "PowerState/deallocated" for vm in fresh["networkPlan"]["vms"])
    assert firewall_power.receipt_path().name == "firewall-power-recovery.json"
    fresh_sha = session.fingerprint(fresh)
    firewall_power.resume(lab.manifest, fresh, fresh_sha,
                          f"RESUME swutgt-phase1 PROTECTED FIREWALL {fresh_sha}", policy())
    assert not any(action == "start" for action, _ in lab.mutations)
    assert original.read_bytes() == old_bytes
    site_power.assert_no_firewall_pause()
    firewall_power.rollback_pause(lab.manifest, fresh, fresh_sha,
                                 f"PARK swutgt-phase1 TRIAL FIREWALL AND FOUR VMS {fresh_sha}")
    assert original.read_bytes() == old_bytes
    assert session.read(firewall_power.receipt_path())["status"] == "paused"


@pytest.mark.parametrize("drift", ["receipt", "source", "config", "vm"])
def test_paused_revalidation_rejects_changed_source_receipt_or_retained_state(native_lab, monkeypatch, drift):
    lab = native_lab
    plan, sha = parked_native(lab)
    monkeypatch.setattr(session, "source", lambda: "b" * 40)
    monkeypatch.setattr(lifecycle, "run", lambda args: "changed" if drift == "source" and "diff" in args else "")
    if drift == "receipt":
        receipt = session.read(firewall_power.receipt_path())
        receipt["planSha256"] = "0" * 64
        site_power.save(firewall_power.receipt_path(), receipt)
    elif drift == "config":
        key = session.resource(lifecycle.GROUPS[0], "virtualNetworks", "vnet-site")["id"].casefold()
        lab.objects[key]["properties"]["addressSpace"] = {"addressPrefixes": ["10.99.0.0/16"]}
    elif drift == "vm":
        lab.vms[0]["vmId"] = "99999999-9999-4999-8999-999999999999"
    before = list(lab.mutations)
    with pytest.raises(ValueError):
        firewall_power.revalidate_paused(
            lab.manifest, plan, sha, f"REVALIDATE swutgt-phase1 PAUSED FIREWALL {sha}")
    assert lab.mutations == before
    assert not (lifecycle.ROOT / ".local" / "firewall-power-recovery.json").exists()


@pytest.mark.parametrize("failure", [False, True])
def test_explicit_one_time_trial_starts_all_four_and_finally_parks_without_perception(native_lab, failure):
    import live_demo
    lab = native_lab
    plan, sha = parked_native(lab)
    lab.manifest["evidencePortal"] = {"monthlyCostPolicy": policy()}
    lab.manifest["liveTrial"] = {
        "approvalReference": "fixture-one-trial", "minutes": 60, "vmRoles": list(site_power.ROLES),
        "parkAfter": True, "casePersistence": False, "perception": False,
    }
    def acceptance(report):
        assert all(state == "PowerState/running" for state in lab.states.values())
        assert report["liveAcceptanceVerified"] is False
        if failure:
            raise RuntimeError("Fixture acceptance failed")
        return True
    if failure:
        with pytest.raises(RuntimeError, match="acceptance failed"):
            live_demo.run(lab.manifest, plan, "START swutgt-phase1 FOUR VMS FOR ONE 60 MINUTE TRIAL", acceptance)
    else:
        result = live_demo.run(lab.manifest, plan, "START swutgt-phase1 FOUR VMS FOR ONE 60 MINUTE TRIAL", acceptance)
        assert result["parkVerified"] is True and result["acceptanceSignalReceived"] is True
    assert sum(action == "start" for action, _ in lab.mutations) == 4
    assert all(state == "PowerState/deallocated" for state in lab.states.values())
    assert not firewall_power.firewall_state()["ipConfigurations"]
    assert not any(action == "delete" for action, _ in lab.mutations)


@pytest.mark.parametrize("drift", ["authorization", "roles", "perception", "persistence"])
def test_trial_requires_explicit_exact_startup_scope_before_mutations(native_lab, drift):
    import live_demo
    lab = native_lab
    plan, _ = parked_native(lab)
    lab.manifest["evidencePortal"] = {"monthlyCostPolicy": policy()}
    lab.manifest["liveTrial"] = {
        "approvalReference": "fixture-one-trial", "minutes": 60, "vmRoles": list(site_power.ROLES),
        "parkAfter": True, "casePersistence": False, "perception": False,
    }
    confirmation = "START swutgt-phase1 FOUR VMS FOR ONE 60 MINUTE TRIAL"
    if drift == "authorization":
        confirmation = "start"
    elif drift == "roles":
        lab.manifest["liveTrial"]["vmRoles"] = ["plant"]
    elif drift == "perception":
        lab.manifest["liveTrial"]["perception"] = True
    else:
        lab.manifest["liveTrial"]["casePersistence"] = True
    before = list(lab.mutations)
    with pytest.raises(ValueError):
        live_demo.run(lab.manifest, plan, confirmation, lambda _: True)
    assert lab.mutations == before


def test_native_firewall_wraps_completed_vm_pause_without_losing_running_intent(native_lab):
    lab = native_lab
    site_power.operate("pause", lab.manifest)
    power_path = lifecycle.ROOT / ".local" / "site-power.json"
    original = power_path.read_bytes()
    plan = firewall_power.inspect(lab.manifest)
    sha = session.fingerprint(plan)
    lab.mutations.clear()
    firewall_power.pause(lab.manifest, plan, sha,
                         f"PAUSE swutgt-phase1 FIREWALL AND DEPENDENT VMS {sha}")
    with pytest.raises(ValueError, match="firewall-power"):
        site_power.operate("resume", lab.manifest)
    firewall_power.resume(lab.manifest, plan, sha,
                          f"RESUME swutgt-phase1 PROTECTED FIREWALL {sha}", policy())
    assert not any(action == "start" for action, _ in lab.mutations)
    assert power_path.read_bytes() == original
    site_power.operate("resume", lab.manifest)
    assert sum(action == "start" for action, _ in lab.mutations) == 3
    assert lab.states[lab.vms[2]["id"]] == "PowerState/deallocated"


@pytest.mark.parametrize("drift", ["partial", "identity", "approval", "running"])
def test_native_rejects_incomplete_or_drifted_vm_only_pause(native_lab, drift):
    lab = native_lab
    site_power.operate("pause", lab.manifest)
    path = lifecycle.ROOT / ".local" / "site-power.json"
    receipt = session.read(path)
    if drift == "partial":
        receipt["status"] = "pausing"
    elif drift == "identity":
        receipt["vms"][0]["principalId"] = "33333333-3333-4333-8333-333333333333"
    elif drift == "approval":
        receipt["approvalReference"] = "foreign"
    else:
        lab.states[lab.vms[0]["id"]] = "PowerState/running"
    site_power.save(path, receipt)
    lab.mutations.clear()
    with pytest.raises(ValueError, match="Completed VM-only pause"):
        firewall_power.inspect(lab.manifest)
    assert not lab.mutations
    with pytest.raises(ValueError, match="VM-only pause"):
        session.inspect(lab.manifest)


def test_native_preserves_explicit_existing_managed_custom_vpn_audience(native_lab, monkeypatch):
    lab = native_lab
    audience = "33333333-3333-4333-8333-333333333333"
    app = {"uniqueName": "smwtarget-phase1-human-vpn", "signInAudience": "AzureADMyOrg",
           "notes": "managedBy=smwtarget; environment=swutgt-authentication; approval=fixture"}
    monkeypatch.setattr(vpn_access, "collection", lambda path: [app])
    lab.manifest["vpnAudience"] = audience
    gateway = session.resources()[3]["id"].casefold()
    lab.objects[gateway]["properties"]["vpnClientConfiguration"]["aadAudience"] = audience
    plan = firewall_power.inspect(lab.manifest)
    assert plan["networkPlan"]["network"][gateway]["vpnAudience"] == audience
    sha = session.fingerprint(plan)
    firewall_power.pause(lab.manifest, plan, sha,
                         f"PAUSE swutgt-phase1 FIREWALL AND DEPENDENT VMS {sha}")
    assert lab.objects[gateway]["properties"]["vpnClientConfiguration"]["aadAudience"] == audience
    app["notes"] = "managedBy=other"
    with pytest.raises(ValueError, match="existing managed"):
        firewall_power.resume(lab.manifest, plan, sha,
                              f"RESUME swutgt-phase1 PROTECTED FIREWALL {sha}", policy())
    assert all(state == "PowerState/deallocated" for state in lab.states.values())


def test_custom_vpn_requires_explicit_matching_reviewed_audience(native_lab):
    lab = native_lab
    gateway = session.resources()[3]["id"].casefold()
    lab.objects[gateway]["properties"]["vpnClientConfiguration"]["aadAudience"] = "33333333-3333-4333-8333-333333333333"
    with pytest.raises(ValueError, match="reviewed human VPN"):
        firewall_power.inspect(lab.manifest)
    assert not lab.mutations


def test_native_interrupted_vm_pause_never_updates_firewall(native_lab):
    lab = native_lab
    lab.controls["failPause"] = lab.vms[1]["id"]
    with pytest.raises(RuntimeError, match="interrupted"):
        lab.native_pause()
    assert not any(action == "firewall" for action, _ in lab.mutations)
    assert session.read(firewall_power.receipt_path())["status"] == "pausing"
    with pytest.raises(ValueError, match="parked"):
        lab.native_resume()
    lab.controls["failPause"] = None
    lab.native_pause()
    lab.native_resume()
    assert sum(action == "start" for action, _ in lab.mutations) == 3


def test_native_failed_firewall_update_preserves_recovery_receipt(native_lab):
    lab = native_lab
    lab.controls["failFirewall"] = True
    with pytest.raises(RuntimeError, match="interrupted"):
        lab.native_pause()
    assert session.read(firewall_power.receipt_path())["status"] == "pausing"
    assert all(state == "PowerState/deallocated" for state in lab.states.values())
    lab.controls["failFirewall"] = False
    lab.native_resume()
    assert sum(action == "start" for action, _ in lab.mutations) == 3


@pytest.mark.parametrize("change", ["unreviewed", "overbudget", "waiver"])
def test_native_resume_cost_gate_before_allocation_or_start(native_lab, change):
    lab = native_lab
    lab.native_pause()
    costs = policy()
    if change == "unreviewed":
        costs["costCoverageReviewed"] = False
    elif change == "overbudget":
        costs["retainedMonthlyUSD"] = 1501
    else:
        lab.manifest["costApproval"] = {"mode": "disposable-without-cost-ceiling"}
    before = list(lab.mutations)
    with pytest.raises(ValueError, match="within-budget"):
        lab.native_resume(costs)
    assert lab.mutations == before


def test_native_changed_private_ip_never_bypasses_routes_or_starts_vms(native_lab):
    lab = native_lab
    lab.native_pause()
    lab.controls["allocatedAddress"] = "10.50.0.5"
    with pytest.raises(ValueError, match="private IP changed"):
        lab.native_resume()
    assert not any(action == "start" for action, _ in lab.mutations)
    assert session.read(firewall_power.receipt_path())["status"] == "allocating"


def test_native_configuration_drift_blocks_pause_before_mutation(native_lab):
    lab = native_lab
    lab.objects[session.resources()[4]["id"].casefold()]["properties"]["managementIpConfiguration"] = {}
    with pytest.raises(ValueError, match="blueprint"):
        lab.native_pause()
    assert lab.mutations == []


def test_native_wrong_confirmation_or_plan_never_mutates(native_lab):
    lab = native_lab
    with pytest.raises(ValueError, match="confirmation"):
        firewall_power.pause(lab.manifest, lab.native_plan, lab.native_sha, "pause")
    with pytest.raises(ValueError, match="fingerprint"):
        firewall_power.pause(lab.manifest, lab.native_plan, "0" * 64, "pause")
    assert lab.mutations == []


def test_native_receipt_blocks_other_power_and_network_paths(native_lab):
    lab = native_lab
    lab.native_pause()
    before = list(lab.mutations)
    for operation in (
            lambda: site_power.operate("resume", lab.manifest),
            lambda: session.inspect(lab.manifest),
            lab.idle,
            lambda: recreate(lab)):
        with pytest.raises(ValueError, match="firewall-power"):
            operation()
    assert lab.mutations == before


@pytest.mark.parametrize("change", ["retained", "vm"])
def test_native_retained_drift_blocks_allocation(native_lab, change):
    lab = native_lab
    lab.native_pause()
    if change == "retained":
        del lab.objects[lab.plan["retainedIds"][0]]
    else:
        lab.vms[0]["vmId"] = "33333333-3333-4333-8333-333333333333"
    before = list(lab.mutations)
    with pytest.raises(ValueError, match="Retained|generation"):
        lab.native_resume()
    assert lab.mutations == before


def test_native_stale_inspection_blocks_initial_pause(native_lab):
    from datetime import datetime, timedelta, timezone
    lab = native_lab
    plan = copy.deepcopy(lab.native_plan)
    plan["networkPlan"]["createdAt"] = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    sha = session.fingerprint(plan)
    with pytest.raises(ValueError, match="fresh"):
        firewall_power.pause(lab.manifest, plan, sha,
                             f"PAUSE swutgt-phase1 FIREWALL AND DEPENDENT VMS {sha}")
    assert lab.mutations == []


def test_offline_blueprint_has_exact_nested_ids_and_no_mutations(monkeypatch):
    monkeypatch.setattr(lifecycle, "az", lambda *a: pytest.fail("Offline plan cannot access Azure"))
    result = session.blueprint()
    assert result["inventoryVerified"] is False and result["deploymentAuthorized"] is False
    assert "/dnsResolvers/dns-cloud/inboundEndpoints/private-inbound" in result["deleteOrder"][-2]["id"]
    assert all(item["type"].startswith("Microsoft.Network/") for item in result["deleteOrder"])


def test_inspection_never_exports_network_secrets(lab):
    assert "never-export-this-fixture-secret" not in json.dumps(lab.plan)
    assert lab.mutations == []


def test_idle_recreate_retains_data_and_running_intent(lab):
    retained = copy.deepcopy({key: value for key, value in lab.objects.items() if key in lab.plan["retainedIds"]})
    assert lab.idle()["status"] == "idle"
    assert [identifier for action, identifier in lab.mutations if action == "delete"] == [item["id"] for item in session.resources()]
    assert all(state == "PowerState/deallocated" for state in lab.states.values())
    assert recreate(lab)["status"] == "resumed"
    assert {key: value for key, value in lab.objects.items() if key in lab.plan["retainedIds"]} == retained
    assert sum(action == "start" for action, _ in lab.mutations) == 3
    assert lab.states[lab.vms[2]["id"]] == "PowerState/deallocated"
    receipt = session.read(session.receipt_path())
    assert receipt["cloudRestoreVerified"] is False and receipt["liveHealthVerified"] is False


def test_interrupted_idle_can_recreate_without_losing_running_intent(lab):
    lab.controls["failDelete"] = session.resources()[2]["id"]
    with pytest.raises(RuntimeError, match="interrupted"):
        lab.idle()
    assert session.read(session.receipt_path())["status"] == "idling"
    assert len(session.read(session.receipt_path())["deletedIds"]) == 2
    recreate(lab)
    assert sum(action == "start" for action, _ in lab.mutations) == 3


def test_pause_failure_never_deletes_network_and_retry_preserves_intent(lab):
    lab.controls["failPause"] = lab.vms[1]["id"]
    with pytest.raises(RuntimeError):
        lab.idle()
    assert not any(action == "delete" for action, _ in lab.mutations)
    lab.controls["failPause"] = None
    lab.idle()
    recreate(lab)
    assert sum(action == "start" for action, _ in lab.mutations) == 3


@pytest.mark.parametrize("change", ["retained", "vm", "publicIp"])
def test_retained_or_generation_changes_prevent_all_mutations(lab, change):
    if change == "retained":
        del lab.objects[lab.plan["retainedIds"][0]]
    elif change == "vm":
        lab.vms[0]["vmId"] = "33333333-3333-4333-8333-333333333333"
    else:
        item = session.resource(lifecycle.GROUPS[0], "publicIPAddresses", "pip-vpn-site")
        lab.objects[item["id"].casefold()]["properties"]["ipAddress"] = "192.0.2.2"
    with pytest.raises(ValueError, match="Retained|required retained|generation"):
        lab.idle()
    assert lab.mutations == []


@pytest.mark.parametrize("change", ["unreviewed", "overbudget", "zeroHours", "waiver"])
def test_recreate_cost_gate_fails_before_creation_or_start(lab, change):
    lab.idle()
    costs = policy()
    if change == "unreviewed":
        costs["costCoverageReviewed"] = False
    elif change == "overbudget":
        costs["retainedMonthlyUSD"] = 1501
    elif change == "zeroHours":
        costs["rebuildHours"] = 0
    else:
        lab.manifest["costApproval"] = {"mode": "disposable-without-cost-ceiling"}
    before = list(lab.mutations)
    with pytest.raises(ValueError, match="within-budget"):
        recreate(lab, costs)
    assert lab.mutations == before


def test_wrong_confirmation_or_altered_plan_cannot_delete(lab):
    with pytest.raises(ValueError, match="confirmation"):
        session.idle(lab.manifest, lab.plan, lab.sha, "generic approval")
    lab.plan["network"]["foreign"] = {}
    with pytest.raises(ValueError, match="fingerprint"):
        lab.idle()
    assert lab.mutations == []


def test_dns_outbound_dependency_blocks_before_mutation(lab):
    lab.controls["outbound"] = [{"id": "foreign-endpoint"}]
    with pytest.raises(ValueError, match="outbound DNS"):
        lab.idle()
    assert lab.mutations == []


def test_vm_only_resume_cannot_bypass_active_network_receipt(lab):
    lab.idle()
    with pytest.raises(ValueError, match="active network-idle"):
        site_power.operate("resume", lab.manifest)


def test_bad_recreated_firewall_ip_leaves_vms_parked(lab, monkeypatch):
    lab.idle()
    original = session.deploy_network
    def deploy(manifest, workspace_id):
        original(manifest, workspace_id)
        lab.objects[session.resources()[4]["id"].casefold()]["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] = "10.50.0.5"
    monkeypatch.setattr(session, "deploy_network", deploy)
    with pytest.raises(ValueError, match="address"):
        recreate(lab)
    assert all(state == "PowerState/deallocated" for state in lab.states.values())


def test_disconnected_tunnel_times_out_without_starting_vms(lab, monkeypatch):
    lab.idle()
    deploy = session.deploy_network
    def disconnected(manifest, workspace_id):
        deploy(manifest, workspace_id)
        lab.objects[session.resources()[0]["id"].casefold()]["properties"]["connectionStatus"] = "Disconnected"
    monkeypatch.setattr(session, "deploy_network", disconnected)
    ticks = iter((0, 901))
    monkeypatch.setattr(session, "monotonic", lambda: next(ticks))
    with pytest.raises(RuntimeError, match="readiness timed out"):
        recreate(lab)
    assert all(state == "PowerState/deallocated" for state in lab.states.values())
    assert session.read(session.receipt_path())["status"] == "recreating"


@pytest.mark.parametrize("enabled", [False, True])
def test_azure_disabled_audit_group_does_not_block_retained_firewall_inspection(native_lab, monkeypatch, enabled):
    lab = native_lab
    original = lifecycle.az
    def changed(*args):
        value = original(*args)
        if args[0] == "rest" and "/diagnosticSettings?" in args[args.index("--url") + 1]:
            value["value"][0]["properties"]["logs"].append({"categoryGroup": "Audit", "enabled": enabled})
        return value
    monkeypatch.setattr(lifecycle, "az", changed)
    if enabled:
        with pytest.raises(ValueError, match="diagnostics"):
            firewall_power.inspect(lab.manifest)
    else:
        assert firewall_power.inspect(lab.manifest)["mode"] == "native-firewall-power"
    assert not lab.mutations


def test_diagnostic_destination_drift_blocks_network_deletion(lab, monkeypatch):
    original = lifecycle.az
    def changed(*args):
        value = original(*args)
        if args[0] == "rest" and "/diagnosticSettings?" in args[args.index("--url") + 1]:
            value["value"][0]["properties"]["workspaceId"] = "/subscriptions/foreign/workspaces/foreign"
        return value
    monkeypatch.setattr(lifecycle, "az", changed)
    with pytest.raises(ValueError, match="exact owned"):
        lab.idle()
    assert not any(action == "delete" for action, _ in lab.mutations)


def test_secure_deployment_error_never_echoes_key(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TARGET_TUNNEL_KEY", "fixture-secret-key-not-for-output-" * 2)
    monkeypatch.setattr(session.shutil, "which", lambda _: "az")
    monkeypatch.setattr(lifecycle, "guard_azure_command", lambda args: None)
    monkeypatch.setattr(lifecycle, "bicep_template", lambda name: tmp_path / f"{name}.json")
    paths = []
    def run(args, **kwargs):
        path = Path(args[args.index("--parameters") + 1][1:])
        paths.append(path)
        assert "TARGET_TUNNEL_KEY" not in kwargs["env"]
        assert "fixture-secret" not in " ".join(args)
        assert json.loads(path.read_text())["parameters"]["recreateApproved"]["value"] is True
        return SimpleNamespace(returncode=1, stderr="fixture-secret-key-not-for-output", stdout="private-output")
    monkeypatch.setattr(session.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="secure output suppressed"):
        session.deploy_network({"location": "westus3", "approvalReference": "fixture"},
            f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/"
            "providers/Microsoft.OperationalInsights/workspaces/fixture-law")
    assert all(not path.exists() for path in paths)
    assert "fixture-secret" not in capsys.readouterr().err
