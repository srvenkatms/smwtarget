import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import lifecycle
import session_lifecycle as session
import site_power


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
    objects[session.resources()[4]["id"].casefold()]["properties"]["ipConfigurations"] = [
        {"properties": {"privateIPAddress": "10.50.0.4"}}]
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
