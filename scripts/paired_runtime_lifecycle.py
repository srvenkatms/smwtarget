"""One-time coordinated maintenance inside the existing replacement parking lease."""
import base64
import copy
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import re
import subprocess
import uuid
import zlib

import hmi_vpn_access
import lifecycle
import paired_runtime as contract
import replacement_lifecycle as recovery
import replacement_pair as pair
import site_power

ENTRY = "paired-runtime-maintenance"
GUEST_MODULES = ("hmi_update_guest", "paired_runtime", "replacement_guest", "paired_runtime_guest")


def guest_bundle():
    sources = {name: (lifecycle.ROOT / "scripts" / (name + ".py")).read_text(encoding="utf-8")
               for name in GUEST_MODULES}
    encoded = json.dumps(sources, sort_keys=True).encode()
    if len(encoded) > 256000:
        raise ValueError("Guest source exceeds the reviewed bounded in-memory loader")
    return zlib.compress(encoded, level=9)


def pending_path():
    return lifecycle.ROOT / ".local" / "replacement-runtime-migration.json"


def guard_pending():
    if pending_path().exists() and recovery.read(pending_path()).get("status") == "pending":
        raise ValueError("An unresolved paired runtime migration blocks startup; parking remains available")


def template_binding():
    path = lifecycle.bicep_template(ENTRY)
    if path.suffix == ".json":
        digest = pair.fingerprint(recovery.read(path))
    else:
        digest = pair.fingerprint({
            str(item.relative_to(lifecycle.ROOT)): item.read_text(encoding="utf-8")
            for item in [path, *(lifecycle.ROOT / "scripts" / name for name in (
                "paired_runtime.py", "paired_runtime_guest.py", "hmi_update_guest.py",
                "replacement_guest.py"))]})
    return {"path": str(path), "sha256": digest}


def source_review(previous, reference):
    if not isinstance(reference, str) or not reference.strip() or len(reference) > 200:
        raise ValueError("Explicit coordinated runtime upgrade review reference required")
    result = subprocess.run(
        ["git", "diff", "--name-only", previous["sourceSha"], "HEAD", "--", "infra", "config",
         "scripts/bootstrap.py", "scripts/vm_bootstrap.py", "scripts/site_command.py",
         "scripts/replacement_guest.py"], cwd=lifecycle.ROOT,
        capture_output=True, text=True, timeout=15, check=True)
    changed = set(result.stdout.splitlines())
    if changed - {"infra/paired-runtime-maintenance.bicep", "infra/evidence-app.bicep",
                  "infra/evidence-rollout.bicep"}:
        raise ValueError("Migration does not admit unrelated infrastructure/bootstrap upgrades")
    return {"fromSourceSha": previous["sourceSha"], "toSourceSha": recovery.source(),
            "reviewReference": reference, "changedPaths": sorted(changed),
            "mode": "coordinated-shared-runtime-only"}


def staged_config(plan, role):
    data = base64.b64decode(plan["vmParameters"]["linuxCustomData"][role], validate=True).decode()
    document = json.loads(data.split("\n", 1)[1])
    configs = [item for item in document["write_files"] if item["path"] == "/opt/target/config.json"]
    if len(configs) != 1 or configs[0].get("encoding"):
        raise ValueError("An exact plain-text staged runtime configuration is required")
    return document, configs[0]


def network_snapshot(azure):
    result = {}
    for kind in ("virtualNetworks", "networkSecurityGroups", "routeTables", "networkInterfaces"):
        listing = azure.get(pair.NETWORK_PREFIX + kind, "2023-11-01")
        if listing.get("nextLink") or not isinstance(listing.get("value"), list):
            raise ValueError("Migration network inventory is incomplete")
        for item in listing["value"]:
            result[item["id"].casefold()] = hmi_vpn_access.normalized(item)
    identifier = hmi_vpn_access.POLICY_ID + "/ruleCollectionGroups"
    rules = azure.get(identifier, "2023-11-01")
    if rules.get("nextLink") or not isinstance(rules.get("value"), list):
        raise ValueError("Migration firewall policy inventory is incomplete")
    result[identifier.casefold()] = sorted(
        (hmi_vpn_access.normalized(item) for item in rules["value"]), key=lambda item: item["id"])
    return result


def verify_parked_network(azure, directory, spec):
    current = network_snapshot(azure)
    if pair.fingerprint(current) == spec["networkSha256"]:
        return {"networkSha256": spec["networkSha256"], "firewallAttachmentRemoved": False}
    before_path = directory / "network-before.json"
    if not before_path.exists():
        raise ValueError("Private network changed; original network snapshot is required for parking comparison")
    before = recovery.read(before_path)
    if pair.fingerprint(before) != spec["networkSha256"]:
        raise ValueError("Original private network snapshot does not match the migration")
    expected = copy.deepcopy(before)
    vnet_id = pair.NETWORK_PREFIX + "virtualNetworks/vnet-site"
    subnet_id = vnet_id + "/subnets/AzureFirewallSubnet"
    subnets = [item for item in expected.get(vnet_id.casefold(), {}).get("properties", {}).get("subnets", [])
               if item.get("id", "").casefold() == subnet_id.casefold()]
    attachment_id = pair.NETWORK_PREFIX + "azureFirewalls/fw-site/azureFirewallIpConfigurations/firewall"
    if len(subnets) != 1:
        raise ValueError("Exact firewall subnet is required for parking comparison")
    properties = subnets[0]["properties"]
    attachments = properties.get("ipConfigurations")
    if (not isinstance(attachments, list) or len(attachments) != 1
            or not isinstance(attachments[0], dict)
            or set(attachments[0]) != {"id"}
            or attachments[0]["id"].casefold() != attachment_id.casefold()):
        raise ValueError("Only the declared firewall attachment may disappear during parking")
    del properties["ipConfigurations"]
    if pair.fingerprint(current) != pair.fingerprint(expected):
        raise ValueError("Private network changed beyond the parked firewall attachment; do not adopt the new runtime")
    return {"networkSha256": pair.fingerprint(current), "originalNetworkSha256": spec["networkSha256"],
            "firewallAttachmentRemoved": True, "subnetId": subnet_id, "attachmentId": attachment_id}


def prepare_window(azure, previous_path, directory, approval, *, hmi_first=False,
                   manual_shutdown_approval=None):
    guard_pending()
    if (not isinstance(approval, dict) or set(approval) != {"image", "sourceSha", "approvalReference"}
            or not re.fullmatch(r"[a-f0-9]{40}", approval.get("sourceSha", ""))):
        raise ValueError("An explicit reviewed immutable image/source/approval artifact is required")
    plan = recovery.prepare_window(
        azure, previous_path, directory, full_site=True, hmi_first=hmi_first,
        upgrade_review=approval["approvalReference"], save_plan=False,
        manual_shutdown_approval=manual_shutdown_approval)
    plan.update(maintenanceOnly=True)
    plan["templates"][ENTRY] = template_binding()
    bindings = {}
    images = set()
    registry = None
    for role in pair.ROLES:
        document, item = staged_config(plan, role)
        units = [entry for entry in document["write_files"]
                 if entry["path"] == "/etc/systemd/system/target-bootstrap.service"]
        if len(units) != 1 or units[0].get("encoding"):
            raise ValueError("One exact declared bootstrap unit is required")
        config = json.loads(item["content"])
        images.add(config["runtimeImage"])
        registry = config["registry"]
        binding = recovery.staged_binding(plan, role)
        bindings[role] = {
            **plan["recordedCandidates"][role],
            "nicId": pair.NETWORK_PREFIX + "networkInterfaces/nic-tgt-" + role + "-r1",
            "privateIP": pair.SERVICE_IPS[role],
            "configSha256": hashlib.sha256(item["content"].encode()).hexdigest(),
            "bootUnitSha256": hashlib.sha256(units[0]["content"].encode()).hexdigest(),
            "bootstrapSha256": binding["bootstrapSha256"],
            "payloadSha256": plan["expectedHashes"][role]}
    if len(images) != 1:
        raise ValueError("Migration requires the existing shared image contract")
    created = contract.instant(plan["createdAt"])
    subprocess.run(["git", "merge-base", "--is-ancestor", approval["sourceSha"], "HEAD"],
                   cwd=lifecycle.ROOT, capture_output=True, timeout=15, check=True)
    changed = subprocess.run(
        ["git", "diff", "--name-only", approval["sourceSha"], "HEAD", "--", "site", "seed/context.json"],
        cwd=lifecycle.ROOT, capture_output=True, text=True, timeout=15, check=True)
    if changed.stdout.strip():
        raise ValueError("The approved image source differs from the current reviewed runtime")
    paths = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", approval["sourceSha"], "--", "site/target"],
        cwd=lifecycle.ROOT, capture_output=True, text=True, timeout=15, check=True).stdout.splitlines()
    runtime_files = {}
    for path in [*paths, "seed/context.json"]:
        if Path(path).suffix not in (".py", ".html", ".js", ".css", ".json"):
            continue
        blob = subprocess.run(["git", "show", approval["sourceSha"] + ":" + path],
                              cwd=lifecycle.ROOT, capture_output=True, timeout=15, check=True).stdout
        name = path.removeprefix("site/target/") if path.startswith("site/target/") else "candidate_context.json"
        runtime_files[name] = hashlib.sha256(blob).hexdigest()
    expires = min(created + timedelta(minutes=60),
                  contract.instant(plan["deadline"]) - timedelta(minutes=20))
    network = network_snapshot(azure)
    site_power.save(directory / "network-before.json", network)
    spec = {
        "version": 1, "scope": plan["scope"], "transactionId": uuid.uuid4().hex,
        "sourceSha": plan["sourceSha"], "imageSourceSha": approval["sourceSha"],
        "basePlanSha256": pair.fingerprint(plan), "createdAt": created.isoformat(),
        "expiresAt": expires.isoformat(), "rollbackUntil": (expires + timedelta(minutes=10)).isoformat(),
        "previousImage": images.pop(), "targetImage": approval["image"],
        "imageApprovalReference": approval["approvalReference"],
        "registryDataEndpoints": [registry.removesuffix(".azurecr.io") + ".westus3.data.azurecr.io"],
        "networkSha256": pair.fingerprint(network), "bindings": bindings,
        "runtimeFiles": runtime_files, "guestBundleSha256": hashlib.sha256(guest_bundle()).hexdigest()}
    contract.checked(spec, plan["scope"], recovery.now())
    plan["runtimeMigration"] = spec
    site_power.save(directory / "plan.json", plan)
    return plan


def validate_window(plan):
    spec = plan["runtimeMigration"]
    base = {key: value for key, value in plan.items() if key != "runtimeMigration"}
    contract.checked(spec, {"tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION},
                     recovery.now())
    if (plan.get("maintenanceOnly") is not True or plan.get("resumeOnly") is not True
            or spec["basePlanSha256"] != pair.fingerprint(base)
            or spec["sourceSha"] != recovery.source()
            or spec["guestBundleSha256"] != hashlib.sha256(guest_bundle()).hexdigest()
            or plan["templates"].get(ENTRY) != template_binding()
            or contract.instant(spec["rollbackUntil"])
            > contract.instant(plan["deadline"]) - timedelta(minutes=10)):
        raise ValueError("Migration is not the exact reviewed source-bound, separately parked window")
    if contract.instant(spec["expiresAt"]) - recovery.now() < timedelta(minutes=30):
        raise ValueError("Insufficient migration time remains; reject before any paid startup")


def command_values(plan, role, action, request, *, bundle=None):
    bundle = guest_bundle() if bundle is None else bundle
    if hashlib.sha256(bundle).hexdigest() != plan["runtimeMigration"]["guestBundleSha256"]:
        raise ValueError("Guest source bundle changed after the exact migration plan review")
    return {
        "allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
        "location": "westus3", "role": role, "operation": action, "requestId": request,
        "specBase64": base64.b64encode(json.dumps(plan["runtimeMigration"]).encode()).decode(),
        "guestBundleBase64": base64.b64encode(bundle).decode(),
        "replacementApprovalReference": plan["approvalReference"]}


def review_window(azure, directory, plan):
    validate_window(plan)
    for role in pair.ROLES:
        recovery.review_scope(azure, directory, plan, ENTRY, role + "-migration-stage",
                              command_values(plan, role, "stage", uuid.uuid4().hex), "group")
    recovery.review_scope(azure, directory, plan, "session-firewall", "firewall-on",
                          recovery.firewall_parameters(plan, True), "sub")
    site_power.save(directory / "what-if-admitted.json", {
        "planSha256": pair.fingerprint(plan), "observedAt": recovery.now().isoformat(),
        "coordinatedRuntimeScopesAdmitted": True, "infrastructureWrites": 0})


class Transport:
    def __init__(self, azure, directory, plan):
        self.azure, self.directory, self.plan = azure, directory, plan
        self.bundle = guest_bundle()
        if hashlib.sha256(self.bundle).hexdigest() != plan["runtimeMigration"]["guestBundleSha256"]:
            raise ValueError("Guest source changed before migration; no command is dispatched")

    def preflight(self, spec):
        if pair.fingerprint(network_snapshot(self.azure)) != spec["networkSha256"]:
            raise ValueError("Reviewed private network binding changed")
        for role, expected in spec["bindings"].items():
            observed = recovery.candidate(self.azure, self.plan, role)
            if any(observed[key].casefold() != expected[key].casefold() for key in observed):
                raise ValueError("Exact active generation, principal or disk changed")
            if pair.power(self.azure.get(expected["id"] + "/instanceView")) != "PowerState/running":
                raise ValueError("Migration never starts a VM; both approved generations must be running")
        recovery.lease(self.directory, self.plan)

    def run(self, spec, role, action, request):
        self.preflight(spec)
        binding = spec["bindings"][role]
        recovery.record(self.directory, role + "-migration-command-before-reuse",
                        recovery.commands(self.azure, binding["id"]))
        values = command_values(self.plan, role, action, request, bundle=self.bundle)
        current = recovery.read(recovery.state_path(self.directory))
        if current.get("pendingDeployment"):
            raise ValueError("A prior migration deployment is still pending")
        recovery.review_scope(self.azure, self.directory, self.plan, ENTRY,
                              role + "-migration-" + action, values, "group")
        # A timed-out provider deployment remains pending: never issue a competing rollback.
        before = recovery.now()
        recovery.deploy(self.azure, self.directory, self.plan, ENTRY,
                        role + "-migration-" + action, values, allocated=True)
        resource = self.azure.get(binding["id"] + "/runCommands/target-maintenance-v1",
                                  query={"$expand": "instanceView"})
        recovery.record(self.directory, role + "-migration-" + action + "-resource", resource)
        properties = resource.get("properties", {})
        view = properties.get("instanceView") or {}
        if (properties.get("provisioningState") != "Succeeded"
                or view.get("executionState") != "Succeeded"
                or type(view.get("exitCode")) is not int or view["exitCode"] != 0
                or contract.instant(view["startTime"]) < before - timedelta(seconds=5)):
            raise ValueError("Migration requires fresh provider and guest terminal success")
        return json.loads(view.get("output", ""))


def execute(azure, directory, plan):
    spec = plan["runtimeMigration"]
    guard_pending()
    transport = Transport(azure, directory, plan)
    site_power.save(pending_path(), {"status": "pending", "specSha256": pair.fingerprint(spec),
                                    "windowPlanSha256": pair.fingerprint(plan),
                                    "planPath": str(directory / "plan.json")})
    return contract.transact(spec, plan["scope"], transport,
                             lambda report: site_power.save(directory / "runtime-migration.json", report),
                             clock=recovery.now)


def finish_parked(azure, directory, plan):
    marker = recovery.read(pending_path())
    spec = plan["runtimeMigration"]
    report = recovery.read(directory / "runtime-migration.json")
    state = recovery.read(recovery.state_path(directory))
    successful = report.get("status") == "verified-awaiting-parking-and-adoption"
    rolled_back = report.get("status") == "failed" and report.get("rollbackVerified") is True
    if (marker.get("status") != "pending" or marker.get("specSha256") != pair.fingerprint(spec)
            or marker.get("windowPlanSha256") != pair.fingerprint(plan)
            or report.get("specSha256") != pair.fingerprint(spec)
            or state.get("status") != "parked" or state.get("pendingDeployment")
            or state.get("planSha256") != pair.fingerprint(plan)
            or not (successful or rolled_back)):
        raise ValueError("Migration remains unresolved; no new startup binding is accepted")
    expected_actions = ("stage", "apply", "verify") if successful else ("rollback",)
    for role in pair.ROLES:
        for action in expected_actions:
            receipts = ([item for item in report["receipts"]
                         if item["role"] == role and item["operation"] == action]
                        if successful else [report["rollback"].get(role)])
            if len(receipts) != 1 or not isinstance(receipts[0], dict):
                raise ValueError("Both exact generations require complete migration or rollback receipts")
            contract.validate_receipt(spec, role, action, receipts[0]["requestId"], receipts[0])
    for binding in [*plan["recordedCandidates"].values(), *plan["inspection"]["originals"].values()]:
        pair.original_binding(azure.get(binding["id"]), azure.get(binding["id"] + "/instanceView"), binding)
    firewall = recovery.firewall_power.checked_firewall(
        azure.get(pair.NETWORK_PREFIX + "azureFirewalls/fw-site", "2023-11-01"))
    if firewall["ipConfigurations"] or firewall["provisioningState"] != "Succeeded":
        raise ValueError("Firewall must be demonstrably unallocated before runtime adoption")
    network_proof = verify_parked_network(azure, directory, spec)
    site_power.save(directory / "network-parking-verification.json", network_proof)
    accepted = copy.deepcopy(plan)
    accepted.pop("runtimeMigration")
    accepted.pop("maintenanceOnly")
    accepted["templates"].pop(ENTRY)
    if successful:
        for role in pair.ROLES:
            document, item = staged_config(accepted, role)
            item["content"] = json.dumps({**json.loads(item["content"]),
                                         "runtimeImage": spec["targetImage"]}, sort_keys=True) + "\n"
            accepted["vmParameters"]["linuxCustomData"][role] = base64.b64encode(
                ("#cloud-config\n" + json.dumps(document)).encode()).decode()
    accepted.update(previousEvidenceDirectory=str(directory), previousPlanSha256=pair.fingerprint(plan),
                    migrationAcceptance={"specSha256": pair.fingerprint(spec), "updated": successful,
                                         "outcome": "accepted" if successful else "rolled-back",
                                         "humanControlVerified": False, "equipmentReadsVerified": False})
    destination = directory / "accepted-runtime"
    destination.mkdir(exist_ok=False)
    site_power.save(destination / "plan.json", accepted)
    for path in directory.glob("*-resource.json"):
        recovery.record(destination, path.stem, recovery.read(path))
    accepted_state = {
        **state, "planSha256": pair.fingerprint(accepted), "replacementVerified": True,
        "runtimeMigrationSpecSha256": pair.fingerprint(spec),
        "services": ({role: next(item for item in report["receipts"]
                                if item["role"] == role and item["operation"] == "verify")
                      for role in pair.ROLES} if successful else report["rollback"]),
        "privateRecoveryContinuity": {
            "sourceEvidenceDirectory": str(directory),
            "unchangedPayloadSha256": {role: spec["bindings"][role]["payloadSha256"] for role in pair.ROLES},
            "newPrivateReadPerformedDuringMigration": False}}
    accepted_state.pop("privateComparisons", None)
    site_power.save(destination / "state.json", accepted_state)
    site_power.save(lifecycle.replacement_binding_path(), {
        "version": 1, "planPath": str(destination / "plan.json"),
        "planSha256": pair.fingerprint(accepted), "activePair": plan["recordedCandidates"],
        "retainedOriginals": plan["inspection"]["originals"], "legacyFourVmLifecycleBlocked": True,
        "nativeDemoAcceptanceVerified": False})
    site_power.save(pending_path(), {**marker, "status": "accepted" if successful else "rolled-back",
                                    "acceptedPlanSha256": pair.fingerprint(accepted)})
    return accepted
