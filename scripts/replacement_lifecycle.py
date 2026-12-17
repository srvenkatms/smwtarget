"""Bounded paired replacement, preserving the original VMs, disks and command evidence."""
import argparse
import base64
import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.parse
import uuid

import bootstrap
import firewall_power
import lifecycle
import replacement_pair as pair
import site_power


class ParkingBlocked(RuntimeError):
    pass


def now():
    return datetime.now(timezone.utc)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def record(directory, label, value):
    path = directory / f"{now().strftime('%Y%m%dT%H%M%S%f')}-{label}.json"
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    return path


def parameters(directory, label, values):
    return record(directory, label, {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {key: {"value": value} for key, value in values.items()},
    })


def subscription_resource(kind, name, group=None):
    return (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{group or lifecycle.GROUPS[0]}"
            f"/providers/{kind}/{name}")


def source():
    result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=lifecycle.ROOT,
                            capture_output=True, text=True, timeout=15, check=True)
    return result.stdout.strip()


def compiled_templates(directory):
    names = ("replacement-pair", "replacement-access", "replacement-addresses",
             "replacement-maintenance", "session-firewall")
    sources = [*sorted((lifecycle.ROOT / "infra").glob("*.bicep")),
               lifecycle.ROOT / "config" / "environment.json",
               *(lifecycle.ROOT / "scripts" / name for name in (
                   "bootstrap.py", "vm_bootstrap.py", "site_command.py", "replacement_guest.py"))]
    source_hash = pair.fingerprint({
        str(path.relative_to(lifecycle.ROOT)): path.read_text(encoding="utf-8") for path in sources})
    return {
        name: {
            "path": str(lifecycle.bicep_template(name)),
            "sha256": pair.fingerprint(read(lifecycle.bicep_template(name))),
        } for name in names
    } if os.environ.get("TARGET_BICEP_DIRECTORY") else {
        name: {"path": str(lifecycle.bicep_template(name)), "sha256": source_hash} for name in names
    }


def machine_capacity(azure, specifications):
    if {s["vmSize"] for s in specifications} != {"Standard_D2s_v4"}:
        raise ValueError("This replacement budget/quota review covers only two Standard_D2s_v4 VMs")
    identifier = f"/subscriptions/{lifecycle.SUBSCRIPTION}/providers/Microsoft.Compute/skus"
    page = azure.get(identifier, "2021-07-01", query={"$filter": "location eq 'westus3'"})
    matches = []
    for _ in range(10):
        matches.extend(
            item for item in page["value"]
            if item["name"] == "Standard_D2s_v4" and item["resourceType"] == "virtualMachines"
            and lifecycle.sku_supports_deployment(item, "westus3"))
        if matches or not page.get("nextLink"):
            break
        url = urllib.parse.urlsplit(page["nextLink"])
        if url.scheme != "https" or url.netloc != "management.azure.com":
            raise ValueError("Unexpected SKU pagination host")
        query = dict(urllib.parse.parse_qsl(url.query))
        page = azure.get(url.path, query.pop("api-version"), query=query)
    if len(matches) != 1:
        raise ValueError("The exact existing VM size is unavailable or restricted")
    quotas = azure.invoke("vm", "list-usage", "--location", "westus3")
    required = {"cores": 4, matches[0]["family"].casefold(): 4, "virtualmachines": 2}
    for name, additional in required.items():
        found = [item for item in quotas if item["name"]["value"].casefold() == name]
        if len(found) != 1 or int(found[0]["limit"]) - int(found[0]["currentValue"]) < additional:
            raise ValueError("Replacement quota headroom not established: " + name)
    image = specifications[0]["imageReference"]
    if image != specifications[1]["imageReference"] or image["version"] == "latest":
        raise ValueError("Both replacement OS images must retain the exact preserved version")
    azure.invoke("vm", "image", "show", "--location", "westus3", "--urn",
                 ":".join(image[key] for key in ("publisher", "offer", "sku", "version")))
    return {"sku": matches[0], "usage": quotas, "additionalCores": 4}


def prepare(azure, baseline, manifest, recovery, cost_review, directory):
    directory.mkdir(parents=True, exist_ok=False)
    inspection = pair.inspect(azure, baseline)
    outputs = azure.invoke("deployment", "sub", "show", "--name", "smwtarget-phase1",
                           "--query", "properties.outputs")
    outputs = {key: value["value"] for key, value in outputs.items()}
    foundation = outputs["foundation"]
    associations = [item["properties"] for role in pair.ROLES
                    for item in inspection["originals"][role]["monitoringAssociations"]]
    rules = {item["dataCollectionRuleId"] for item in associations if "dataCollectionRuleId" in item}
    if len(rules) != 1:
        raise ValueError("A single unchanged existing host DCR is required")
    foundation = {**foundation, "hostDcrId": rules.pop(),
                  "dcrName": "dcr-target-evidence",
                  "registryName": foundation["registry"].split(".")[0]}
    evidence_rule = azure.get(subscription_resource(
        "Microsoft.Insights/dataCollectionRules", foundation["dcrName"], lifecycle.GROUPS[1]),
        "2023-03-11")
    if evidence_rule["properties"]["immutableId"] != foundation["dcrImmutableId"]:
        raise ValueError("Existing ingestion rule identity changed")
    registry = azure.get(subscription_resource(
        "Microsoft.ContainerRegistry/registries", foundation["registryName"], lifecycle.GROUPS[1]),
        "2023-07-01")
    if registry["properties"]["loginServer"] != foundation["registry"]:
        raise ValueError("Private registry identity changed")
    original_data = azure.invoke("deployment", "group", "show", "--name", "four-site-machines",
                                 "--resource-group", lifecycle.GROUPS[0],
                                 "--query", "properties.parameters.linuxCustomData.value")
    original_configs = {}
    for role in pair.ROLES:
        cloud_config = json.loads(base64.b64decode(original_data[role]).decode().split("\n", 1)[1])
        original_configs[role] = json.loads(next(
            item["content"] for item in cloud_config["write_files"]
            if item["path"] == "/opt/target/config.json"))
    if original_configs["hmi"]["runtimeImage"] != original_configs["gateway"]["runtimeImage"]:
        raise ValueError("Preserved pair runtime digests differ; explicit image migration required")
    portal = azure.get(subscription_resource(
        "Microsoft.App/containerApps", "ca-swutgt-evidence", lifecycle.GROUPS[2]), "2024-03-01")
    portal_state = portal["properties"]
    if (portal_state["provisioningState"] != "Succeeded"
            or portal_state["latestRevisionName"] != portal_state["latestReadyRevisionName"]
            or len(portal_state["template"]["containers"]) != 1):
        raise ValueError("Current released shared runtime must have a successfully ready portal revision")
    manifest = {**manifest, "runtimeImage": portal_state["template"]["containers"][0]["image"],
                "openplcImage": original_configs["hmi"]["openplcImage"]}
    hashes = {}
    for role, secret_role in (("hmi", "hmi"), ("gateway", "edge")):
        preserved = [item for item in recovery["historicalComparisons"] if item["role"] == secret_role]
        if (len(preserved) != 1
                or preserved[0]["secretUri"] != manifest[secret_role + "SecretUri"]
                or original_configs[role]["secretUri"] != preserved[0]["secretUri"]
                or not re.fullmatch(r"[a-f0-9]{64}", preserved[0]["expectedPayloadSha256"])):
            raise ValueError("Preserved version-specific private recovery fingerprint required")
        hashes[role] = preserved[0]["expectedPayloadSha256"]
    specifications = [{
        key: inspection["originals"][role][key]
        for key in ("vmSize", "imageReference", "adminUsername", "sshPublicKeys")
    } for role in pair.ROLES]
    for specification in specifications:
        specification["imageReference"] = {
            key: value for key, value in specification["imageReference"].items() if key != "exactVersion"}
    capacity = machine_capacity(azure, specifications)
    firewall = firewall_power.checked_firewall(
        azure.get(pair.NETWORK_PREFIX + "azureFirewalls/fw-site", "2023-11-01"))
    if firewall["provisioningState"] != "Succeeded" or firewall["ipConfigurations"]:
        raise ValueError("Replacement starts only with all original VMs and the firewall parked")
    cost = replacement_cost(cost_review)
    approval = "paired-replacement-" + uuid.uuid4().hex
    approval_tag = inspection["originals"]["hmi"]["tags"]["approval"]
    if inspection["originals"]["gateway"]["tags"]["approval"] != approval_tag:
        raise ValueError("Original pair ownership approval tags differ")
    plan = {
        "version": 1, "sourceSha": source(), "createdAt": now().isoformat(),
        "deadline": (now() + timedelta(minutes=90)).isoformat(), "scope": inspection["scope"],
        "approvalReference": approval, "originalApprovalReference": approval_tag,
        "runtimeImage": manifest["runtimeImage"],
        "runtimeImageBasis": "Current ready portal revision uses the shared target runtime; immutable ACR digest required.",
        "originalRuntimeImage": original_configs["hmi"]["runtimeImage"],
        "inspection": inspection, "foundation": foundation, "expectedHashes": hashes,
        "capacity": capacity, "cost": cost, "templates": compiled_templates(directory),
        "vmParameters": {
            "allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
            "replacementApproved": True, "location": "westus3", "generation": "r1",
            "approvalReference": approval, "originalApprovalReference": approval_tag,
            "machineSpecs": specifications, "linuxCustomData": {
                key: value for key, value in bootstrap.render(manifest, foundation).items()
                if key in pair.ROLES},
            "foundation": foundation,
        },
        "accessParameters": {
            "allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
            "accessApproved": True, "generation": "r1", "foundation": foundation,
            "hmiSecretResourceId": manifest["hmiSecretResourceId"],
            "edgeSecretResourceId": manifest["edgeSecretResourceId"],
        },
        "limitations": [
            "Original VMs/disks and queued local evidence are retained, not migrated or deleted.",
            "Original HMI/gateway NICs move to reserved private addresses; candidates retain service IPs.",
            "A 90-minute parking deadline is not a provider-enforced spending cap.",
            "Unresolved provider operations block overlapping power operations and require intervention.",
            "Service health is not full native telemetry, operator, security or agent demo acceptance.",
        ],
    }
    site_power.save(directory / "plan.json", plan)
    return plan


def replacement_cost(review):
    # This is a conservative incremental allowance, not a new retail quote or forecast.
    monthly = review.get("proposedMonthlyTotalUSD")
    if (review.get("tenantId") != lifecycle.TENANT
            or review.get("subscriptionId") != lifecycle.SUBSCRIPTION
            or review.get("monthlyCostCandidate", {}).get("costCoverageReviewed") is not True
            or type(monthly) not in (int, float)):
        raise ValueError("An explicit previously reviewed full monthly cost total is required")
    total = monthly + 10 + 30 + 3
    if not 0 < total < lifecycle.CONFIG["budgetAmount"]:
        raise ValueError("Incremental replacement estimate exceeds the configured monthly budget")
    return {"reviewedBaselineMonthlyUSD": monthly, "twoRetainedNewDisksMonthlyAllowanceUSD": 10,
            "twoAdditionalDefenderP2HostsMonthlyAllowanceUSD": 30,
            "ninetyMinuteRuntimeAllowanceUSD": 3, "planningTotalMonthlyUSD": total,
            "budgetMonthlyUSD": lifecycle.CONFIG["budgetAmount"],
            "estimateNotQuoteOrHardCap": True}


def observation_mode(plan):
    mode = plan.get("observationMode", "cloud")
    if mode not in ("cloud", "hmi-first") or (mode == "hmi-first" and not plan.get("fullSiteBindings")):
        raise ValueError("Observation mode must be cloud or an explicitly admitted full-site hmi-first window")
    return mode


def checked_plan(path):
    plan = read(path)
    if (plan.get("version") != 1 or plan.get("scope") != {
            "tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION}
            or plan.get("sourceSha") != source()):
        raise ValueError("Replacement requires the same committed source and exact target scope")
    duration = datetime.fromisoformat(plan["deadline"]) - datetime.fromisoformat(plan["createdAt"])
    if not timedelta(0) < duration <= timedelta(minutes=90, seconds=1):
        raise ValueError("Replacement parking deadline must not exceed the 90-minute window")
    expected_templates = compiled_templates(Path(path).parent)
    if "runtimeMigration" in plan:
        import paired_runtime_lifecycle as migration
        expected_templates[migration.ENTRY] = migration.template_binding()
    if plan["templates"] != expected_templates:
        raise ValueError("Replacement template sources/build artifacts changed")
    observation_mode(plan)
    shutdown_mode(plan)
    if plan.get("verificationOnly"):
        if (plan["verificationOnly"] is not True or plan.get("resumeOnly") is not False
                or "runtimeMigration" in plan or plan.get("fullSiteBindings")
                or shutdown_mode(plan) != "manual"
                or duration > timedelta(minutes=30, seconds=1)):
            raise ValueError("Verification requires a separate manual, non-startup window of at most 30 minutes")
    return plan


def state_path(directory):
    return directory / "state.json"


def update(directory, **values):
    existing = read(state_path(directory)) if state_path(directory).exists() else {}
    site_power.save(state_path(directory), {**existing, **values, "updatedAt": now().isoformat()})


def budget_time(plan, minimum_seconds=0):
    remaining = (datetime.fromisoformat(plan["deadline"]) - now()).total_seconds()
    if remaining < minimum_seconds:
        raise ValueError("Replacement window expired or insufficient time remains; park, do not launch another operation")


def shutdown_mode(plan):
    mode = plan.get("shutdownMode", "automatic")
    approval = plan.get("manualShutdownApprovalReference")
    if mode not in ("automatic", "manual") or (
            mode == "manual" and (
                not (plan.get("resumeOnly") is True or plan.get("verificationOnly") is True)
                or not isinstance(approval, str)
                or not approval.strip() or len(approval) > 256)) or (
            mode == "automatic" and approval is not None):
        raise ValueError("Manual shutdown requires a fresh resume window and explicit owner approval reference")
    return mode


def lease(directory, plan):
    budget_time(plan, 1200)
    if shutdown_mode(plan) == "manual":
        return
    watchdog = read(directory / "watchdog.json")
    if (watchdog.get("planSha256") != pair.fingerprint(plan)
            or watchdog.get("status") != "armed"
            or not 0 <= (now() - datetime.fromisoformat(watchdog["observedAt"])).total_seconds() <= 30):
        raise ValueError("A live independently armed matching parking watchdog is required before writes")


@contextlib.contextmanager
def lock(directory):
    with (lifecycle.ROOT / ".local" / "replacement-pair.operation.lock").open("a+b") as stream:
        if os.fstat(stream.fileno()).st_size == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                if error.errno in (11, 13, 36):
                    raise BlockingIOError("Another replacement operation holds the maintenance lock") from error
                raise
        else:
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == "nt":
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream, fcntl.LOCK_UN)


def deployment_id(level, name):
    scope = f"/subscriptions/{lifecycle.SUBSCRIPTION}"
    if level == "group":
        scope += "/resourceGroups/" + lifecycle.GROUPS[0]
    return scope + "/providers/Microsoft.Resources/deployments/" + name


def deploy_arguments(plan, directory, entry, label, values, level):
    values_path = parameters(directory, label + "-parameters", values)
    name = "swutgt-replace-" + label + "-" + uuid.uuid4().hex[:8]
    arguments = ["deployment", level]
    return name, [
        *arguments, "--name", name,
        *(["--location", "westus3"] if level == "sub"
          else ["--resource-group", lifecycle.GROUPS[0]]),
        "--template-file", plan["templates"][entry]["path"],
        "--parameters", "@" + str(values_path),
    ]


def deploy(azure, directory, plan, entry, label, values, *, level="group", allocated=False):
    if plan.get("verificationOnly"):
        if (entry != "replacement-maintenance" or level != "group"
                or values.get("operation") not in ("verify-secret", "health")):
            raise ValueError("Verification permits only existing-pair private verification and health commands")
    if allocated:
        lease(directory, plan)
    name, arguments = deploy_arguments(plan, directory, entry, label, values, level)
    identifier = deployment_id(level, name)
    existing = azure.get(identifier, "2022-09-01", missing=True)
    if existing is not None and existing["properties"]["provisioningState"] not in (
            "Succeeded", "Failed", "Canceled"):
        raise ValueError("Prior exact-scope deployment is still pending; no overwrite or preemption")
    update(directory, status="working", pendingDeployment=identifier)
    record(directory, label + "-submission", {"deploymentId": identifier, "entry": entry,
                                               "submittedAt": now().isoformat()})
    azure.invoke(*arguments[:2], "create", *arguments[2:], "--no-wait", timeout=120)
    observation_seconds = 2100
    if plan.get("verificationOnly"):
        observation_seconds = min(
            observation_seconds, max(0, (datetime.fromisoformat(plan["deadline"]) - now()).total_seconds()))
    deadline = time.monotonic() + observation_seconds
    while True:
        try:
            result = azure.get(identifier, "2022-09-01", missing=True)
        except TimeoutError:
            record(directory, label + "-observation-timeout", {
                "deploymentId": identifier, "retryingReadOnly": True,
                "observedAt": now().isoformat(),
            })
            if time.monotonic() >= deadline:
                raise RuntimeError("Deployment observation timed out; its provider operation is not assumed canceled")
            time.sleep(10)
            continue
        if result is not None:
            status = result["properties"]["provisioningState"]
            if status in ("Succeeded", "Failed", "Canceled"):
                record(directory, label + "-result", result)
                update(directory, pendingDeployment=None)
                if status != "Succeeded":
                    raise RuntimeError("Scoped replacement deployment failed: " + name)
                return result
        if time.monotonic() >= deadline:
            raise RuntimeError("Deployment observation timed out; its provider operation is not assumed canceled")
        time.sleep(10)


def admitted_changes(result, plan, entry):
    if result.get("status") != "Succeeded" or result.get("error"):
        raise ValueError("Azure what-if did not complete successfully")
    site = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
    data = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
    if entry == "replacement-addresses":
        allowed = {pair.NETWORK_PREFIX + "networkInterfaces/nic-tgt-" + role for role in pair.ROLES}
        prefixes = set()
    elif entry == "session-firewall":
        allowed = {pair.NETWORK_PREFIX + "azureFirewalls/fw-site",
                   site + "/providers/Microsoft.Resources/deployments/site-session-firewall"}
        prefixes = set()
    elif entry == "replacement-pair":
        allowed = {
            *(pair.PREFIX + name for name in pair.CANDIDATES.values()),
            *(pair.NETWORK_PREFIX + "networkInterfaces/nic-tgt-" + role + "-r1" for role in pair.ROLES),
            site + "/providers/Microsoft.Resources/deployments/replacement-machines-r1",
        }
        prefixes = {
            *(pair.PREFIX + name + "/extensions/" for name in pair.CANDIDATES.values()),
            *(pair.PREFIX + name + "/providers/Microsoft.Insights/dataCollectionRuleAssociations/"
              for name in pair.CANDIDATES.values()),
        }
    elif entry == "replacement-access":
        allowed = {data + "/providers/Microsoft.Resources/deployments/replacement-data-access-r1"}
        prefixes = {
            data + "/providers/Microsoft.ContainerRegistry/registries/" + plan["foundation"]["registryName"]
            + "/providers/Microsoft.Authorization/roleAssignments/",
            data + "/providers/Microsoft.Insights/dataCollectionRules/" + plan["foundation"]["dcrName"]
            + "/providers/Microsoft.Authorization/roleAssignments/",
            *(plan["accessParameters"][name] + "/providers/Microsoft.Authorization/roleAssignments/"
              for name in ("hmiSecretResourceId", "edgeSecretResourceId")),
        }
        for secret in ("hmiSecretResourceId", "edgeSecretResourceId"):
            pieces = plan["accessParameters"][secret].split("/")
            allowed.add("/".join(pieces[:5])
                        + "/providers/Microsoft.Resources/deployments/replacement-"
                        + ("hmi" if secret.startswith("hmi") else "edge") + "-secret-r1")
    elif entry == "paired-runtime-maintenance" and "runtimeMigration" in plan:
        allowed = {binding["id"] + "/runCommands/target-maintenance-v1"
                   for binding in plan["runtimeMigration"]["bindings"].values()}
        prefixes = set()
    elif entry == "replacement-maintenance" and plan.get("verificationOnly") is True:
        allowed = {binding["id"] + "/runCommands/target-maintenance-v1"
                   for binding in plan["recordedCandidates"].values()}
        prefixes = set()
    else:
        raise ValueError("Unknown replacement what-if entry point")
    allowed = {item.casefold() for item in allowed}
    prefixes = {item.casefold() for item in prefixes}
    changes = result.get("changes")
    if not isinstance(changes, list):
        raise ValueError("Azure what-if changes are missing")
    for change in changes:
        kind = change.get("changeType")
        if kind in ("NoChange", "Ignore"):
            continue
        identifier = change.get("resourceId", "").casefold()
        if (kind not in ("Create", "Modify", "Deploy")
                or not (identifier in allowed or any(identifier.startswith(p) for p in prefixes))):
            raise ValueError("What-if contains an unresolved, destructive or out-of-scope change: "
                             + kind + " " + identifier)
        if entry == "replacement-pair" and kind == "Modify" and "/deployments/" not in identifier:
            raise ValueError("Replacement what-if must not modify an already-existing machine or grant")
    return changes


def review_scope(azure, directory, plan, entry, label, values, level):
    _, arguments = deploy_arguments(plan, directory, entry, label + "-review", values, level)
    result = azure.invoke(*arguments[:2], "what-if", *arguments[2:],
                          "--result-format", "FullResourcePayloads",
                          "--no-pretty-print", timeout=240)
    record(directory, label + "-what-if", result)
    admitted_changes(result, plan, entry)


def review(azure, directory, plan):
    for entry, label, values, level in (
            ("replacement-addresses", "retained-addresses", addresses_parameters(plan), "group"),
            ("replacement-pair", "pair-r1", plan["vmParameters"], "sub"),
            ("session-firewall", "firewall-on", firewall_parameters(plan, True), "sub")):
        review_scope(azure, directory, plan, entry, label, values, level)
    site_power.save(directory / "what-if-admitted.json", {
        "planSha256": pair.fingerprint(plan), "observedAt": now().isoformat(),
        "infrastructureWrites": 0, "allThreeScopesAdmitted": True})


def firewall_parameters(plan, allocated):
    return {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
            "location": "westus3", "approvalReference": plan["originalApprovalReference"],
            "powerChangeApproved": True, "allocated": allocated}


def addresses_parameters(plan, restore=False):
    configurations = []
    for role in pair.ROLES:
        configuration = json.loads(json.dumps(plan["inspection"]["originals"][role]["retainedNic"]))
        if restore:
            configuration["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] = pair.SERVICE_IPS[role]
        configurations.append(configuration)
    return {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
            "addressChangeApproved": True, "originalApprovalReference": plan["originalApprovalReference"],
            "nicConfigurations": configurations}


def read_commands(azure, identifier):
    result = azure.get(identifier + "/runCommands")
    if result.get("nextLink"):
        raise ValueError("Command inventory is incomplete")
    items = result["value"]
    for index, item in enumerate(items):
        items[index] = azure.get(item["id"], query={"$expand": "instanceView"})
    return items


def commands(azure, identifier):
    items = read_commands(azure, identifier)
    pair.command_admission(items, identifier)
    return items


def command_configuration(resource):
    return pair.fingerprint({
        key: ({field: value for field, value in child.items()
               if field not in ("provisioningState", "instanceView")} if key == "properties" else child)
        for key, child in resource.items() if key not in ("etag", "systemData")})


def parked_commands(azure, binding, evidence_directory):
    items = read_commands(azure, binding["id"])
    if not items:
        return []
    if (len(items) != 1
            or items[0]["id"].casefold()
            != (binding["id"] + "/runCommands/target-maintenance-v1").casefold()
            or items[0]["properties"].get("provisioningState") != "Succeeded"):
        raise ValueError("Parked startup requires one known, closed provider resource")
    current = items[0]
    matches = []
    for path in evidence_directory.glob("*-resource.json"):
        archived = read(path)
        instance = archived.get("properties", {}).get("instanceView") or {}
        if (archived.get("id", "").casefold() == current["id"].casefold()
                and archived["properties"].get("provisioningState") == "Succeeded"
                and instance.get("executionState") == "Succeeded" and instance.get("exitCode") == 0
                and command_configuration(archived) == command_configuration(current)):
            output = json.loads(instance.get("output", ""))
            if output.get("vmId") == binding["vmId"]:
                matches.append(path.name)
    if not matches:
        raise ValueError("Parked command metadata requires an unchanged archived terminal-success witness")
    return [{"id": current["id"], "configurationSha256": command_configuration(current),
             "archivedTerminalSuccessWitnesses": matches,
             "freshExecutionVerified": False, "admittedOnlyForVmStartup": True}]


def wait_commands_terminal(azure, identifier):
    deadline = time.monotonic() + 300
    while True:
        try:
            return commands(azure, identifier)
        except pair.CommandInFlight:
            if time.monotonic() >= deadline:
                raise
            time.sleep(5)


def wait_running(azure, identifier):
    deadline = time.monotonic() + 600
    while True:
        view = azure.get(identifier + "/instanceView")
        if any(item.get("code", "").startswith("PowerState/")
               for item in view.get("statuses", [])):
            if pair.power(view) == "PowerState/running":
                return
        else:
            print(json.dumps({"status": "waiting-for-vm-power-state", "vm": identifier,
                              "observedAt": now().isoformat()}), flush=True)
        if time.monotonic() >= deadline:
            raise RuntimeError("VM startup did not reach an explicit running state within ten minutes")
        time.sleep(10)


def candidate(azure, plan, role, missing=False):
    identifier = pair.PREFIX + pair.CANDIDATES[role]
    vm = azure.get(identifier, missing=missing)
    if vm is None:
        return None
    tags = vm.get("tags", {})
    if (vm["id"].casefold() != identifier.casefold() or tags.get("managedBy") != "smwtarget"
            or tags.get("environment") != lifecycle.CONFIG["environment"]
            or tags.get("replacement") != plan["approvalReference"]
            or tags.get("replacementGeneration") != "r1"):
        raise ValueError("Candidate ownership or replacement generation changed")
    return {"id": identifier, "vmId": vm["properties"]["vmId"],
            "principalId": vm["identity"]["principalId"],
            "osDiskId": vm["properties"]["storageProfile"]["osDisk"]["managedDisk"]["id"]}


def canonical_bindings(bindings):
    return {
        role: {key: value.casefold() if key in ("id", "osDiskId") else value
               for key, value in binding.items()}
        for role, binding in bindings.items()}


def maintenance_result(resource, binding, operation, request, expected_hash, not_before):
    properties = resource.get("properties", {})
    instance = properties.get("instanceView") or {}
    if (properties.get("provisioningState") != "Succeeded"
            or instance.get("executionState") != "Succeeded"
            or type(instance.get("exitCode")) is not int or instance["exitCode"] != 0
            or datetime.fromisoformat(instance["startTime"].replace("Z", "+00:00"))
            < datetime.fromisoformat(not_before) - timedelta(seconds=5)):
        raise ValueError("Maintenance requires fresh terminal provider and guest success, never Pending/exitCode=0")
    output = json.loads(instance.get("output", ""))
    if (output.get("vmId") != binding["vmId"] or output.get("requestId") != request
            or output.get("operation") != operation or output.get("payloadSha256") != expected_hash
            or output.get("privateValueReadVerified") is not True
            or output.get("servicesHealthy") is not (operation != "verify-secret")):
        raise ValueError("Maintenance output is stale or differs from its VM/request/private-recovery binding")
    return output


def staged_binding(plan, role):
    document = base64.b64decode(plan["vmParameters"]["linuxCustomData"][role], validate=True).decode()
    files = json.loads(document.split("\n", 1)[1])["write_files"]
    sources = [item for item in files if item["path"] == "/opt/target/bootstrap.py"]
    configs = [item for item in files if item["path"] == "/opt/target/config.json"]
    if len(sources) != 1 or len(configs) != 1 or sources[0].get("encoding") != "b64":
        raise ValueError("The exact single staged bootstrap/configuration binding is required")
    config = json.loads(configs[0]["content"])
    return {key: config[key] for key in ("role", "runtimeImage", "secretUri")} | {
        "bootstrapSha256": hashlib.sha256(
            base64.b64decode(sources[0]["content"], validate=True)).hexdigest()}


def maintenance(azure, directory, plan, role, operation):
    if plan.get("verificationOnly") and operation not in ("verify-secret", "health"):
        raise ValueError("Verification must not activate or install software")
    binding = candidate(azure, plan, role)
    if plan.get("verificationOnly"):
        pair.unchanged_generation(azure.get(binding["id"]), plan["recordedCandidates"][role])
    prior = commands(azure, binding["id"])
    record(directory, role + "-command-before-reuse", prior)
    request = uuid.uuid4().hex
    before = now().isoformat()
    values = {
        "allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
        "location": "westus3", "generation": "r1", "role": role, "operation": operation,
        "requestId": request, "expectedVmId": binding["vmId"],
        "expectedPayloadSha256": plan["expectedHashes"][role],
        "replacementApprovalReference": plan["approvalReference"],
    }
    if plan.get("verificationOnly"):
        lease(directory, plan)
        review_scope(azure, directory, plan, "replacement-maintenance",
                     role + "-" + operation, values, "group")
    deploy(azure, directory, plan, "replacement-maintenance", role + "-" + operation,
           values, allocated=True)
    resource = azure.get(binding["id"] + "/runCommands/target-maintenance-v1",
                         query={"$expand": "instanceView"})
    record(directory, role + "-" + operation + "-resource", resource)
    result = maintenance_result(
        resource, binding, operation, request, plan["expectedHashes"][role], before)
    expected = staged_binding(plan, role)
    if expected["role"] != role or any(result.get(key) != value for key, value in expected.items()):
        raise ValueError("Maintenance output differs from the planned role/runtime/bootstrap")
    record(directory, role + "-" + operation + "-receipt", result)
    return result


def pair_verified(comparisons):
    if set(comparisons) != set(pair.ROLES) or any(
            item.get("privateValueReadVerified") is not True
            or item.get("operation") != "verify-secret" for item in comparisons.values()):
        raise ValueError("Both new identities must complete private recovery comparison before either activates")


def prepare_verification(azure, previous_path, directory, approval):
    import paired_runtime_lifecycle as migration
    migration.guard_pending()
    shutdown_mode({"verificationOnly": True, "shutdownMode": "manual",
                   "manualShutdownApprovalReference": approval})
    previous_path = previous_path.resolve()
    if not previous_path.is_relative_to(lifecycle.ROOT / ".local"):
        raise ValueError("Previous replacement evidence must belong to this worktree")
    previous = read(previous_path)
    if previous.get("scope") != {
            "tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION}:
        raise ValueError("Replacement scope changed")
    migration.source_review(previous, approval)
    current = {role: candidate(azure, previous, role) for role in pair.ROLES}
    if canonical_bindings(current) != canonical_bindings(previous["recordedCandidates"]):
        raise ValueError("Verification requires the exact recorded replacement generations")
    for binding in current.values():
        view = azure.get(binding["id"] + "/instanceView")
        if (pair.power(view) != "PowerState/running" or not any(
                item.get("code", "").casefold() == "provisioningstate/succeeded"
                for item in view.get("vmAgent", {}).get("statuses", []))):
            raise ValueError("Verification requires both existing VMs running with ready agents; no power writes")
        commands(azure, binding["id"])
    created = now()
    plan = {
        "version": 1, "scope": previous["scope"], "sourceSha": source(),
        "createdAt": created.isoformat(), "deadline": (created + timedelta(minutes=30)).isoformat(),
        "verificationOnly": True, "resumeOnly": False, "shutdownMode": "manual",
        "manualShutdownApprovalReference": approval,
        "approvalReference": previous["approvalReference"],
        "previousEvidenceDirectory": str(previous_path.parent),
        "previousPlanSha256": pair.fingerprint(previous),
        "recordedCandidates": current, "expectedHashes": previous["expectedHashes"],
        "vmParameters": previous["vmParameters"], "templates": compiled_templates(directory),
    }
    directory.mkdir(parents=True, exist_ok=False)
    site_power.save(directory / "plan.json", plan)
    return plan


def verify_running(azure, directory, plan, confirmation):
    if (plan.get("verificationOnly") is not True
            or confirmation != "VERIFY RUNNING REPLACEMENT PAIR " + pair.fingerprint(plan)
            or state_path(directory).exists()):
        raise ValueError("An exact fresh single-use verification plan and confirmation are required")
    lease(directory, plan)
    update(directory, status="verifying", planSha256=pair.fingerprint(plan),
           manualShutdownRequired=True, parkingVerified=False,
           softwareInstalled=False, endToEndDemoVerified=False)
    try:
        comparisons = {role: maintenance(azure, directory, plan, role, "verify-secret")
                       for role in pair.ROLES}
        pair_verified(comparisons)
        update(directory, privateComparisons=comparisons)
        health = {role: maintenance(azure, directory, plan, role, "health")
                  for role in pair.ROLES}
        update(directory, status="verification-succeeded", services=health,
               replacementVerified=True)
    except Exception as error:
        update(directory, status="verification-failed",
               operationError={"type": type(error).__name__, "message": str(error)})
        raise


def apply(azure, directory, plan, baseline, confirmation):
    if confirmation != "REPLACE HMI AND GATEWAY " + pair.fingerprint(plan):
        raise ValueError("Exact inspected plan confirmation is required")
    if state_path(directory).exists():
        raise ValueError("Replacement apply is single-attempt; do not overwrite or implicitly resume evidence")
    admitted = read(directory / "what-if-admitted.json")
    if (admitted.get("planSha256") != pair.fingerprint(plan)
            or admitted.get("allThreeScopesAdmitted") is not True):
        raise ValueError("All three exact replacement what-if scopes must be admitted before writes")
    current = pair.inspect(azure, baseline)
    if current["originals"] != plan["inspection"]["originals"]:
        raise ValueError("Original VM/NIC bindings changed after inspection")
    lease(directory, plan)
    update(directory, status="working", planSha256=pair.fingerprint(plan))
    try:
        deploy(azure, directory, plan, "session-firewall", "firewall-on",
               firewall_parameters(plan, True), level="sub", allocated=True)
        firewall = firewall_power.checked_firewall(
            azure.get(pair.NETWORK_PREFIX + "azureFirewalls/fw-site", "2023-11-01"))
        if ([item["properties"].get("privateIPAddress") for item in firewall["ipConfigurations"]]
                != ["10.50.0.4"] or firewall["provisioningState"] != "Succeeded"):
            raise ValueError("Firewall has not returned at its unchanged routed private address")
        deploy(azure, directory, plan, "replacement-addresses", "retained-addresses",
               addresses_parameters(plan), allocated=True)
        deploy(azure, directory, plan, "replacement-pair", "pair-r1",
               plan["vmParameters"], level="sub", allocated=True)
        bindings = {role: candidate(azure, plan, role) for role in pair.ROLES}
        update(directory, candidates=bindings)
        access = {**plan["accessParameters"], "principalIds": [
            bindings[role]["principalId"] for role in pair.ROLES]}
        review_scope(azure, directory, plan, "replacement-access", "access-r1", access, "sub")
        if canonical_bindings(bindings) != canonical_bindings({
                role: candidate(azure, plan, role) for role in pair.ROLES}):
            raise ValueError("Replacement identities changed during permission preview")
        deploy(azure, directory, plan, "replacement-access", "access-r1", access,
               level="sub", allocated=True)
        comparisons = {role: maintenance(azure, directory, plan, role, "verify-secret")
                       for role in pair.ROLES}
        pair_verified(comparisons)
        update(directory, privateComparisons=comparisons)
        health = {role: maintenance(azure, directory, plan, role, "activate")
                  for role in pair.ROLES}
        update(directory, services=health, replacementVerified=True,
               endToEndDemoVerified=False)
        site_power.save(lifecycle.ROOT / ".local" / "replacement-active.json", {
            "version": 1, "planPath": str(directory / "plan.json"),
            "planSha256": pair.fingerprint(plan), "activePair": bindings,
            "retainedOriginals": plan["inspection"]["originals"],
            "legacyFourVmLifecycleBlocked": True,
            "nativeDemoAcceptanceVerified": False,
        })
    except Exception as error:
        update(directory, operationError={"type": type(error).__name__, "message": str(error)})
        raise
    finally:
        park(azure, directory, plan)


def compatible_demo_sources(previous):
    if not re.fullmatch(r"[a-f0-9]{40}", previous.get("sourceSha", "")):
        raise ValueError("Historical committed source is required for generation adoption")
    result = subprocess.run(
        ["git", "diff", "--name-only", previous["sourceSha"], "HEAD", "--", "infra", "config",
         "scripts/bootstrap.py", "scripts/vm_bootstrap.py", "scripts/site_command.py",
         "scripts/replacement_guest.py"], cwd=lifecycle.ROOT, capture_output=True,
        text=True, timeout=15, check=True)
    changed = set(result.stdout.splitlines())
    # These inputs are not consumed by any replacement/startup template.
    non_site_inputs = {
        "config/agentic-demo-runtime.example.json", "config/exposure-assessor-agent.json",
        "config/operator-coach-agent.json", "config/response-coordinator-agent.json",
        "config/demo-configuration-editors.json", "config/demo-cyber-reviewers.json",
        "config/monitoring-agent.json", "config/cyber-impact-agent.json",
        "config/monitoring-worker.example.json", "config/plant-assessment-agent.json",
        "config/workspace-query-access.json",
        "infra/cyber-impact-agent.bicep",
        "infra/detections/firewall-ot-denials.kql", "infra/detections/hmi-login-failures.kql",
        "infra/detections/linux-login-failures.kql", "infra/detections/operator-login-failures.kql",
        "infra/entra/evidence-permissions.bicep",
        "infra/entra/target-role-groups.bicep", "infra/entra/target-role-group-owners.bicep",
        "infra/target-role-groups.bicep", "infra/evidence-app.bicep",
        "infra/evidence-portal.bicep", "infra/evidence-native-security-egress.bicep",
        "infra/native-security-read-access.bicep", "infra/native-security-role.bicep",
        "infra/evidence-environment.bicep", "infra/evidence-email-egress.bicep",
        "infra/evidence-foundry-egress.bicep", "infra/monitoring-agent-update.bicep",
        "infra/monitoring-invocation-access.bicep",
        "infra/procedure-library-access.bicep", "infra/procedure-library-role.bicep",
        "infra/evidence-permissions.bicep", "infra/evidence-read-access.bicep",
        "infra/evidence-rollout.bicep", "infra/monitoring-foundation.bicep",
        "infra/monitoring-knowledge-read.bicep", "infra/monitoring-knowledge-role.bicep",
        "infra/monitoring-services.bicep", "infra/monitoring-store.bicep",
        "infra/monitoring-model-deployment.bicep", "infra/monitoring-model-update.bicep",
        "infra/security-configuration.bicep", "infra/security-detections.bicep",
        "infra/utility-configuration-store.bicep", "infra/utility-configuration.bicep",
        "infra/workspace-query-access.bicep", "infra/workspace.bicep",
    }
    if changed - non_site_inputs:
        raise ValueError("Replacement/firewall/bootstrap changes require a separate upgrade review")
    return {"fromSourceSha": previous["sourceSha"], "toSourceSha": source(),
            "nonSiteInputChanges": sorted(changed)}


def additional_commands_closed(azure, binding):
    listing = azure.get(binding["id"] + "/runCommands")
    if listing.get("nextLink") or not isinstance(listing.get("value"), list):
        raise ValueError("Additional VM command inventory is incomplete")
    for item in listing["value"]:
        if (not item.get("id", "").casefold().startswith(
                (binding["id"] + "/runCommands/").casefold())
                or item.get("properties", {}).get("provisioningState")
                not in ("Succeeded", "Failed", "Canceled")):
            raise pair.CommandInFlight(
                "An additional VM has an unresolved provider command: " + binding["id"])
    return [{"id": item["id"], "provisioningState": item["properties"]["provisioningState"]}
            for item in listing["value"]]


def wait_additional_commands_terminal(azure, binding):
    deadline = time.monotonic() + 300
    while True:
        try:
            return additional_commands_closed(azure, binding)
        except pair.CommandInFlight:
            if time.monotonic() >= deadline:
                raise
            print(json.dumps({"status": "waiting-for-additional-vm-provider",
                              "vm": binding["id"], "observedAt": now().isoformat()}), flush=True)
            time.sleep(5)


def active_plan_ancestor(active, path):
    for _ in range(16):
        path = path.resolve()
        if not path.is_relative_to(lifecycle.ROOT / ".local"):
            raise ValueError("Replacement lineage must remain inside this worktree")
        previous = read(path)
        digest = pair.fingerprint(previous)
        state = read(state_path(path.parent))
        if (state.get("status") != "parked" or state.get("pendingDeployment")
                or state.get("replacementVerified") is not True
                or state.get("planSha256") != digest):
            raise ValueError("Replacement lineage requires verified, fully parked runs")
        if digest == active.get("planSha256"):
            if path != Path(active["planPath"]).resolve():
                raise ValueError("Replacement lineage does not match the active evidence path")
            return
        if previous.get("resumeOnly") is not True:
            raise ValueError("Replacement lineage does not reach the active generation")
        parent = (Path(previous["previousEvidenceDirectory"]) / "plan.json").resolve()
        if (not parent.is_relative_to(lifecycle.ROOT / ".local")
                or pair.fingerprint(read(parent)) != previous.get("previousPlanSha256")):
            raise ValueError("Replacement lineage predecessor changed")
        path = parent
    raise ValueError("Replacement lineage exceeds the bounded review limit")


def prepare_window(azure, previous_path, directory, *, retry_incomplete=False, full_site=False,
                   hmi_first=False, upgrade_review=None, save_plan=True,
                   manual_shutdown_approval=None):
    import paired_runtime_lifecycle as migration
    migration.guard_pending()
    if manual_shutdown_approval is not None:
        shutdown_mode({"resumeOnly": True, "shutdownMode": "manual",
                       "manualShutdownApprovalReference": manual_shutdown_approval})
    if hmi_first and not full_site:
        raise ValueError("HMI-first requires an explicitly requested full-site window")
    previous_path = previous_path.resolve()
    if not previous_path.is_relative_to(lifecycle.ROOT / ".local"):
        raise ValueError("Previous replacement evidence must belong to this worktree")
    previous = read(previous_path)
    templates = compiled_templates(directory)
    if previous.get("scope") != {
            "tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION}:
        raise ValueError("Replacement scope changed")
    compatibility = None
    if previous["templates"] != templates:
        if not full_site:
            raise ValueError("Replacement bootstrap/templates changed; an explicit upgrade review is required")
        compatibility = (migration.source_review(previous, upgrade_review) if upgrade_review is not None
                         else compatible_demo_sources(previous))
    old_state = read(state_path(previous_path.parent))
    if (old_state.get("status") != "parked" or old_state.get("pendingDeployment")
            or set(old_state.get("candidates", {})) != set(pair.ROLES)):
        raise ValueError("Both unchanged replacement generations and completed parking are required")
    if old_state.get("replacementVerified") is not True and not retry_incomplete:
        raise ValueError("A verified, successfully parked replacement pair is required")
    if retry_incomplete:
        access_results = list(previous_path.parent.glob("*-access-r1-result.json"))
        if len(access_results) != 1 or read(access_results[0])["properties"]["provisioningState"] != "Succeeded":
            raise ValueError("An incomplete-run retry requires a successfully completed exact-identity access deployment")
    current = {role: candidate(azure, previous, role) for role in pair.ROLES}
    if canonical_bindings(current) != canonical_bindings(old_state["candidates"]):
        raise ValueError("Previously verified replacement identities changed")
    if full_site:
        active = read(lifecycle.replacement_binding_path())
        active_plan_ancestor(active, previous_path)
        if (canonical_bindings(active["activePair"]) != canonical_bindings(current)
                or canonical_bindings(active["retainedOriginals"])
                != canonical_bindings(previous["inspection"]["originals"])):
            raise ValueError("Full-site adoption requires the current verified replacement binding")
    for binding in [*current.values(), *previous["inspection"]["originals"].values()]:
        pair.original_binding(azure.get(binding["id"]),
                              azure.get(binding["id"] + "/instanceView"), binding)
    startup_commands = {role: parked_commands(azure, binding, previous_path.parent)
                        for role, binding in current.items()}
    additional = ({role: previous["inspection"]["originals"][role]
                   for role in ("plant", "operator")} if full_site else {})
    additional_commands = {role: additional_commands_closed(azure, binding)
                           for role, binding in additional.items()}
    if full_site:
        listing = azure.get(pair.PREFIX.rstrip("/"))
        expected = {b["id"].casefold() for b in
                    [*current.values(), *previous["inspection"]["originals"].values()]}
        if (listing.get("nextLink")
                or {item["id"].casefold() for item in listing["value"]} != expected):
            raise ValueError("Full-site startup requires exactly the six retained/current VM resources")
    total = previous["cost"]["planningTotalMonthlyUSD"] + 3
    if total >= lifecycle.CONFIG["budgetAmount"]:
        raise ValueError("Repeated-window planning allowance exhausted; fresh billing/cost review required")
    directory.mkdir(parents=True, exist_ok=False)
    plan = {**previous, "sourceSha": source(), "createdAt": now().isoformat(),
            "deadline": (now() + timedelta(minutes=90)).isoformat(),
            "resumeOnly": True, "recordedCandidates": current, "templates": templates,
            "previousEvidenceDirectory": str(previous_path.parent),
            "parkedStartupCommandWitnesses": startup_commands,
            "observationMode": "hmi-first" if hmi_first else "cloud",
            "retryIncomplete": retry_incomplete,
            "previousPlanSha256": pair.fingerprint(previous),
            "cost": {**previous["cost"], "planningTotalMonthlyUSD": total}}
    plan.pop("runtimeMigration", None)
    plan.pop("maintenanceOnly", None)
    plan.pop("shutdownMode", None)
    plan.pop("manualShutdownApprovalReference", None)
    if manual_shutdown_approval is not None:
        plan.update(shutdownMode="manual", manualShutdownApprovalReference=manual_shutdown_approval)
    if full_site:
        plan.update(fullSiteBindings=additional, additionalProviderCommands=additional_commands,
                    templateCompatibility=compatibility, humanControlOnly=True,
                    perception=False, casePersistence=False)
    if save_plan:
        site_power.save(directory / "plan.json", plan)
    return plan


def resume(azure, directory, plan, confirmation, *, acceptance=None):
    import paired_runtime_lifecycle as migration
    migration.guard_pending()
    migrating = "runtimeMigration" in plan
    if migrating:
        migration.validate_window(plan)
        review_receipt = read(directory / "what-if-admitted.json")
        if (review_receipt.get("planSha256") != pair.fingerprint(plan)
                or review_receipt.get("coordinatedRuntimeScopesAdmitted") is not True):
            raise ValueError("Both migration command scopes and firewall require prior what-if review")
    observation_mode(plan)
    if (plan.get("resumeOnly") is not True
            or confirmation != ("MIGRATE REPLACEMENT PAIR " if migrating
                                else "RESUME REPLACEMENT PAIR ") + pair.fingerprint(plan)
            or state_path(directory).exists()):
        raise ValueError("A fresh, single-use replacement window and exact confirmation are required")
    if plan.get("fullSiteBindings") and acceptance is None and not migrating:
        raise ValueError("Full-site startup requires a bounded read-only acceptance observer")
    bindings = {role: candidate(azure, plan, role) for role in pair.ROLES}
    if canonical_bindings(bindings) != canonical_bindings(plan["recordedCandidates"]):
        raise ValueError("Replacement generations changed before resume")
    for binding in [*bindings.values(), *plan["inspection"]["originals"].values()]:
        pair.original_binding(azure.get(binding["id"]),
                              azure.get(binding["id"] + "/instanceView"), binding)
    lease(directory, plan)
    update(directory, status="working", candidates=bindings, planSha256=pair.fingerprint(plan))
    try:
        review_scope(azure, directory, plan, "session-firewall", "firewall-on",
                     firewall_parameters(plan, True), "sub")
        deploy(azure, directory, plan, "session-firewall", "firewall-on",
               firewall_parameters(plan, True), level="sub", allocated=True)
        firewall = firewall_power.checked_firewall(
            azure.get(pair.NETWORK_PREFIX + "azureFirewalls/fw-site", "2023-11-01"))
        if [item["properties"].get("privateIPAddress") for item in firewall["ipConfigurations"]] != ["10.50.0.4"]:
            raise ValueError("Firewall did not return at its unchanged routed private address")
        for binding in bindings.values():
            parked_commands(azure, binding, Path(plan["previousEvidenceDirectory"]))
            azure.invoke("vm", "start", "--ids", binding["id"], "--no-wait")
        for binding in bindings.values():
            wait_running(azure, binding["id"])
            wait_commands_terminal(azure, binding["id"])
        comparisons = {role: maintenance(azure, directory, plan, role, "verify-secret") for role in pair.ROLES}
        pair_verified(comparisons)
        operation = "activate" if plan.get("retryIncomplete") else "health"
        health = {role: maintenance(azure, directory, plan, role, operation) for role in pair.ROLES}
        update(directory, privateComparisons=comparisons, services=health,
               replacementVerified=True, endToEndDemoVerified=False)
        if migrating:
            migration.execute(azure, directory, plan)
        elif plan.get("fullSiteBindings"):
            for binding in plan["fullSiteBindings"].values():
                lease(directory, plan)
                pair.original_binding(azure.get(binding["id"]),
                                      azure.get(binding["id"] + "/instanceView"), binding)
                additional_commands_closed(azure, binding)
                azure.invoke("vm", "start", "--ids", binding["id"], "--no-wait")
            for binding in plan["fullSiteBindings"].values():
                wait_running(azure, binding["id"])
                wait_additional_commands_terminal(azure, binding)
            update(directory, status="observing-demo", activeSiteRunningAt=now().isoformat())
            result = acceptance(azure, directory, plan)
            if not isinstance(result, dict):
                raise ValueError("The demo observer must return explicit evidence, not an acceptance signal")
            record(directory, "demo-observation", result)
            update(directory, demoObservation=result)
        if not migrating:
            site_power.save(lifecycle.ROOT / ".local" / "replacement-active.json", {
                "version": 1, "planPath": str(directory / "plan.json"),
                "planSha256": pair.fingerprint(plan), "activePair": bindings,
                "retainedOriginals": plan["inspection"]["originals"],
                "legacyFourVmLifecycleBlocked": True, "nativeDemoAcceptanceVerified": False,
            })
    except Exception as error:
        update(directory, operationError={"type": type(error).__name__, "message": str(error)})
        raise
    finally:
        if shutdown_mode(plan) == "manual":
            update(directory, status="awaiting-manual-shutdown",
                   manualShutdownRequired=True, parkingVerified=False)
        else:
            park(azure, directory, plan)
            if migrating and migration.pending_path().exists():
                pending = read(migration.pending_path())
                if pending.get("status") == "pending" and pending.get("windowPlanSha256") == pair.fingerprint(plan):
                    migration.finish_parked(azure, directory, plan)


def park(azure, directory, plan):
    pending = read(state_path(directory)).get("pendingDeployment") if state_path(directory).exists() else None
    if pending:
        result = azure.get(pending, "2022-09-01", missing=True)
        if result is None or result["properties"]["provisioningState"] not in ("Succeeded", "Failed", "Canceled"):
            update(directory, status="parking-blocked", parkingError="Provider deployment remains in flight")
            raise ParkingBlocked("Parking will not preempt an in-flight or unobserved provider operation")
    manual = shutdown_mode(plan) == "manual"
    if manual:
        update(directory, status="awaiting-manual-shutdown",
               manualShutdownRequired=True, parkingVerified=False)
        bindings = {binding["id"]: binding for binding in [
            *plan["recordedCandidates"].values(), *plan["inspection"]["originals"].values()]}
        for binding in bindings.values():
            pair.unchanged_generation(azure.get(binding["id"]), binding)
            if pair.power(azure.get(binding["id"] + "/instanceView")) != "PowerState/deallocated":
                raise ParkingBlocked("Owner must deallocate all six VMs; manual mode performs no VM power writes")
    update(directory, status="parking")
    for binding in plan.get("fullSiteBindings", {}).values():
        pair.unchanged_generation(azure.get(binding["id"]), binding)
        if pair.power(azure.get(binding["id"] + "/instanceView")) == "PowerState/deallocated":
            continue
        if manual:
            update(directory, status="awaiting-manual-shutdown")
            raise ParkingBlocked("VM restarted during manual shutdown verification; no VM power writes")
        try:
            additional_commands_closed(azure, binding)
        except pair.CommandInFlight as error:
            update(directory, status="parking-blocked", parkingError=str(error))
            raise ParkingBlocked(str(error)) from error
        azure.invoke("vm", "deallocate", "--ids", binding["id"], "--no-wait")
        deadline = time.monotonic() + 600
        while pair.power(azure.get(binding["id"] + "/instanceView")) != "PowerState/deallocated":
            if time.monotonic() >= deadline:
                raise ParkingBlocked("Additional VM parking incomplete; preserve firewall for recovery")
            time.sleep(10)
    for role in pair.ROLES:
        binding = candidate(azure, plan, role, missing=True)
        if binding is None:
            continue
        if pair.power(azure.get(binding["id"] + "/instanceView")) == "PowerState/deallocated":
            continue
        if manual:
            update(directory, status="awaiting-manual-shutdown")
            raise ParkingBlocked("VM restarted during manual shutdown verification; no VM power writes")
        try:
            commands(azure, binding["id"])
        except pair.CommandInFlight as error:
            update(directory, status="parking-blocked", parkingError=str(error))
            raise ParkingBlocked(str(error)) from error
        azure.invoke("vm", "deallocate", "--ids", binding["id"], "--no-wait")
        deadline = time.monotonic() + 600
        while pair.power(azure.get(binding["id"] + "/instanceView")) != "PowerState/deallocated":
            if time.monotonic() >= deadline:
                raise RuntimeError("Candidate parking is incomplete; firewall is not deallocated")
            time.sleep(10)
    for binding in plan["inspection"]["originals"].values():
        pair.original_binding(azure.get(binding["id"]),
                              azure.get(binding["id"] + "/instanceView"), binding)
    firewall = firewall_power.checked_firewall(
        azure.get(pair.NETWORK_PREFIX + "azureFirewalls/fw-site", "2023-11-01"))
    if firewall["ipConfigurations"]:
        deploy(azure, directory, plan, "session-firewall", "firewall-off",
               firewall_parameters(plan, False), level="sub")
    final = firewall_power.checked_firewall(
        azure.get(pair.NETWORK_PREFIX + "azureFirewalls/fw-site", "2023-11-01"))
    if final["provisioningState"] != "Succeeded" or final["ipConfigurations"]:
        raise RuntimeError("Firewall parking has not been verified")
    update(directory, status="parked", parkedAt=now().isoformat(), pendingDeployment=None)
    if manual:
        update(directory, manualShutdownRequired=False, parkingVerified=True)


def watch(azure, directory, plan):
    if shutdown_mode(plan) == "manual":
        raise ValueError("Automatic VM parking is disabled by the reviewed manual-shutdown plan")
    while True:
        expired = now() >= datetime.fromisoformat(plan["deadline"])
        site_power.save(directory / "watchdog.json", {
            "status": "parking-due" if expired else "armed", "pid": os.getpid(),
            "planSha256": pair.fingerprint(plan), "observedAt": now().isoformat()})
        state = read(state_path(directory)) if state_path(directory).exists() else {}
        if expired or state.get("status") == "parked":
            try:
                with lock(directory):
                    park(azure, directory, plan)
                site_power.save(directory / "watchdog.json", {
                    "status": "parked", "planSha256": pair.fingerprint(plan),
                    "observedAt": now().isoformat()})
                return
            except BlockingIOError:
                pass
            except (ParkingBlocked, pair.CommandInFlight) as error:
                observed = now()
                retry_until = datetime.fromisoformat(plan["deadline"]) + timedelta(minutes=30)
                failed = observed > retry_until
                report = {
                    "status": "parking-failed" if failed else "parking-blocked",
                    "planSha256": pair.fingerprint(plan), "observedAt": observed.isoformat(),
                    "retryUntil": retry_until.isoformat(), "message": str(error),
                }
                update(directory, status="parking-blocked", parkingError=str(error))
                site_power.save(directory / "watchdog.json", report)
                record(directory, "watchdog-parking-failed" if failed else "watchdog-waiting-provider", report)
                if failed:
                    raise ParkingBlocked(
                        "Parking still blocked after 30-minute provider observation; intervention required") from error
                time.sleep(25)
        time.sleep(5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=(
        "prepare", "prepare-window", "prepare-verification", "verify",
        "review", "apply", "resume", "park", "watch"))
    parser.add_argument("--cli-python", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--recovery", type=Path)
    parser.add_argument("--cost-review", type=Path)
    parser.add_argument("--confirm")
    parser.add_argument("--from-plan", type=Path)
    parser.add_argument("--retry-incomplete", action="store_true")
    parser.add_argument("--full-site", action="store_true",
                        help="Adopt the current pair plus unchanged plant/operator for one bounded human demo")
    parser.add_argument("--hmi-first", action="store_true",
                        help="Explicit full-site local-HMI window; cloud queries are not an early-parking gate")
    parser.add_argument("--migration-image-approval", type=Path,
                        help="One-time shared-image/source/review JSON; never inherited by normal resume")
    parser.add_argument("--manual-shutdown-approval",
                        help="Owner approval reference for manual VM shutdown; software deadlines still apply")
    args = parser.parse_args()
    if args.hmi_first and (args.action != "prepare-window" or not args.full_site):
        parser.error("--hmi-first requires prepare-window --full-site")
    if args.migration_image_approval and (
            args.action != "prepare-window" or not args.full_site or args.retry_incomplete):
        parser.error("--migration-image-approval requires a verified prepare-window --full-site")
    if args.manual_shutdown_approval is not None and args.action not in ("prepare-window", "prepare-verification"):
        parser.error("--manual-shutdown-approval requires a fresh preparation")
    if args.action == "prepare-verification" and (
            args.manual_shutdown_approval is None or args.from_plan is None
            or args.full_site or args.retry_incomplete):
        parser.error("prepare-verification requires --from-plan and explicit manual shutdown approval only")
    extension_path = lifecycle.ROOT / ".local" / "replacement-cli-extensions"
    extension_path.mkdir(exist_ok=True)
    os.environ["AZURE_EXTENSION_DIR"] = str(extension_path)
    directory = args.directory.resolve()
    if not directory.is_relative_to(lifecycle.ROOT / ".local"):
        parser.exit(1, "BLOCKED: replacement evidence must remain inside this worktree's .local directory\n")
    try:
        if args.action in ("apply", "resume", "verify"):
            dirty = subprocess.run(
                ["git", "status", "--porcelain", "--untracked-files=normal", "--",
                 "infra", "scripts", "config", ".github/workflows/bicep-build.yml"],
                cwd=lifecycle.ROOT, capture_output=True, text=True, timeout=15, check=True)
            if dirty.stdout.strip():
                raise ValueError("Commit the reviewed infrastructure/runtime/controller changes before Azure writes")
        azure = pair.AzureRead(args.cli_python)
        if args.action == "prepare":
            result = prepare(azure, read(args.baseline), read(args.manifest), read(args.recovery),
                             read(args.cost_review), directory)
            print(json.dumps({"planPath": str(directory / "plan.json"),
                              "planSha256": pair.fingerprint(result), "azureMutationsAttempted": 0}))
        elif args.action == "prepare-verification":
            result = prepare_verification(
                azure, args.from_plan, directory, args.manual_shutdown_approval)
            print(json.dumps({"planPath": str(directory / "plan.json"),
                              "planSha256": pair.fingerprint(result), "azureMutationsAttempted": 0}))
        elif args.action == "prepare-window":
            if args.migration_image_approval:
                import paired_runtime_lifecycle as migration
                result = migration.prepare_window(
                    azure, args.from_plan, directory, read(args.migration_image_approval),
                    hmi_first=args.hmi_first, manual_shutdown_approval=args.manual_shutdown_approval)
            else:
                result = prepare_window(azure, args.from_plan, directory,
                                        retry_incomplete=args.retry_incomplete, full_site=args.full_site,
                                        hmi_first=args.hmi_first,
                                        manual_shutdown_approval=args.manual_shutdown_approval)
            print(json.dumps({"planPath": str(directory / "plan.json"),
                              "planSha256": pair.fingerprint(result), "azureMutationsAttempted": 0}))
        else:
            plan = checked_plan(directory / "plan.json")
            if bool(plan.get("verificationOnly")) != (args.action == "verify"):
                raise ValueError("Verification plans permit only verify, not startup, parking or installation")
            if args.action == "apply" and shutdown_mode(plan) == "manual":
                raise ValueError("Manual shutdown is supported only for reviewed resume windows")
            if args.action == "review":
                if "runtimeMigration" in plan:
                    import paired_runtime_lifecycle as migration
                    migration.review_window(azure, directory, plan)
                    print("Both runtime command scopes and firewall admitted; no infrastructure writes.")
                else:
                    review(azure, directory, plan)
                    print("All replacement what-if scopes admitted; no infrastructure writes.")
            elif args.action == "watch":
                watch(azure, directory, plan)
            else:
                with lock(directory):
                    if args.action == "verify":
                        verify_running(azure, directory, plan, args.confirm)
                    elif args.action == "apply":
                        apply(azure, directory, plan, read(args.baseline), args.confirm)
                    elif args.action == "resume":
                        from demo_monitor import observe, observe_hmi_first
                        observer = observe_hmi_first if observation_mode(plan) == "hmi-first" else observe
                        resume(azure, directory, plan, args.confirm,
                               acceptance=observer if plan.get("fullSiteBindings") else None)
                    else:
                        park(azure, directory, plan)
                        if "runtimeMigration" in plan:
                            import paired_runtime_lifecycle as migration
                            if migration.pending_path().exists():
                                pending = read(migration.pending_path())
                                if (pending.get("status") == "pending"
                                        and pending.get("windowPlanSha256") == pair.fingerprint(plan)):
                                    migration.finish_parked(azure, directory, plan)
                print(json.dumps(read(state_path(directory)), indent=2))
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError) as error:
        if directory.exists() and args.action != "prepare":
            record(directory, args.action + "-failure", {
                "type": type(error).__name__, "message": str(error), "observedAt": now().isoformat()})
        parser.exit(1, f"BLOCKED: {type(error).__name__}: {error}\n")


if __name__ == "__main__":
    main()
