"""Explicitly approved private evidence hosting and owned-API access through IaC."""
import argparse
from copy import deepcopy
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import environment
import firewall_power
import evidence_preflight
import evidence_registration
import images
import lifecycle
import session_lifecycle as session
import site_power
import verify
import vpn_access
from verify_evidence_image import archive_config_id


def workspace_secret_uri(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"https://[a-z0-9][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net/"
            r"secrets/waterguard-workspace-client/[a-f0-9]{32}", value):
        raise ValueError("Exact version-pinned workspace Key Vault reference required; never a secret value")
    return value


def portal_environment(entries):
    variables = {}
    for item in entries:
        if item.get("name") in variables:
            raise ValueError("Duplicate portal environment bindings")
        if item.get("name") == "EVIDENCE_WORKSPACE_CLIENT_SECRET":
            if item != {"name": "EVIDENCE_WORKSPACE_CLIENT_SECRET", "secretRef": "workspace-client-secret"}:
                raise ValueError("Workspace credentials must remain a protected secret reference")
            variables[item["name"]] = None
        elif set(item) == {"name", "value"} and isinstance(item["value"], str):
            variables[item["name"]] = item["value"]
        else:
            raise ValueError("Unknown portal environment or credential binding")
    if "EVIDENCE_WORKSPACE_CLIENT_SECRET" in variables:
        if variables.get("EVIDENCE_WORKSPACE_SESSION") != "true":
            raise ValueError("Workspace credential reference requires explicit shared-session enablement")
        del variables["EVIDENCE_WORKSPACE_CLIENT_SECRET"]
    elif variables.get("EVIDENCE_WORKSPACE_SESSION") == "true":
        raise ValueError("Shared sessions require the protected workspace credential reference")
    return variables


def generation_rollout_features(variables):
    fields = {
        "configurationEditors": "EVIDENCE_CONFIGURATION_EDITORS",
        "monitoringContextReviews": "EVIDENCE_MONITORING_CONTEXT_REVIEWS",
        "monitoringKnowledge": "EVIDENCE_MONITORING_KNOWLEDGE",
        "nativeSecurity": "EVIDENCE_NATIVE_SECURITY",
        "procedureLibrary": "EVIDENCE_PROCEDURE_LIBRARY",
        "responseCoordinator": "EVIDENCE_RESPONSE_COORDINATOR",
        "monitoringRuntime": "EVIDENCE_MONITORING_RUNTIME",
        "monitoringFollowup": "EVIDENCE_MONITORING_FOLLOWUP",
        "syntheticData": "EVIDENCE_SYNTHETIC_DATA",
        "syntheticExecution": "EVIDENCE_SYNTHETIC_EXECUTION",
        "utilitySync": "EVIDENCE_UTILITY_SYNC",
        "cyberReviewAssignments": "EVIDENCE_CYBER_REVIEW_ASSIGNMENTS",
        "cyberImpactRuntime": "EVIDENCE_CYBER_IMPACT_RUNTIME",
    }
    flags = {"enableConfigurationPublishing": "EVIDENCE_CONFIGURATION_PUBLISHING",
             "enableWorkspaceSession": "EVIDENCE_WORKSPACE_SESSION",
             "enableMonitoringContext": "EVIDENCE_MONITORING_CONTEXT_ENABLED"}
    supported = {
        "EVIDENCE_HOSTING_MODE", "EVIDENCE_API_AUDIENCE", "EVIDENCE_SPA_CLIENT_ID",
        "EVIDENCE_WORKSPACE_ID", "EVIDENCE_PORTAL_ORIGIN", "EVIDENCE_READERS",
        "EVIDENCE_IQ_COSMOS_ENDPOINT", "EVIDENCE_IQ_CONTEXT_VERSION", "EVIDENCE_REPLACEMENT_GENERATION",
        *fields.values(), *flags.values(),
    }
    if set(variables) - supported:
        raise ValueError("Portal has environment bindings the rollout template cannot preserve")
    result = {}
    for parameter, variable in fields.items():
        if variable in variables:
            value = json.loads(variables[variable])
            if not isinstance(value, dict) or not value:
                raise ValueError("Existing portal feature must be a nonempty object to preserve")
            result[parameter] = value
    for parameter, variable in flags.items():
        if variable in variables:
            if variables[variable] != "true":
                raise ValueError("Existing portal opt-in cannot be preserved by this template")
            result[parameter] = True
    return result


def checked_evidence_readers(readers):
    if not isinstance(readers, dict) or not readers:
        raise ValueError("Explicit initial-utility evidence readers required")
    for principal, utilities in readers.items():
        if principal != "role:Target.ApproverPublisher":
            evidence_registration.identifier(principal)
        if (not isinstance(utilities, list) or not utilities
                or any(utility not in ("utility-demo-001", "utility-sync") for utility in utilities)
                or len(set(utilities)) != len(utilities)):
            raise ValueError("Evidence readers require exact distinct admitted utility scopes")
    if not any(not principal.startswith("role:") and "utility-demo-001" in utilities
               for principal, utilities in readers.items()):
        raise ValueError("Existing explicit-user evidence access must be retained")
    return readers


def publisher_evidence_properties(before):
    snapshot = generation_rollout_properties(before)
    entries = snapshot["template"]["containers"][0]["env"]
    portal_environment(entries)
    for index, entry in enumerate(entries):
        if entry["name"] == "EVIDENCE_READERS":
            readers = checked_evidence_readers(json.loads(entry["value"]))
            readers.setdefault("role:Target.ApproverPublisher", ["utility-demo-001"])
            entry["value"] = json.dumps(readers, separators=(",", ":"))
            return snapshot, {f"properties.template.containers.0.env.{index}.value"}
    raise ValueError("Existing explicit evidence reader binding required")


def utility_sync_rollout_properties(before, configured=None):
    """Two staged opt-ins: scopes for genuine human publication, then independently approved runtime."""
    snapshot = generation_rollout_properties(before)
    entries = snapshot["template"]["containers"][0]["env"]
    variables = portal_environment(entries)
    if (any(variables.get(flag) != "true" for flag in (
            "EVIDENCE_WORKSPACE_SESSION", "EVIDENCE_CONFIGURATION_PUBLISHING", "EVIDENCE_MONITORING_CONTEXT_ENABLED"))
            or "EVIDENCE_UTILITY_SYNC" in variables):
        raise ValueError("Existing shared-session publication is required; Utility-Sync cannot be reinitialized")
    role = "role:Target.ApproverPublisher"
    readers = checked_evidence_readers(json.loads(variables["EVIDENCE_READERS"]))
    editors = json.loads(variables["EVIDENCE_CONFIGURATION_EDITORS"])
    existing = editors.get(role, {}).get("utility-demo-001", [])
    if readers.get(role) not in (["utility-demo-001"], ["utility-demo-001", "utility-sync"]):
        raise ValueError("Existing approved publisher/reader role binding required")
    allowed = {"view", "edit", "approve", "publish", "approve-own", "test-generate"}
    permissions = [permission for permission in existing if permission in allowed]
    if not {"view", "edit", "approve", "publish", "test-generate"} <= set(permissions):
        raise ValueError("Existing publisher role must already hold corresponding lab configuration/generation authority")
    if editors[role].get("utility-sync") not in (None, permissions):
        raise ValueError("Existing Utility-Sync grants differ; no replacement or scope broadening")
    readers[role] = ["utility-demo-001", "utility-sync"]
    editors[role]["utility-sync"] = permissions
    changed = {"EVIDENCE_READERS": readers, "EVIDENCE_CONFIGURATION_EDITORS": editors}
    paths = set()
    for index, entry in enumerate(entries):
        if entry["name"] in changed:
            entry["value"] = json.dumps(changed[entry["name"]], separators=(",", ":"))
            paths.add(f"properties.template.containers.0.env.{index}.value")
    if configured is not None:
        from target.evidence import utc
        if not isinstance(configured, dict) or set(configured) != {"configurationVersion", "monitoring", "synthetic", "followup"}:
            raise ValueError("Exact reviewed Utility-Sync runtime bindings required")
        runtime = json.loads(variables["EVIDENCE_MONITORING_RUNTIME"])
        runtime.pop("sentinelStorageAccount", None)
        runtime.update(enabled=True, configurationVersion=1, scheduledEnabled=True, notificationsEnabled=True)
        ingestion = json.loads(variables["EVIDENCE_SYNTHETIC_DATA"])
        ingestion["configurationVersion"] = 1
        follow = configured["followup"]
        if (type(configured["configurationVersion"]) is not int or configured["configurationVersion"] != 1
                or configured["monitoring"] != runtime or configured["synthetic"] != ingestion
                or not isinstance(follow, dict)
                or set(follow) != {"enabled", "configurationVersion", "activatedAt", "dailyLimit"}
                or follow["enabled"] is not True or type(follow["configurationVersion"]) is not int
                or follow["configurationVersion"] != 1 or type(follow["dailyLimit"]) is not int
                or not 1 <= follow["dailyLimit"] <= 2):
            raise ValueError("Only fresh Utility-Sync version 1 may reuse existing model/email/ingestion resources")
        utc(follow["activatedAt"])
        entries.append({"name": "EVIDENCE_UTILITY_SYNC", "value": json.dumps(configured, separators=(",", ":"))})
        paths.update((f"properties.template.containers.0.env.{len(entries) - 1}",
                      "properties.template.containers.0.env"))
        if snapshot["template"]["scale"]["minReplicas"] == 0:
            snapshot["template"]["scale"]["minReplicas"] = 1
            paths.add("properties.template.scale.minReplicas")
    return snapshot, paths


def rollout_change_paths(change):
    def leaves(items, prefix=""):
        for item in items:
            if item.get("propertyChangeType") == "NoEffect":
                continue
            path = item["path"]
            if prefix and not path.startswith(prefix + "."):
                path = prefix + "." + path
            path = re.sub(r"\[(\d+)\]", r".\1", path)
            if item.get("children"):
                yield from leaves(item["children"], path)
            else:
                yield path

    return set(leaves(change.get("delta") or []))


def utility_sync_query_change(change, before_assignment, principal, workspace_name):
    """Admit only the added Sync row predicate on the independently read existing assignment."""
    identifier = (
        f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{workspace_name}"
        "/providers/Microsoft.Authorization/roleAssignments/")
    original = before_assignment.get("properties", {})
    after = (change.get("after") or {}).get("properties", {})
    predicate = ("@Resource[Microsoft.OperationalInsights/workspaces/tables/record:"
                 "UtilityId<$key_case_sensitive$>] StringEquals 'utility-demo-001'")
    condition = original.get("condition", "")
    if not isinstance(condition, str):
        return False
    expected = condition.replace(predicate, "(" + predicate + " OR "
                                 + predicate.replace("utility-demo-001", "utility-sync") + ")")
    def normalized(value):
        return re.sub(r"'(?:[^'\\]|\\.)*'|\s+", lambda match:
                      match[0] if match[0].startswith("'") else "", value) if isinstance(value, str) else None
    return (
        change.get("changeType") == "Modify"
        and re.fullmatch(re.escape(identifier) + r"[a-f0-9-]{36}", before_assignment.get("id", ""), re.I) is not None
        and change.get("resourceId", "").casefold() == before_assignment["id"].casefold()
        and rollout_change_paths(change) == {"properties.condition"}
        and original.get("principalId") == after.get("principalId") == principal
        and original.get("roleDefinitionId") == after.get("roleDefinitionId")
        and original.get("conditionVersion") == after.get("conditionVersion") == "2.0"
        and condition.count(predicate) == 1 and "utility-sync" not in condition
        and normalized(after.get("condition")) == normalized(expected))


def image_only_rollout_change(change):
    return (change["changeType"] == "Modify" and bool(change.get("delta"))
            and rollout_change_paths(change) == {"properties.template.containers.0.image"})


def generation_rollout_properties(before):
    props = before["properties"]
    configuration = deepcopy(props["configuration"])
    if len(props["template"]["containers"]) != 1:
        raise ValueError("Image-only rollout requires the existing single-container portal")
    secrets = configuration.get("secrets", [])
    variables = portal_environment(props["template"]["containers"][0]["env"])
    if secrets:
        if (len(secrets) != 1 or set(secrets[0]) - {"name", "identity", "keyVaultUrl"}
                or secrets[0].get("name") != "workspace-client-secret" or secrets[0].get("identity") != "system"
                or variables.get("EVIDENCE_WORKSPACE_SESSION") != "true"):
            raise ValueError("Only the reviewed workspace Key Vault reference may be preserved; no credential values")
        workspace_secret_uri(secrets[0].get("keyVaultUrl"))
    elif variables.get("EVIDENCE_WORKSPACE_SESSION") == "true":
        raise ValueError("Shared-session secret reference is missing")
    if configuration.get("ingress"):
        configuration["ingress"].pop("fqdn", None)
    return {"environmentId": props["environmentId"], "workloadProfileName": props["workloadProfileName"],
            "configuration": configuration, "template": deepcopy(props["template"])}


def workspace_session_properties(before, secret_uri):
    snapshot = generation_rollout_properties(before)
    entries = snapshot["template"]["containers"][0]["env"]
    if any(item["name"].startswith("EVIDENCE_WORKSPACE_") and item["name"] != "EVIDENCE_WORKSPACE_ID"
           for item in entries):
        raise ValueError("Workspace activation is not replayed; inspect and preserve the existing configuration")
    if not any(item["name"] == "EVIDENCE_IQ_COSMOS_ENDPOINT" and item["value"] for item in entries):
        raise ValueError("Existing private Cosmos binding and separately approved session foundation required")
    snapshot["configuration"]["secrets"] = [{
        "name": "workspace-client-secret", "identity": "system", "keyVaultUrl": workspace_secret_uri(secret_uri)}]
    index = len(entries)
    entries.extend([{"name": "EVIDENCE_WORKSPACE_SESSION", "value": "true"},
                    {"name": "EVIDENCE_WORKSPACE_CLIENT_SECRET", "secretRef": "workspace-client-secret"}])
    paths = {"properties.configuration.secrets", "properties.configuration.secrets.0",
             *(f"properties.configuration.secrets.0.{field}" for field in ("name", "identity", "keyVaultUrl"))}
    for position in (index, index + 1):
        paths.update({f"properties.template.containers.0.env.{position}",
                      *(f"properties.template.containers.0.env.{position}.{field}" for field in ("name", "value", "secretRef"))})
    return snapshot, paths


def sentinel_monitoring_properties(before, settings, *, enabled):
    if type(enabled) is not bool:
        raise ValueError("Explicit Sentinel Monitoring activation state required")
    snapshot = generation_rollout_properties(before)
    entries = snapshot["template"]["containers"][0]["env"]
    matches = [index for index, item in enumerate(entries) if item["name"] == "EVIDENCE_MONITORING_RUNTIME"]
    if len(matches) != 1 or before["identity"]["principalId"] != settings["evidencePrincipalId"]:
        raise ValueError("One existing runtime and the exact foundation-granted Monitoring identity required")
    index = matches[0]
    current = json.loads(entries[index]["value"])
    if not current.get("agentVersion"):
        raise ValueError("An existing immutable Monitoring agent pin is required")
    configured = {**current, "enabled": enabled, "scheduledEnabled": False,
                  "configurationVersion": settings["workerSettings"]["worker"]["configurationVersion"],
                  "sentinelStorageAccount": settings["storageAccount"]}
    entries[index]["value"] = json.dumps(configured, separators=(",", ":"), allow_nan=False)
    if enabled:
        snapshot["template"]["scale"]["minReplicas"] = 1
    return snapshot, {
        f"properties.template.containers.0.env.{index}.value",
        *(["properties.template.scale.minReplicas"] if enabled else []),
    }


def monitoring_agent_properties(before, receipt):
    import hashlib

    manifest = json.loads((lifecycle.ROOT / "config" / "monitoring-agent.json").read_text(encoding="utf-8"))
    digest = hashlib.sha256(json.dumps(
        manifest["definition"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if (not isinstance(receipt, dict) or receipt.get("name") != manifest["name"]
            or receipt.get("definitionSha256") != digest
            or not isinstance(receipt.get("version"), str)
            or not re.fullmatch(r"[1-9][0-9]{0,8}", receipt["version"])
            or manifest.get("citationEncoding") != "observation-index-v1"):
        raise ValueError("The exact reconciled Monitoring definition and immutable version receipt are required")
    snapshot = generation_rollout_properties(before)
    entries = snapshot["template"]["containers"][0]["env"]
    matches = [index for index, item in enumerate(entries) if item["name"] == "EVIDENCE_MONITORING_RUNTIME"]
    if len(matches) != 1:
        raise ValueError("One existing Monitoring runtime is required")
    index = matches[0]
    current = json.loads(entries[index]["value"])
    if not isinstance(current, dict) or not current.get("agentVersion"):
        raise ValueError("An existing pinned Monitoring runtime is required")
    configured = {**current, "agentVersion": receipt["version"], "citationEncoding": manifest["citationEncoding"]}
    entries[index]["value"] = json.dumps(configured, separators=(",", ":"), allow_nan=False)
    return snapshot, {f"properties.template.containers.0.env.{index}.value"}


def synthetic_rollout_properties(before, configured):
    from target.synthetic_data import PrivateSyntheticUploader
    PrivateSyntheticUploader(configured, None)
    snapshot = generation_rollout_properties(before)
    entries = snapshot["template"]["containers"][0]["env"]
    if any(item["name"] == "EVIDENCE_SYNTHETIC_DATA" for item in entries):
        raise ValueError("Synthetic activation is not replayed; inspect the existing configuration")
    index = next(i for i, item in enumerate(entries) if item["name"] == "EVIDENCE_CONFIGURATION_EDITORS")
    grants = json.loads(entries[index]["value"])
    permissions = grants["role:Target.ApproverPublisher"]["utility-demo-001"]
    if "view" not in permissions or "test-generate" in permissions:
        raise ValueError("One existing lab ApproverPublisher binding without generation authority is required")
    permissions.append("test-generate")
    entries[index]["value"] = json.dumps(grants, separators=(",", ":"), allow_nan=False)
    added = len(entries)
    entries.append({"name": "EVIDENCE_SYNTHETIC_DATA", "value": json.dumps(configured, separators=(",", ":"))})
    return snapshot, {f"properties.template.containers.0.env.{index}.value",
                      f"properties.template.containers.0.env.{added}",
                      f"properties.template.containers.0.env.{added}.name",
                      f"properties.template.containers.0.env.{added}.value"}


def synthetic_ingestion_change(change, principal):
    prefix = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
              "/providers/Microsoft.Insights/dataCollectionRules/dcr-target-evidence"
              "/providers/Microsoft.Authorization/roleAssignments/").casefold()
    after = change.get("after")
    if not isinstance(after, dict) or not isinstance(after.get("properties"), dict):
        return False
    properties = after["properties"]
    # What-if can omit principalType; the principal ID is bound to the existing system identity.
    return (change.get("changeType") == "Create"
            and re.fullmatch(re.escape(prefix) + r"[a-f0-9-]{36}", change.get("resourceId", "").casefold()) is not None
            and properties.get("principalId") == principal
            and properties.get("principalType") in (None, "ServicePrincipal")
            and properties.get("roleDefinitionId", "").casefold() == (
                f"/subscriptions/{lifecycle.SUBSCRIPTION}/providers/Microsoft.Authorization/"
                "roleDefinitions/3913510d-42f4-4e42-8a64-420c390055eb").casefold())


def rollout_current_generation(azure, directory, publication, *, sentinel_settings=None, enable_sentinel=False,
                               monitoring_agent=None, synthetic_settings=None, workspace_session_secret_uri=None,
                               enable_publisher_evidence=False, enable_utility_sync_scopes=False, utility_sync_settings=None):
    """Preserve existing bindings; each activation requires its own independently approved rollout."""
    import replacement_lifecycle as recovery
    import replacement_pair as pair
    if sum(value is not None for value in (
            sentinel_settings, monitoring_agent, synthetic_settings, workspace_session_secret_uri,
            True if enable_publisher_evidence else None,
            True if enable_utility_sync_scopes or utility_sync_settings is not None else None)) > 1:
        raise ValueError("Evidence access, agent protocol, Sentinel, synthetic and workspace activation require separate reviewed rollouts")
    active = session.read(lifecycle.replacement_binding_path())
    plan_path = session.safe_path(active["planPath"])
    if not plan_path.is_relative_to(lifecycle.ROOT / ".local"):
        raise ValueError("Current generation evidence must belong to this worktree")
    plan = session.read(plan_path)
    state = session.read(plan_path.parent / "state.json")
    if (active.get("planSha256") != pair.fingerprint(plan)
            or state.get("replacementVerified") is not True or state.get("status") != "parked"
            or recovery.canonical_bindings(active["activePair"])
            != recovery.canonical_bindings(state["candidates"])):
        raise ValueError("An unchanged, verified and parked replacement generation is required")
    for role, binding in active["activePair"].items():
        if recovery.canonical_bindings({role: recovery.candidate(azure, plan, role)}) != (
                recovery.canonical_bindings({role: binding})):
            raise ValueError("Current replacement identity changed before portal adoption")
    for binding in [*active["activePair"].values(), *active["retainedOriginals"].values()]:
        pair.original_binding(azure.get(binding["id"]), azure.get(binding["id"] + "/instanceView"), binding)
    if (publication.get("sourceSha") != recovery.source()
            or publication.get("privatePublicationVerified") is not True):
        raise ValueError("Current committed and privately published tested runtime required")
    if not re.fullmatch(r"[a-f0-9]{40}", publication.get("imageSourceSha", "")):
        raise ValueError("Immutable tested image source required")
    if lifecycle.run(["git", "diff", publication["imageSourceSha"], recovery.source(),
                      "--", "site", "seed/context.json"]).strip():
        raise ValueError("Portal runtime source differs from the exact tested image")
    build = json.loads(lifecycle.run([
        "gh", "run", "view", str(publication["buildRunId"]), "--repo", "srvenkatms/smwtarget",
        "--json", "headSha,status,conclusion"]))
    if (build.get("headSha") != publication["imageSourceSha"] or build.get("status") != "completed"
            or build.get("conclusion") != "success"):
        raise ValueError("Exact successful image build required for generation rollout")
    identifier = recovery.subscription_resource(
        "Microsoft.App/containerApps", "ca-swutgt-evidence", lifecycle.GROUPS[2])
    before = azure.get(identifier, "2025-07-01")
    props = before["properties"]
    containers = props["template"]["containers"]
    if (before["tags"].get("managedBy") != "smwtarget"
            or before["tags"].get("environment") != lifecycle.CONFIG["environment"]
            or props["provisioningState"] != "Succeeded"
            or props["latestRevisionName"] != props["latestReadyRevisionName"]
            or len(containers) != 1
            or len(before["identity"].get("userAssignedIdentities", {})) != 1):
        raise ValueError("Existing owned, ready single-container portal required")
    variables = portal_environment(containers[0]["env"])
    registries = props["configuration"]["registries"]
    if len(registries) != 1:
        raise ValueError("One unchanged private registry required")
    registry = registries[0]["server"]
    prefix = registry + "/target-runtime@"
    if not re.fullmatch(re.escape(prefix) + r"sha256:[a-f0-9]{64}", publication.get("image", "")):
        raise ValueError("Tested image must use the current registry and immutable digest")
    readers = checked_evidence_readers(json.loads(variables["EVIDENCE_READERS"]))
    values = {
        "allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
        "rolloutApproved": True, "location": "westus3", "replacementGeneration": "r1",
        "runtimeDigest": publication["image"][len(prefix):],
        "settings": {
            "tags": before["tags"], "environmentName": props["environmentId"].split("/")[-1],
            "pullIdentityId": registries[0]["identity"], "registryName": registry.split(".")[0],
            "apiAppId": variables["EVIDENCE_API_AUDIENCE"],
            "spaAppId": variables["EVIDENCE_SPA_CLIENT_ID"],
            "readerObjectId": next(principal for principal in readers if not principal.startswith("role:")),
            "evidenceReaders": readers, "workspaceGuid": variables["EVIDENCE_WORKSPACE_ID"],
            "iqCosmosEndpoint": variables["EVIDENCE_IQ_COSMOS_ENDPOINT"],
            "iqContextVersion": variables["EVIDENCE_IQ_CONTEXT_VERSION"],
        },
        **generation_rollout_features(variables),
        "retainedAppProperties": generation_rollout_properties(before),
    }
    allowed_paths = {"properties.template.containers.0.image"}
    if variables.get("EVIDENCE_WORKSPACE_SESSION") == "true":
        values["workspaceSessionClientSecretUri"] = props["configuration"]["secrets"][0]["keyVaultUrl"]
    if enable_publisher_evidence:
        snapshot, paths = publisher_evidence_properties(before)
        values["retainedAppProperties"] = snapshot
        values["settings"]["evidenceReaders"] = json.loads(next(
            entry["value"] for entry in snapshot["template"]["containers"][0]["env"]
            if entry["name"] == "EVIDENCE_READERS"))
        allowed_paths.update(paths)
    if enable_utility_sync_scopes or utility_sync_settings is not None:
        snapshot, paths = utility_sync_rollout_properties(before, utility_sync_settings)
        values["retainedAppProperties"] = snapshot
        staged = portal_environment(snapshot["template"]["containers"][0]["env"])
        values["settings"]["evidenceReaders"] = json.loads(staged["EVIDENCE_READERS"])
        values["configurationEditors"] = json.loads(staged["EVIDENCE_CONFIGURATION_EDITORS"])
        if utility_sync_settings is not None:
            values["utilitySync"] = utility_sync_settings
        allowed_paths.update(paths)
    if workspace_session_secret_uri is not None:
        snapshot, paths = workspace_session_properties(before, workspace_session_secret_uri)
        values.update(retainedAppProperties=snapshot, enableWorkspaceSession=True,
                      workspaceSessionClientSecretUri=workspace_secret_uri(workspace_session_secret_uri))
        allowed_paths.update(paths)
    if sentinel_settings is not None:
        snapshot, paths = sentinel_monitoring_properties(before, sentinel_settings, enabled=enable_sentinel)
        values["retainedAppProperties"] = snapshot
        allowed_paths.update(paths)
    if monitoring_agent is not None:
        snapshot, paths = monitoring_agent_properties(before, monitoring_agent)
        values["retainedAppProperties"] = snapshot
        values["monitoringRuntime"] = json.loads(next(
            item["value"] for item in snapshot["template"]["containers"][0]["env"]
            if item["name"] == "EVIDENCE_MONITORING_RUNTIME"))
        allowed_paths.update(paths)
    if synthetic_settings is not None:
        dce = azure.get(recovery.subscription_resource(
            "Microsoft.Insights/dataCollectionEndpoints", "dce-target", lifecycle.GROUPS[1]), "2023-03-11")
        dcr = azure.get(recovery.subscription_resource(
            "Microsoft.Insights/dataCollectionRules", "dcr-target-evidence", lifecycle.GROUPS[1]), "2023-03-11")
        if (dce["properties"]["logsIngestion"]["endpoint"] != synthetic_settings["endpoint"]
                or dcr["properties"]["immutableId"] != synthetic_settings["ruleId"]
                or dcr["properties"]["dataCollectionEndpointId"].casefold() != dce["id"].casefold()
                or dce["properties"]["networkAcls"]["publicNetworkAccess"] != "Disabled"):
            raise ValueError("Synthetic endpoint/DCR must match the existing private lab bindings")
        snapshot, paths = synthetic_rollout_properties(before, synthetic_settings)
        values["retainedAppProperties"] = snapshot
        values["syntheticData"] = synthetic_settings
        values["configurationEditors"] = json.loads(next(
            item["value"] for item in snapshot["template"]["containers"][0]["env"]
            if item["name"] == "EVIDENCE_CONFIGURATION_EDITORS"))
        allowed_paths.update(paths)
    if values.get("syntheticData"):
        values["syntheticPrincipalId"] = before["identity"]["principalId"]
    directory.mkdir(parents=True, exist_ok=False)
    recovery.record(directory, "portal-before", before)
    parameter_path = recovery.parameters(directory, "rollout", values)
    args = ["deployment", "sub", "--name", "smwtarget-evidence-generation",
            "--location", "westus3", "--template-file", str(lifecycle.bicep_template("evidence-rollout")),
            "--parameters", "@" + str(parameter_path)]
    preview = azure.invoke(*args[:2], "what-if", *args[2:], "--result-format",
                           "FullResourcePayloads", "--no-pretty-print", timeout=240)
    recovery.record(directory, "what-if", preview)
    allowed = {identifier.casefold(), recovery.subscription_resource(
        "Microsoft.Resources/deployments", "evidence-adopted-app", lifecycle.GROUPS[2]).casefold()}
    synthetic_enabled = bool(values.get("syntheticData"))
    role_prefix = recovery.subscription_resource(
        "Microsoft.Insights/dataCollectionRules", "dcr-target-evidence", lifecycle.GROUPS[1]
    ).casefold() + "/providers/microsoft.authorization/roleassignments/"
    if synthetic_enabled:
        allowed.add(recovery.subscription_resource(
            "Microsoft.Resources/deployments", "evidence-synthetic-access", lifecycle.GROUPS[1]).casefold())
    if (preview.get("status") != "Succeeded" or preview.get("error")
            or not isinstance(preview.get("changes"), list)):
        raise ValueError("Portal generation preview failed")
    for change in preview["changes"]:
        if change["changeType"] in ("Ignore", "NoChange"):
            continue
        if synthetic_enabled and synthetic_ingestion_change(change, before["identity"]["principalId"]):
            continue
        if (change["changeType"] not in ("Create", "Modify", "Deploy")
                or change["resourceId"].casefold() not in allowed):
            raise ValueError("Portal rollout preview contains an out-of-scope change")
        if change["resourceId"].casefold() == identifier.casefold():
            paths = rollout_change_paths(change)
            if change["changeType"] != "Modify" or not paths or not paths <= allowed_paths:
                raise ValueError("Portal rollout preview would change more than the explicitly admitted bindings")
    result = azure.invoke(*args[:2], "create", *args[2:], timeout=600)
    recovery.record(directory, "deployment-result", result)
    if result["properties"]["provisioningState"] != "Succeeded":
        raise RuntimeError("Portal rollout did not succeed")
    verification = verify_generation_rollout(
        azure, directory, before, publication,
        expected_template=(values["retainedAppProperties"]["template"]
                           if any(value is not None for value in (
                               sentinel_settings, monitoring_agent, synthetic_settings, workspace_session_secret_uri))
                           or enable_publisher_evidence or enable_utility_sync_scopes
                           or utility_sync_settings is not None else None),
        expected_configuration=(values["retainedAppProperties"]["configuration"]
                                if workspace_session_secret_uri is not None else None))
    if synthetic_enabled:
        verification["newGrantsCreated"] = any(
            change["changeType"] == "Create" and change["resourceId"].casefold().startswith(role_prefix)
            for change in preview["changes"])
        verification["syntheticDataEnabled"] = True
    return verification


def verify_generation_rollout(azure, directory, before, publication, *, timeout=300, expected_template=None,
                              expected_configuration=None):
    """Read back an admitted rollout without repeating the deployment."""
    import replacement_lifecycle as recovery
    identifier = recovery.subscription_resource(
        "Microsoft.App/containerApps", "ca-swutgt-evidence", lifecycle.GROUPS[2])
    if before["id"].casefold() != identifier.casefold():
        raise ValueError("Expected owned portal rollout baseline")
    props = before["properties"]
    template = props["template"] if expected_template is None else expected_template
    configuration = deepcopy(props["configuration"] if expected_configuration is None else expected_configuration)
    # Deployment inputs omit the computed hostname; read-back must still verify it is unchanged.
    fqdn = props["configuration"].get("ingress", {}).get("fqdn")
    if expected_configuration is not None and fqdn is not None:
        configuration["ingress"].setdefault("fqdn", fqdn)
    portal_environment(template["containers"][0]["env"])
    expected_template = deepcopy(template)
    expected_template["containers"][0]["image"] = publication["image"]
    entries = expected_template["containers"][0]["env"]
    existing = next((item for item in entries if item["name"] == "EVIDENCE_REPLACEMENT_GENERATION"), None)
    if existing is None:
        entries.append({"name": "EVIDENCE_REPLACEMENT_GENERATION", "value": "r1"})
    else:
        existing["value"] = "r1"
    deadline = time.monotonic() + timeout
    while True:
        after = azure.get(identifier, "2025-07-01")
        recovery.record(directory, "portal-after", after)
        actual = after["properties"]
        containers = actual["template"]["containers"]
        if (after["identity"] != before["identity"]
                or after["tags"] != before["tags"]
                or actual["environmentId"] != props["environmentId"]
                or actual["configuration"] != configuration
                or actual["template"] != expected_template
                or len(containers) != 1
                or containers[0]["image"] != publication["image"]):
            raise RuntimeError("Portal rollout changed a protected binding")
        status = actual.get("provisioningState")
        if status in ("Failed", "Canceled", "Cancelled"):
            raise RuntimeError("Portal rollout entered a failed provider state")
        if (status == "Succeeded" and actual.get("latestRevisionName")
                and actual["latestRevisionName"] == actual.get("latestReadyRevisionName")):
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("Portal rollout readiness timed out; inspect before retrying deployment")
        time.sleep(min(5, remaining))
    return {"sourceSha": publication["sourceSha"], "replacementGeneration": "r1",
            "revision": actual["latestReadyRevisionName"], "image": publication["image"],
            "queryPrincipalId": after["identity"]["principalId"],
            "oldGenerationReceiptsUnchanged": True, "newGrantsCreated": False,
            "liveAcceptanceVerified": False}


def reviewed(manifest):
    if (manifest.get("tenantId") != lifecycle.TENANT or manifest.get("subscriptionId") != lifecycle.SUBSCRIPTION
            or manifest.get("resourceGroups") != lifecycle.GROUPS):
        raise ValueError("Portal must use the exact source target")
    portal = manifest.get("evidencePortal")
    fields = ("approvalReference", "readerApprovalReference", "runtimeAccessApprovalReference",
              "consentApprovalReference")
    if not isinstance(portal, dict) or any(
            not isinstance(portal.get(key), str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", portal[key])
            for key in fields):
        raise ValueError("Explicit hosting, reader, runtime and own-API approval references required")
    policy = portal.get("monthlyCostPolicy")
    if policy is not None:
        if "costReviewDeferredReference" in portal:
            raise ValueError("Reviewed costs and a cost deferral cannot be combined")
        evidence_preflight.portal_budget(manifest, policy)
    elif not isinstance(portal.get("costReviewDeferredReference"), str) or not re.fullmatch(
            r"[A-Za-z0-9_.:-]{1,256}", portal["costReviewDeferredReference"]):
        raise ValueError("Reviewed monthly cost policy or explicitly deferred-cost approval required")
    if evidence_preflight.cloud_only(manifest) and policy is None:
        raise ValueError("Cloud-only deployment requires reviewed monthly costs, not a deferral")
    iq_read(portal)
    evidence_registration.identifier(portal.get("readerObjectId"))
    if not re.fullmatch(r"[a-f0-9]{40}", portal.get("imageSourceSha", "")):
        raise ValueError("Successful immutable image build source required")
    if not re.fullmatch(r"[0-9]{1,20}", str(portal.get("imageBuildRunId", ""))):
        raise ValueError("Successful image build run reference required")
    if not re.fullmatch(r"[a-f0-9]{64}", portal.get("archiveSha256", "")):
        raise ValueError("Successful build's trusted archive hash required")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", portal.get("buildImageId", "")):
        raise ValueError("Successful build's tested image ID required")
    return portal


def iq_read(portal):
    value = portal.get("iqContextRead")
    if value is None:
        return None
    if (not isinstance(value, dict) or set(value) != {"accountName", "contextVersion", "approvalReference"}
            or not isinstance(value["accountName"], str)
            or not re.fullmatch(r"cosmos-target-[a-z0-9]{3,31}", value["accountName"])
            or value["contextVersion"] != "1.0.0"
            or not isinstance(value["approvalReference"], str)
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", value["approvalReference"])):
        raise ValueError("Explicit owned-account, existing-version-only IQ read admission required")
    return value


def verify_cloud_parked(manifest):
    if not evidence_preflight.cloud_only(manifest):
        return
    if any(site_power.state(vm) != "PowerState/deallocated" for vm in site_power.inventory(manifest)):
        raise ValueError("Cloud-only deployment requires all four owned VMs parked")
    firewall = firewall_power.firewall_state()
    if firewall.get("provisioningState") != "Succeeded" or firewall.get("ipConfigurations") != []:
        raise ValueError("Cloud-only deployment requires the retained firewall parked")


def prepare(manifest):
    portal = reviewed(manifest)
    verify_cloud_parked(manifest)
    source = session.source()
    policy = portal.get("monthlyCostPolicy")
    report = (evidence_preflight.inspect(manifest, policy) if policy is not None
              else evidence_preflight.inspect(manifest))
    if (not all(report["providersRegistered"].values())
            or not all(report["registrationsPresent"].values())
            or not report["readerMfaVerified"] or not report["readerPremiumLicenseVerified"]):
        raise ValueError("Actual registered providers, existing apps and approved reader MFA/licensing required")
    build = json.loads(lifecycle.run([
        "gh", "run", "view", str(portal["imageBuildRunId"]), "--repo", "srvenkatms/smwtarget",
        "--json", "headSha,status,conclusion"]))
    if (build.get("headSha") != portal["imageSourceSha"] or build.get("status") != "completed"
            or build.get("conclusion") != "success"):
        raise ValueError("Exact successful source image build required")
    if lifecycle.run(["git", "diff", portal["imageSourceSha"], source, "--", "site", "seed/context.json"]).strip():
        raise ValueError("Application source differs from the tested image")
    return portal, report, source


def application_ids():
    result = {}
    owner = evidence_registration.identifier(vpn_access.get("/me?$select=id").get("id"))
    for name in evidence_registration.APPLICATIONS:
        apps = vpn_access.collection(f"/applications?$filter=uniqueName%20eq%20'{name}'")
        if len(apps) != 1:
            raise ValueError("Exactly the two managed existing applications required")
        owners = vpn_access.collection("/applications/" + evidence_registration.identifier(apps[0].get("id")) + "/owners")
        if len(owners) != 1 or owners[0].get("id") != owner:
            raise ValueError("Existing apps must remain exclusively owned by the approved current creator")
        result[name] = evidence_registration.identifier(apps[0].get("appId"))
    return result


def deploy_template(name, manifest, values):
    result = lifecycle.az("deployment", "sub", "create", "--name", "smwtarget-" + name,
                          "--location", manifest["location"], "--template-file",
                          str(lifecycle.bicep_template(name)), "--parameters",
                          *(f"{key}={json.dumps(value) if isinstance(value, bool) else value}"
                            for key, value in values.items()))
    properties = result.get("properties", {})
    if properties.get("provisioningState") != "Succeeded":
        raise ValueError("Successful exact-scope IaC deployment required")
    return {key: item["value"] for key, item in properties.get("outputs", {}).items()}


def publish(manifest, archive):
    portal, report, source = prepare(manifest)
    config_id = archive_config_id(archive, portal["archiveSha256"], portal["buildImageId"])
    actual = lifecycle.run(["docker", "image", "inspect", "--format", "{{.Id}}", "target-runtime:build"]).strip()
    if actual not in (config_id, portal["buildImageId"]):
        raise ValueError("Loaded runtime differs from the exact verified build archive")
    subprocess.run([sys.executable, str(lifecycle.ROOT / "scripts" / "verify_evidence_image.py"),
                    "--image", "target-runtime:build", "--archive", str(archive),
                    "--archive-sha256", portal["archiveSha256"], "--build-image-id", portal["buildImageId"]],
                   check=True, timeout=120)
    registry = report["foundations"]["registry"]["name"]
    details = lifecycle.az("acr", "show", "--name", registry, "--resource-group", lifecycle.GROUPS[1])
    if details.get("publicNetworkAccess") != "Disabled":
        raise ValueError("Owned private registry must remain public-network disabled")
    data_hosts = details.get("dataEndpointHostNames")
    if (details.get("dataEndpointEnabled") is not True or not isinstance(data_hosts, list) or not data_hosts
            or any(not isinstance(host, str) or not re.fullmatch(
                re.escape(registry) + r"\.[a-z0-9]+\.data\.azurecr\.io", host) for host in data_hosts)):
        raise ValueError("Actual owned dedicated registry data endpoints required")
    for host in [registry + ".azurecr.io", *data_hosts]:
        verify.private_endpoint("https://" + host)
    docker_host = os.environ.get("DOCKER_HOST") or lifecycle.run([
        "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]).strip()
    if not docker_host.startswith("npipe:"):
        raise ValueError("Approved local Windows Docker engine required; no remote publication host inferred")
    old_config, old_host = os.environ.get("DOCKER_CONFIG"), os.environ.get("DOCKER_HOST")
    with tempfile.TemporaryDirectory(prefix="evidence-docker-auth-", dir=lifecycle.ROOT / ".local") as auth:
        try:
            os.environ["DOCKER_CONFIG"], os.environ["DOCKER_HOST"] = auth, docker_host
            digest = images.publish_hmi_runtime(registry + ".azurecr.io", portal["imageSourceSha"], tag_prefix="evidence")
        finally:
            for key, value in (("DOCKER_CONFIG", old_config), ("DOCKER_HOST", old_host)):
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    receipt = {"sourceSha": source, "imageSourceSha": portal["imageSourceSha"],
               "buildRunId": portal["imageBuildRunId"], "archiveSha256": portal["archiveSha256"],
               "imageId": actual, "image": digest, "registryId": report["foundations"]["registry"]["id"],
               "privatePublicationVerified": True, "hostingDeployed": False}
    verify_cloud_parked(manifest)
    environment.write_json(lifecycle.ROOT / ".local" / "evidence-image-publish.json", receipt)
    return receipt


def deploy(manifest, *, access_only=False, reuse_existing_access=False):
    if access_only and reuse_existing_access:
        raise ValueError("Access recovery and verified access reuse are distinct operations")
    if evidence_preflight.cloud_only(manifest) and not reuse_existing_access:
        raise ValueError("Cloud-only rollout must verify and reuse existing owned Entra access")
    portal, report, source = prepare(manifest)
    receipt = session.read(lifecycle.ROOT / ".local" / "evidence-image-publish.json")
    registry = report["foundations"]["registry"]["name"]
    prefix = registry + ".azurecr.io/target-runtime@"
    if (receipt.get("privatePublicationVerified") is not True
            or receipt.get("imageSourceSha") != portal["imageSourceSha"]
            or receipt.get("archiveSha256") != portal["archiveSha256"]
            or receipt.get("registryId") != report["foundations"]["registry"]["id"]
            or not re.fullmatch(re.escape(prefix) + r"sha256:[a-f0-9]{64}", receipt.get("image", ""))):
        raise ValueError("Exact private publication receipt required; no supplied unverified digest")
    verify.private_endpoint("https://" + registry + ".azurecr.io")
    ids = application_ids()
    values = {
        "location": manifest["location"], "approvalReference": portal["approvalReference"], "deployPortal": True,
        "apiAppId": ids["smwtarget-evidence-api"], "spaAppId": ids["smwtarget-evidence-portal"],
        "readerObjectId": portal["readerObjectId"], "runtimeDigest": receipt["image"][len(prefix):],
        "evidenceReaders": checked_evidence_readers({
            **portal.get("evidenceReaders", {}), portal["readerObjectId"]: ["utility-demo-001"]}),
        "workspaceName": report["foundations"]["workspace"]["name"], "registryName": registry,
    }
    iq = iq_read(portal)
    if iq:
        if report["foundations"].get("cosmos", {}).get("name") != iq["accountName"]:
            raise ValueError("IQ read admission must match the actual owned private Cosmos account")
        values.update(enableIqContextRead=True, iqReadApprovalReference=iq["approvalReference"],
                      cosmosAccountName=iq["accountName"], iqContextVersion=iq["contextVersion"])
    reviewed_cost = portal.get("monthlyCostPolicy") is not None
    status = {"sourceSha": source, "status": "deploying-host", "costReviewDeferred": not reviewed_cost,
              "costWithinBudgetVerified": reviewed_cost, "liveAcceptanceVerified": False}
    if evidence_preflight.cloud_only(manifest):
        status.update(cloudOnlyDeployment=True, cloudOnlyAdmission=portal["cloudOnlyDeployment"], siteParkedVerified=False,
                      externalSecretBackupVerified=manifest["prerequisites"].get("externalSecretBackupVerified") is True)
    path = lifecycle.ROOT / ".local" / "evidence-portal-deployment.json"
    if reuse_existing_access:
        previous = session.read(path)
        if previous.get("status") != "deployed-awaiting-live-acceptance":
            raise ValueError("Completed existing owned access required for read-only reuse")
        verify_access(portal, previous)
        status.update(permissions=previous["permissions"], ownerObjectId=previous["ownerObjectId"])
    if access_only:
        previous = session.read(path)
        if previous.get("status") != "deployment-incomplete" or not isinstance(previous.get("hosting"), dict):
            raise ValueError("Existing incomplete deployment with hosting outputs required for access recovery")
        status.update(status="verifying-existing-host", hosting=previous["hosting"])
    environment.write_json(path, status)
    try:
        outputs = status["hosting"] if access_only else deploy_template("evidence-portal", manifest, values)
        origin = outputs.get("portalOrigin")
        if not isinstance(origin, str) or not re.fullmatch(
                r"https://ca-swutgt-evidence\.[a-z0-9.-]+\.azurecontainerapps\.io", origin):
            raise ValueError("Actual generated private HTTPS origin required")
        status.update(status="configuring-owned-access", hosting=outputs)
        verify_hosting(manifest, portal, outputs, receipt["image"], report["foundations"])
        environment.write_json(path, status)
        if reuse_existing_access:
            verify_access(portal, status)
            verify_cloud_parked(manifest)
            status.update(status="deployed-awaiting-live-acceptance", ownedApiAccessVerified=True,
                          ownedAccessReused=True, runtimeImage=receipt["image"])
            if evidence_preflight.cloud_only(manifest):
                status["siteParkedVerified"] = True
            environment.write_json(path, status)
            return status
        owner = evidence_registration.identifier(vpn_access.get("/me?$select=id").get("id"))
        access_values = {
            "allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION,
            "accessApproved": True, "approvalReference": portal["consentApprovalReference"],
            "apiAppId": values["apiAppId"], "spaAppId": values["spaAppId"],
            "ownerObjectId": owner, "readerObjectId": portal["readerObjectId"], "portalOrigin": origin,
        }
        permissions = deploy_template("evidence-permissions", manifest, {**access_values, "preauthorize": False})
        status.update(permissions=permissions, ownerObjectId=owner, runtimeImage=receipt["image"])
        verify_access(portal, status, preauthorization_required=False)
        status.update(status="preauthorizing-existing-scope")
        environment.write_json(path, status)
        permissions = deploy_template("evidence-permissions", manifest, {**access_values, "preauthorize": True})
        status.update(permissions=permissions)
        verify_access(portal, status)
        status.update(status="deployed-awaiting-live-acceptance", ownedApiAccessVerified=True)
        environment.write_json(path, status)
        return status
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        status.update(status="deployment-incomplete", error=str(error))
        environment.write_json(path, status)
        raise


def verify_access(portal, receipt, *, preauthorization_required=True):
    permissions = receipt["permissions"]
    origin = receipt["hosting"]["portalOrigin"]
    owner = receipt["ownerObjectId"]
    api_id, spa_id = permissions["apiAppId"], permissions["spaAppId"]
    for name, app_id, principal, role_id in (
            ("smwtarget-evidence-api", api_id, permissions["apiPrincipalId"], permissions["roleId"]),
            ("smwtarget-evidence-portal", spa_id, permissions["spaPrincipalId"],
             "00000000-0000-0000-0000-000000000000")):
        apps = vpn_access.collection(f"/applications?$filter=appId%20eq%20'{app_id}'")
        if (len(apps) != 1 or apps[0].get("uniqueName") != name or apps[0].get("signInAudience") != "AzureADMyOrg"
                or apps[0].get("passwordCredentials") or apps[0].get("keyCredentials")):
            raise ValueError("Actual managed single-tenant credential-free applications required")
        app = apps[0]
        owners = vpn_access.collection("/applications/" + app["id"] + "/owners")
        if len(owners) != 1 or owners[0].get("id") != owner:
            raise ValueError("Application creator ownership changed")
        if name == "smwtarget-evidence-api":
            api = app.get("api", {})
            scopes, roles = api.get("oauth2PermissionScopes", []), app.get("appRoles", [])
            expected_preauthorization = [{
                "appId": spa_id, "delegatedPermissionIds": [permissions["scopeId"]]}]
            actual_preauthorization = api.get("preAuthorizedApplications", [])
            preauthorization_invalid = (actual_preauthorization != expected_preauthorization
                if preauthorization_required else actual_preauthorization not in ([], expected_preauthorization))
            if (app.get("identifierUris") != ["api://" + api_id] or api.get("requestedAccessTokenVersion") != 2
                    or len(scopes) != 1 or scopes[0].get("id") != permissions["scopeId"]
                    or scopes[0].get("value") != "Evidence.Read" or scopes[0].get("type") != "Admin"
                    or scopes[0].get("isEnabled") is not True
                    or preauthorization_invalid
                    or len(roles) != 1 or roles[0].get("id") != role_id or roles[0].get("value") != "Evidence.Reader"
                    or roles[0].get("allowedMemberTypes") != ["User"] or roles[0].get("isEnabled") is not True
                    or app.get("requiredResourceAccess")):
                raise ValueError("Only the approved own-API delegated scope and human reader role are admitted")
        elif (app.get("spa", {}).get("redirectUris") != [origin + "/"]
              or app.get("requiredResourceAccess") != [{
                  "resourceAppId": api_id, "resourceAccess": [{"id": permissions["scopeId"], "type": "Scope"}]}]
              or app.get("appRoles") or app.get("api", {}).get("oauth2PermissionScopes")
              or app.get("api", {}).get("preAuthorizedApplications")):
            raise ValueError("SPA must use only the actual private origin and own-API scope")
        actual = vpn_access.get("/servicePrincipals/" + principal)
        if (actual.get("appId") != app_id or actual.get("appRoleAssignmentRequired") is not True
                or actual.get("accountEnabled") is not True or actual.get("passwordCredentials")
                or actual.get("keyCredentials")):
            raise ValueError("Actual credential-free assignment-required enterprise applications required")
        principal_owners = vpn_access.collection("/servicePrincipals/" + principal + "/owners")
        if len(principal_owners) != 1 or principal_owners[0].get("id") != owner:
            raise ValueError("Enterprise application creator ownership changed")
        grants = vpn_access.collection("/servicePrincipals/" + principal + "/appRoleAssignedTo")
        if (len(grants) != 1 or grants[0].get("principalId") != portal["readerObjectId"]
                or grants[0].get("resourceId") != principal or grants[0].get("principalType") != "User"
                or grants[0].get("appRoleId") != role_id):
            raise ValueError("Only the approved human reader may be assigned")


def query_condition():
    template = lifecycle.bicep_template("evidence-portal")
    if template.suffix == ".json":
        compiled = json.loads(template.read_text(encoding="utf-8-sig"))
    else:
        compiled = json.loads(lifecycle.run([
            "bicep", "build", str(lifecycle.ROOT / "infra" / "evidence-read-access.bicep"), "--stdout"]))
    conditions = []
    def visit(value):
        if isinstance(value, dict):
            if value.get("type") == "Microsoft.Authorization/roleAssignments":
                condition = value.get("properties", {}).get("condition")
                if condition is not None:
                    conditions.append(condition)
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(compiled)
    if len(conditions) != 1 or not isinstance(conditions[0], str):
        raise ValueError("Exactly the source-admitted bounded query condition required")
    return conditions[0]


def verify_hosting(manifest, portal, outputs, image, foundations):
    prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[2]}/providers/"
    def resource(identifier, version):
        return lifecycle.az("resource", "show", "--ids", identifier, "--api-version", version)
    app = resource(prefix + "Microsoft.App/containerApps/ca-swutgt-evidence", "2025-07-01")
    environment_id = prefix + "Microsoft.App/managedEnvironments/cae-swutgt-evidence"
    props = app["properties"]
    ingress = props["configuration"]["ingress"]
    restrictions = ingress.get("ipSecurityRestrictions", [])
    containers = props["template"].get("containers", [])
    pull_id = prefix + "Microsoft.ManagedIdentity/userAssignedIdentities/id-evidence-pull"
    identity = app.get("identity", {})
    registries = props["configuration"].get("registries", [])
    if (props.get("environmentId", "").casefold() != environment_id.casefold()
            or ingress.get("allowInsecure") is not False or ingress.get("external") is not True
            or len(restrictions) != 1 or restrictions[0].get("action") != "Allow"
            or restrictions[0].get("ipAddressRange") != "10.250.0.0/24"
            or len(containers) != 1 or containers[0].get("image") != image
            or containers[0].get("command") != ["python", "-m", "target.evidence_server"]
            or containers[0].get("resources", {}).get("cpu") != 0.25
            or containers[0].get("resources", {}).get("memory") != "0.5Gi"
            or props["template"].get("scale", {}).get("minReplicas") != 0
            or props["template"].get("scale", {}).get("maxReplicas") != 1
            or identity.get("principalId") != outputs["queryPrincipalId"]
            or {key.casefold() for key in identity.get("userAssignedIdentities", {})} != {pull_id.casefold()}
            or len(registries) != 1
            or registries[0].get("server") != foundations["registry"]["name"] + ".azurecr.io"
            or registries[0].get("identity", "").casefold() != pull_id.casefold()
            or registries[0].get("username") or registries[0].get("passwordSecretRef")):
        raise ValueError("Actual private bounded hosting configuration differs from admitted source")
    actual_variables = containers[0].get("env", [])
    variables = {item["name"]: item.get("value") for item in actual_variables}
    if len(variables) != len(actual_variables):
        raise ValueError("Duplicate runtime environment bindings are not admitted")
    ids = application_ids()
    workspace = resource(foundations["workspace"]["id"], "2023-09-01")
    expected_readers = checked_evidence_readers({
        **portal.get("evidenceReaders", {}), portal["readerObjectId"]: ["utility-demo-001"]})
    if (checked_evidence_readers(json.loads(variables.get("EVIDENCE_READERS", "{}"))) != expected_readers
            or variables.get("EVIDENCE_HOSTING_MODE") != "container-apps"
            or variables.get("EVIDENCE_API_AUDIENCE") != ids["smwtarget-evidence-api"]
            or variables.get("EVIDENCE_SPA_CLIENT_ID") != ids["smwtarget-evidence-portal"]
            or variables.get("EVIDENCE_WORKSPACE_ID") != workspace["properties"]["customerId"]
            or variables.get("EVIDENCE_PORTAL_ORIGIN") != outputs["portalOrigin"]):
        raise ValueError("Actual server-side human/utility assignment required")
    iq = iq_read(portal)
    if iq:
        account = resource(foundations["cosmos"]["id"], "2024-05-15")
        account_props = account["properties"]
        if (account["name"] != iq["accountName"] or account_props.get("publicNetworkAccess") != "Disabled"
                or account_props.get("disableLocalAuth") is not True
                or variables.get("EVIDENCE_IQ_COSMOS_ENDPOINT") != account_props.get("documentEndpoint")
                or variables.get("EVIDENCE_IQ_CONTEXT_VERSION") != "1.0.0"):
            raise ValueError("Actual pinned private Cosmos IQ binding differs from admitted source")
        grants = lifecycle.az("cosmosdb", "sql", "role", "assignment", "list",
                              "--account-name", account["name"], "--resource-group", lifecycle.GROUPS[1])
        grants = [grant for grant in grants if grant.get("principalId") == outputs["queryPrincipalId"]]
        if (len(grants) != 1 or grants[0].get("id") != outputs["iqContextAssignmentId"]
                or grants[0].get("scope") != account["id"] + "/dbs/target/colls/context"
                or grants[0].get("roleDefinitionId") != outputs["iqContextDefinitionId"]):
            raise ValueError("Only the exact context-container runtime read grant is admitted")
        definition = resource(outputs["iqContextDefinitionId"], "2024-05-15")["properties"]
        permissions = definition.get("permissions", [])
        if (definition.get("assignableScopes") != [account["id"]] or definition.get("type") != "CustomRole"
                or len(permissions) != 1 or permissions[0].get("dataActions") != [
                    "Microsoft.DocumentDB/databaseAccounts/readMetadata",
                    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read"]
                or permissions[0].get("notDataActions")):
            raise ValueError("Cosmos query, write or broader runtime access is not admitted")
    elif variables.get("EVIDENCE_IQ_COSMOS_ENDPOINT") or variables.get("EVIDENCE_IQ_CONTEXT_VERSION"):
        raise ValueError("Unadmitted runtime IQ binding")
    actual_env = resource(environment_id, "2025-07-01")["properties"]
    subnet_id = prefix + "Microsoft.Network/virtualNetworks/vnet-cloud/subnets/snet-evidence"
    if (actual_env.get("publicNetworkAccess") != "Disabled"
            or actual_env.get("vnetConfiguration", {}).get("internal") is not True
            or actual_env.get("vnetConfiguration", {}).get("infrastructureSubnetId", "").casefold() != subnet_id.casefold()
            or actual_env.get("staticIp") != outputs["portalPrivateIp"]):
        raise ValueError("Actual internal environment with public access disabled required")
    subnet = resource(subnet_id, "2023-11-01")["properties"]
    if (subnet.get("networkSecurityGroup", {}).get("id", "").casefold() != outputs["evidenceSubnetNsgId"].casefold()
            or subnet.get("routeTable", {}).get("id", "").casefold() != outputs["evidenceSubnetRouteId"].casefold()):
        raise ValueError("Actual no-plant NSG and route attachments required")
    routes = resource(outputs["evidenceSubnetRouteId"], "2023-11-01")["properties"].get("routes", [])
    rules = resource(outputs["evidenceSubnetNsgId"], "2023-11-01")["properties"].get("securityRules", [])
    no_plant = [rule["properties"] for rule in rules if rule.get("name") == "deny-plant-network"]
    if (len(routes) != 1 or routes[0].get("properties", {}).get("addressPrefix") != "10.50.0.0/16"
            or routes[0].get("properties", {}).get("nextHopType") != "None"
            or len(no_plant) != 1 or no_plant[0].get("priority") != 100
            or no_plant[0].get("access") != "Deny" or no_plant[0].get("direction") != "Outbound"
            or no_plant[0].get("destinationAddressPrefix") != "10.50.0.0/16"):
        raise ValueError("Actual explicit no-plant route and outbound deny required")
    assignments = lifecycle.az("role", "assignment", "list", "--all")
    expected_condition = query_condition()
    for principal, assignment_id, scope, pull in (
            (outputs["queryPrincipalId"], outputs["queryAssignmentId"], foundations["workspace"]["id"], False),
            (outputs["pullPrincipalId"], outputs["pullAssignmentId"], foundations["registry"]["id"], True)):
        grants = [grant for grant in assignments if grant.get("principalId") == principal]
        if (len(grants) != 1 or grants[0].get("id", "").casefold() != assignment_id.casefold()
                or grants[0].get("scope", "").casefold() != scope.casefold()):
            raise ValueError("Only the exact source-scoped runtime grant is admitted")
        grant = grants[0]
        if pull:
            if grant.get("roleDefinitionId", "").rsplit("/", 1)[-1] != "7f951dda-4ed3-4680-a7ca-43fe172d538d":
                raise ValueError("Pull identity must have only owned-registry AcrPull")
        else:
            if (grant.get("conditionVersion") != "2.0"
                    or re.sub(r"\s+", "", grant.get("condition") or "") != re.sub(r"\s+", "", expected_condition)):
                raise ValueError("Actual query grant must retain the exact table/utility condition")
            role = resource(grant["roleDefinitionId"], "2022-04-01")["properties"]
            if role.get("permissions") != [{
                    "actions": ["Microsoft.OperationalInsights/workspaces/query/read"], "notActions": [],
                    "dataActions": ["Microsoft.OperationalInsights/workspaces/tables/data/read"], "notDataActions": []}]:
                raise ValueError("Query identity must have only the admitted data read actions")


def verify_private(manifest):
    portal, report, _ = prepare(manifest)
    receipt = session.read(lifecycle.ROOT / ".local" / "evidence-portal-deployment.json")
    if receipt.get("status") != "deployed-awaiting-live-acceptance":
        raise ValueError("Completed hosting and owned-permissions deployment required")
    host = receipt["hosting"]["portalOrigin"].removeprefix("https://")
    addresses = {item[4][0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    expected = receipt["hosting"]["portalPrivateIp"]
    if ipaddress.ip_address(expected) not in ipaddress.ip_network("10.60.5.0/27") or addresses != {expected}:
        raise ValueError("Portal DNS must resolve exclusively to its actual private environment IP")
    verify_access(portal, receipt)
    verify_hosting(manifest, portal, receipt["hosting"], receipt["runtimeImage"], report["foundations"])
    origin = receipt["hosting"]["portalOrigin"]
    with urllib.request.urlopen(origin + "/", timeout=30) as reply:
        if reply.status != 200 or b"process" not in reply.read(1024 * 1024).lower():
            raise ValueError("Actual private dashboard response required")
    try:
        urllib.request.urlopen(origin + "/api/utilities/utility-demo-001/evidence", timeout=30)
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
    else:
        raise ValueError("Unauthenticated evidence query must be denied")
    receipt.update(privateHttpsVerified=True, unauthenticatedDenied=True,
                   readerAssignmentsVerified=True, liveAcceptanceVerified=False)
    environment.write_json(lifecycle.ROOT / ".local" / "evidence-portal-deployment.json", receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["publish", "deploy", "resume-access", "verify-private"])
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--reuse-existing-access", action="store_true")
    args = parser.parse_args()
    try:
        if args.reuse_existing_access and args.operation != "deploy":
            raise ValueError("Existing access reuse applies only to hosting deployment")
        manifest = lifecycle.load_manifest(args.manifest)
        if args.operation == "publish":
            if args.archive is None:
                parser.error("publish requires the trusted tested image archive")
            result = publish(manifest, args.archive)
        elif args.operation in ("deploy", "resume-access"):
            result = deploy(manifest, access_only=args.operation == "resume-access",
                            reuse_existing_access=args.reuse_existing_access)
        else:
            result = verify_private(manifest)
        print(json.dumps(result, indent=2))
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
