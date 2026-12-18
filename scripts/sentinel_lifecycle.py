"""On-demand Sentinel compute; exact-scope removal never deletes retained evidence."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import zipfile

import lifecycle
from replacement_pair import AzureRead

ROOT = lifecycle.ROOT
SUB = f"/subscriptions/{lifecycle.SUBSCRIPTION}"
PLATFORM = SUB + "/resourceGroups/rg-swutgt-platform"
DATA = SUB + "/resourceGroups/rg-swutgt-u001-data"
RUNTIME = SUB + "/resourceGroups/rg-swutgt-sentinel-runtime"
WORKSPACE = DATA + "/providers/Microsoft.OperationalInsights/workspaces/law-target-full-d1fe7993eaa1c"
SITE = RUNTIME + "/providers/Microsoft.Web/sites/la-swutgt-sentinel"
WORKFLOW = SITE + "/hostruntime/runtime/webhooks/workflow/api/management/workflows/sentinel-intake"
WORKER = RUNTIME + "/providers/Microsoft.App/containerApps/ca-swutgt-sentinel-worker"
CONFIRMATION = "REMOVE SENTINEL COMPUTE; KEEP ALERTS AND IQ DATA"


def record(directory, name, value):
    path = directory / (name + ".json")
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, allow_nan=False)
    return value


def package():
    stream = io.BytesIO()
    directory = ROOT / "infra" / "sentinel-playbook"
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(directory.rglob("*.json")):
            relative = path.relative_to(directory).as_posix()
            json.loads(path.read_text(encoding="utf-8"))
            info = zipfile.ZipInfo(relative, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes())
    return stream.getvalue()


def scoped(azure):
    account = azure.invoke("account", "show")
    if account["id"] != lifecycle.SUBSCRIPTION or account["tenantId"] != lifecycle.TENANT:
        raise ValueError("Exact Target tenant/subscription required")


def prepare(azure, directory, configuration_version, configuration_sha256):
    if (type(configuration_version) is not int or not 1 <= configuration_version <= 2_147_483_647
            or not isinstance(configuration_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", configuration_sha256)):
        raise ValueError("An explicit reviewed published policy version/hash is required")
    scoped(azure)
    app = azure.get(PLATFORM + "/providers/Microsoft.App/containerApps/ca-swutgt-evidence", "2025-07-01")
    properties = app["properties"]
    if (app.get("tags", {}).get("managedBy") != "smwtarget"
            or properties["latestReadyRevisionName"] != properties["latestRevisionName"]):
        raise ValueError("Owned ready private evidence app required")
    env = {item["name"]: item["value"] for item in properties["template"]["containers"][0]["env"]}
    monitoring = json.loads(env["EVIDENCE_MONITORING_RUNTIME"])
    if monitoring["enabled"] is not False:
        raise ValueError("Unrelated global Monitoring must remain paused")
    registry = properties["configuration"]["registries"][0]
    storage, cosmos = "sttgtyrdoxikwabeak", "cosmos-target-yrdoxikwabeak"
    for kind, name in (("Microsoft.Storage/storageAccounts", storage),
                       ("Microsoft.DocumentDB/databaseAccounts", cosmos)):
        resource = azure.get(DATA + f"/providers/{kind}/{name}", "2023-05-01" if "Storage" in kind else "2024-05-15")
        if (resource.get("tags", {}).get("managedBy") != "smwtarget"
                or resource["properties"]["publicNetworkAccess"].lower() != "disabled"):
            raise ValueError("Retained IQ storage must remain private and Target-owned")
    subnet = azure.get(PLATFORM + "/providers/Microsoft.Network/virtualNetworks/vnet-cloud/subnets/snet-evidence",
                       "2023-11-01")
    if subnet["properties"]["addressPrefix"] != "10.60.5.0/27":
        raise ValueError("Existing isolated worker environment differs")
    settings = {
        "storageAccount": storage, "cosmosAccount": cosmos,
        "workspaceName": WORKSPACE.rsplit("/", 1)[-1], "workspaceResourceId": WORKSPACE,
        "ruleId": WORKSPACE + "/providers/Microsoft.SecurityInsights/alertRules/cc350529-ac4a-5943-9c92-5922b5d79f58",
        "communicationName": "acs-swutgt-dlxxjyctu7epe",
        "emailEndpoint": monitoring["emailEndpoint"], "senderAddress": monitoring["senderAddress"],
        "environmentId": properties["environmentId"], "pullIdentityId": registry["identity"],
        "registryName": registry["server"].split(".")[0],
        "workerSettings": {
            "storageAccount": storage, "cosmosEndpoint": env["EVIDENCE_IQ_COSMOS_ENDPOINT"],
            "workspaceId": env["EVIDENCE_WORKSPACE_ID"],
            "reviews": json.loads(env.get("EVIDENCE_MONITORING_CONTEXT_REVIEWS", "{}")),
            "knowledge": json.loads(env.get("EVIDENCE_MONITORING_KNOWLEDGE", "{}")),
            "worker": {
                "configurationVersion": configuration_version,
                "configurationSha256": configuration_sha256,
                "settleSeconds": 120,
            },
        },
    }
    publisher = azure.invoke("rest", "--method", "get", "--url",
                             "https://graph.microsoft.com/v1.0/me?$select=id")["id"]
    response = azure.invoke("rest", "--method", "get", "--url",
                            "https://graph.microsoft.com/v1.0/servicePrincipals?"
                            "$filter=appId%20eq%20'98785600-1bb7-4fb9-b9fa-19afe2c8a360'")
    if "@odata.nextLink" in response:
        raise ValueError("Exact unpaginated Sentinel principal lookup required")
    principals = response["value"]
    if len(principals) != 1 or principals[0]["displayName"] != "Azure Security Insights":
        raise ValueError("Exact Microsoft Sentinel service principal required; no tenant principal creation")
    value = {
        "tenantId": lifecycle.TENANT, "subscriptionId": lifecycle.SUBSCRIPTION,
        "preparedAt": datetime.now(timezone.utc).isoformat(), "settings": settings,
        "publisherObjectId": publisher, "sentinelPrincipalId": principals[0]["id"],
        "evidenceRevision": properties["latestReadyRevisionName"],
        "retained": [WORKSPACE, DATA + "/providers/Microsoft.Storage/storageAccounts/" + storage,
                     DATA + "/providers/Microsoft.DocumentDB/databaseAccounts/" + cosmos],
        "disposableComputeGroup": RUNTIME,
    }
    directory.mkdir(parents=True, exist_ok=False)
    return record(directory, "prepared", value)


def load(directory):
    value = json.loads((directory / "prepared.json").read_text(encoding="utf-8"))
    if (value.get("tenantId") != lifecycle.TENANT or value.get("subscriptionId") != lifecycle.SUBSCRIPTION
            or value.get("disposableComputeGroup") != RUNTIME
            or value["settings"]["workspaceResourceId"] != WORKSPACE
            or value["settings"]["storageAccount"] != "sttgtyrdoxikwabeak"
            or value["settings"]["cosmosAccount"] != "cosmos-target-yrdoxikwabeak"):
        raise ValueError("Prepared scope differs; no deployment or deletion allowed")
    return value


def deploy(azure, directory, entry, parameters, *, preview=False):
    scoped(azure)
    parameter_path = directory / f"{entry}-{'preview' if preview else 'deployment'}-parameters.json"
    with parameter_path.open("x", encoding="utf-8") as output:
        json.dump({"parameters": {key: {"value": value} for key, value in parameters.items()}}, output)
    args = [
        "deployment", "sub", "what-if" if preview else "create",
        "--name", entry, "--location", "westus3",
        "--template-file", str(lifecycle.bicep_template(entry)), "--parameters", "@" + str(parameter_path),
    ]
    if preview:
        args += ["--result-format", "FullResourcePayloads", "--no-pretty-print"]
    result = azure.invoke(*args, timeout=900)
    if preview:
        if result.get("status") != "Succeeded" or result.get("error"):
            raise RuntimeError("Sentinel preview failed; no resources deployed")
        changes = result.get("changes")
        if not isinstance(changes, list):
            raise ValueError("Complete preview changes required")
        summary = [{"resourceId": item["resourceId"], "changeType": item["changeType"]} for item in changes]
        record(directory, entry + "-preview", {"status": result["status"], "changes": summary})
        # A narrowly scoped source template is required; prohibit writes to the original resources themselves.
        protected = {WORKSPACE.lower(),
                     (DATA + "/providers/Microsoft.Storage/storageAccounts/sttgtyrdoxikwabeak").lower(),
                     (DATA + "/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-target-yrdoxikwabeak").lower(),
                     (PLATFORM + "/providers/Microsoft.App/containerApps/ca-swutgt-evidence").lower()}
        for change in changes:
            if change["changeType"] in ("Ignore", "NoChange"):
                continue
            identifier = change["resourceId"].lower()
            if (identifier == RUNTIME.lower() and change["changeType"] in ("Create", "Modify")
                    and change.get("after", {}).get("tags") == {
                        "managedBy": "smwtarget", "environment": "swutgt-phase1", "component": "sentinel-runtime"}):
                continue
            if (change["changeType"] not in ("Create", "Modify", "Deploy") or identifier in protected
                    or not any(identifier.startswith(prefix.lower() + "/") for prefix in (RUNTIME, PLATFORM, DATA))):
                raise ValueError(f"Sentinel preview attempts an out-of-scope change: {change['changeType']} {change['resourceId']}")
        return result
    if result["properties"]["provisioningState"] != "Succeeded":
        raise RuntimeError("Sentinel deployment did not succeed; inspect before retry")
    # Do not persist expanded app settings, host storage keys or connector authentication material.
    return record(directory, entry + "-deployment", {
        "id": result["id"], "status": result["properties"]["provisioningState"],
        "outputs": result["properties"].get("outputs", {}),
    })


def common():
    return {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION}


def blob_request(azure, account, method, name, payload=None):
    sys.path.insert(0, str(ROOT / "site"))
    from target.evidence_query import PrivateConnection
    if account != "sttgtyrdoxikwabeak" or not re.fullmatch(r"sentinel-(?:packages|iq|notifications)/[a-zA-Z0-9/.-]{1,250}", name):
        raise ValueError("Only Target Sentinel package/history paths are admitted")
    if method not in ("GET", "PUT") or (name.startswith("sentinel-notifications/") and method != "GET"):
        raise ValueError("Notification outcomes are read-only to the operator")
    connection = PrivateConnection(account + ".blob.core.windows.net", timeout=30, context=ssl.create_default_context())
    try:
        # Acquire the CLI token before opening a short-lived network connection.
        token = azure.invoke("account", "get-access-token", "--scope", "https://storage.azure.com/.default")
        if token["tenant"] != lifecycle.TENANT:
            raise ValueError("Unexpected storage token tenant")
        connection.connect()
        connection.request(method, "/" + name, body=payload, headers={
            "Authorization": "Bearer " + token["accessToken"], "x-ms-version": "2023-11-03",
            **({"x-ms-blob-type": "BlockBlob", "If-None-Match": "*"} if method == "PUT" else {}),
        })
        response = connection.getresponse()
        raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError("Bounded package/history response required")
        return response.status, raw
    finally:
        connection.close()


def upload_package(azure, settings):
    raw = package()
    digest = hashlib.sha256(raw).hexdigest()
    name = f"sentinel-packages/{digest}.zip"
    status, _ = blob_request(azure, settings["storageAccount"], "PUT", name, raw)
    if status not in (201, 409, 412):
        raise RuntimeError(f"Package upload returned HTTP {status}; no blind replay")
    status, actual = blob_request(azure, settings["storageAccount"], "GET", name)
    if status != 200 or actual != raw:
        raise RuntimeError("Immutable deployed playbook package cannot be verified")
    return digest


def tested_source(source, build_run):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if not isinstance(source, str) or not re.fullmatch(r"[a-f0-9]{40}", source):
        raise ValueError("An exact tested runtime source commit is required")
    if not re.fullmatch(r"[1-9][0-9]{0,19}", str(build_run)):
        raise ValueError("An exact GitHub build run is required")
    if subprocess.check_output(["git", "diff", source, head, "--", "site"], cwd=ROOT):
        raise ValueError("Published runtime does not include the current Sentinel worker")
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all", "--", "site"], cwd=ROOT):
        raise ValueError("Worker source must be committed and match the tested image")
    build = json.loads(subprocess.check_output([
        "gh", "run", "view", str(build_run), "--repo", "srvenkatms/smwtarget",
        "--json", "headSha,status,conclusion"], cwd=ROOT, text=True))
    if (build["headSha"] != source or build["status"] != "completed"
            or build["conclusion"] != "success"):
        raise ValueError("The exact runtime image build must have succeeded")


def publication(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    if (value.get("privatePublicationVerified") is not True
            or not re.fullmatch(r"acrtgtyrdoxikwabeak\.azurecr\.io/target-runtime@sha256:[a-f0-9]{64}", value.get("image", ""))):
        raise ValueError("An exact tested, privately published immutable runtime receipt is required")
    tested_source(value["imageSourceSha"], value["buildRunId"])
    return value["image"].split("@")[1]


def publish_worker(azure, directory, archive, receipt_path, build_run):
    from verify_evidence_image import archive_config_id
    import images
    import verify

    load(directory)
    if (directory / "publication.json").exists():
        raise ValueError("Sentinel publication already recorded; inspect it rather than replaying")
    if (directory / "publication-intent.json").exists():
        raise ValueError("Previous private push outcome may be unknown; inspect the registry before any replay")
    build = json.loads(receipt_path.read_text(encoding="utf-8"))
    if (build.get("limitedListenerVerified") is not True or build.get("registryPublished") is not False
            or build.get("azureDeployed") is not False):
        raise ValueError("An unmodified tested GitHub image-build receipt is required")
    tested_source(build["sourceSha"], build_run)
    config_id = archive_config_id(archive, build["archiveSha256"], build["imageId"])
    scoped(azure)
    registry = azure.get(DATA + "/providers/Microsoft.ContainerRegistry/registries/acrtgtyrdoxikwabeak",
                         "2023-07-01")
    props = registry["properties"]
    hosts = props.get("dataEndpointHostNames")
    if (registry.get("tags", {}).get("managedBy") != "smwtarget"
            or props.get("publicNetworkAccess") != "Disabled" or props.get("dataEndpointEnabled") is not True
            or not isinstance(hosts, list) or not hosts
            or any(not re.fullmatch(r"acrtgtyrdoxikwabeak\.[a-z0-9]+\.data\.azurecr\.io", host) for host in hosts)):
        raise ValueError("Owned private registry with exact dedicated data endpoints required")
    for host in ["acrtgtyrdoxikwabeak.azurecr.io", *hosts]:
        verify.private_endpoint("https://" + host)
    docker_host = os.environ.get("DOCKER_HOST") or subprocess.check_output(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], text=True).strip()
    if not docker_host.startswith("npipe:"):
        raise ValueError("Approved local Windows Docker engine required")
    subprocess.run(["docker", "image", "load", "--input", str(archive)], check=True, timeout=180)
    loaded = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}",
                                      "target-runtime:build"], text=True).strip()
    if loaded not in (config_id, build["imageId"]):
        raise ValueError("Loaded image differs from the verified build archive")
    subprocess.run([
        sys.executable, str(ROOT / "scripts" / "verify_evidence_image.py"), "--image", loaded,
        "--archive", str(archive), "--archive-sha256", build["archiveSha256"],
        "--build-image-id", build["imageId"],
    ], check=True, timeout=120)
    previous = {key: os.environ.get(key) for key in ("DOCKER_CONFIG", "DOCKER_HOST")}
    with tempfile.TemporaryDirectory(prefix="sentinel-docker-auth-", dir=ROOT / ".local") as auth:
        try:
            os.environ["DOCKER_CONFIG"], os.environ["DOCKER_HOST"] = auth, docker_host
            record(directory, "publication-intent", {
                "status": "push-submitted-outcome-unknown", "imageSourceSha": build["sourceSha"],
                "buildRunId": str(build_run), "imageId": loaded, "archiveSha256": build["archiveSha256"],
            })
            image = images.publish_hmi_runtime("acrtgtyrdoxikwabeak.azurecr.io", build["sourceSha"],
                                               tag_prefix="evidence", image=loaded)
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    return record(directory, "publication", {
        "imageSourceSha": build["sourceSha"], "buildRunId": str(build_run),
        "archiveSha256": build["archiveSha256"], "imageId": loaded, "image": image,
        "privatePublicationVerified": True, "hostingDeployed": False,
    })


def automation(azure, directory, enabled):
    return deploy(azure, directory, "sentinel-automation", {
        **common(), "automationApproved": True, "enabled": enabled,
    })


def status(azure):
    scoped(azure)
    runtime = azure.get(RUNTIME, "2024-03-01", missing=True)
    rules = azure.get(WORKSPACE + "/providers/Microsoft.SecurityInsights/automationRules", "2024-03-01")
    if "nextLink" in rules:
        raise ValueError("Complete automation rule inventory required")
    result = {"runtimePresent": runtime is not None, "automationRules": rules["value"],
              "observedAt": datetime.now(timezone.utc).isoformat(), "e2eVerified": False}
    if runtime:
        if runtime.get("tags", {}).get("component") != "sentinel-runtime":
            raise ValueError("Runtime group is not the owned disposable Sentinel group")
        try:
            result["workflow"] = azure.get(WORKFLOW, "2018-11-01", missing=True)
        except TimeoutError:
            result["workflow"] = None
            result["workflowUnavailable"] = {"reason": "host-runtime-request-timed-out"}
        except urllib.error.HTTPError as error:
            if error.code == 400:
                body = json.loads(error.read(64000))
                if (body.get("Code") != "BadRequest"
                        or body.get("Message") != "Encountered an error (ServiceUnavailable) from host runtime."):
                    raise
            elif error.code not in (502, 503, 504):
                raise
            result["workflow"] = None
            result["workflowUnavailable"] = {"reason": "host-runtime-not-ready", "statusCode": error.code}
        worker = azure.get(WORKER, "2025-07-01", missing=True)
        result["worker"] = None if worker is None else {
            key: worker["properties"].get(key) for key in
            ("provisioningState", "latestRevisionName", "latestReadyRevisionName")}
    return result


def host_storage(azure, *, existing_only=False):
    inventory = azure.get(RUNTIME + "/resources", "2021-04-01", missing=existing_only)
    if inventory is None:
        return None
    if not isinstance(inventory.get("value"), list) or inventory.get("nextLink"):
        raise ValueError("Complete runtime resource inventory required")
    accounts = [item for item in inventory["value"]
                if item["type"].casefold() == "microsoft.storage/storageaccounts"]
    if not accounts and existing_only:
        return None
    if (len(accounts) != 1 or not re.fullmatch(r"stswutsen[a-z0-9]{13}", accounts[0]["name"])
            or accounts[0]["id"].casefold() != (
                RUNTIME + "/providers/Microsoft.Storage/storageAccounts/" + accounts[0]["name"]).casefold()):
        raise ValueError("Exact single disposable host storage account required")
    account = azure.get(accounts[0]["id"], "2023-05-01")
    if (account.get("tags", {}).get("managedBy") != "smwtarget"
            or account.get("tags", {}).get("component") != "sentinel-runtime"
            or account["properties"].get("publicNetworkAccess") != "Disabled"):
        raise ValueError("Owned private host storage required")
    return account


def require_host_auth(azure, *, existing_only=False):
    account = host_storage(azure, existing_only=existing_only)
    if account is not None and account["properties"].get("allowSharedKeyAccess") is not True:
        raise RuntimeError(
            "Logic Apps host storage disallows shared-key authentication. Check inherited governance policy; "
            "no policy exemption is applied automatically. Automation remains disabled. "
            "An empty failed bootstrap can be removed with down --abort-empty-bootstrap.")


def activate(azure, directory, value, digest):
    require_host_auth(azure)
    live = azure.get(WORKER, "2025-07-01")
    expected_image = f"acrtgtyrdoxikwabeak.azurecr.io/target-runtime@{digest}"
    if live["properties"]["template"]["containers"][0]["image"] != expected_image:
        raise ValueError("Only the exact tested/published private worker may be activated")
    deadline = time.monotonic() + 360
    while True:
        result = status(azure)
        worker = result.get("worker")
        if (result.get("workflow") and worker and worker["provisioningState"] == "Succeeded"
                and worker["latestRevisionName"] == worker["latestReadyRevisionName"]):
            source = hashlib.sha256(
                (ROOT / "site" / "target" / "sentinel_worker.py").read_text(encoding="utf-8").encode()
            ).hexdigest()
            policy = value["settings"]["workerSettings"]["worker"]["configurationSha256"]
            code, raw = blob_request(azure, value["settings"]["storageAccount"], "GET",
                                     f"sentinel-iq/runtime/{policy}-{source}.json")
            if code == 200:
                binding = json.loads(raw)
                if (binding["workerSourceSha256"] != source
                        or binding["configurationSha256"] != policy
                        or binding["contextApprovalVerified"] is not True):
                    raise ValueError("Worker startup evidence differs from the reviewed source/configuration")
                record(directory, "worker-binding", binding)
                break
            if code != 404:
                raise RuntimeError(f"Worker binding read failed: HTTP {code}; automation held disabled")
        if time.monotonic() >= deadline:
            raise RuntimeError("Workflow/worker readiness not confirmed; automation stays disabled")
        time.sleep(15)
    automation(azure, directory, True)
    return record(directory, "ready", status(azure))


def without_signed_links(value):
    if isinstance(value, dict):
        return {key: without_signed_links(item) for key, item in value.items()
                if key not in ("inputsLink", "outputsLink", "contentLink")}
    if isinstance(value, list):
        return [without_signed_links(item) for item in value]
    return value


def retain_history(azure, account, name, value):
    payload = json.dumps(without_signed_links(value), sort_keys=True, allow_nan=False).encode()
    path = f"sentinel-iq/playbook-history/{name}/{hashlib.sha256(payload).hexdigest()}.json"
    code, _ = blob_request(azure, account, "PUT", path, payload)
    if code not in (201, 409, 412):
        raise RuntimeError("Playbook history export failed; compute removal held")
    code, saved = blob_request(azure, account, "GET", path)
    if code != 200 or saved != payload:
        raise RuntimeError("Playbook history export cannot be verified; compute removal held")
    return path


def empty_bootstrap(azure, before):
    if before.get("workflow") is not None or not before.get("workflowUnavailable") or before["automationRules"]:
        raise ValueError("Empty-bootstrap removal requires an unavailable host and no automation rules")
    account = host_storage(azure)
    if account["properties"].get("allowSharedKeyAccess") is not False:
        raise ValueError("Empty-bootstrap exception requires a confirmed storage-authentication block")
    proof = {"observedAt": datetime.now(timezone.utc).isoformat(), "hostStorageId": account["id"],
             "sharedKeyAccess": False, "workflowHistoryApiAvailable": False, "inventories": {}}
    for service, kind in (("blobServices", "containers"), ("queueServices", "queues"), ("tableServices", "tables")):
        inventory = azure.get(account["id"] + f"/{service}/default/{kind}", "2023-05-01")
        if inventory.get("value") != [] or inventory.get("nextLink"):
            raise ValueError("Host storage is nonempty or its inventory is incomplete; removal held")
        proof["inventories"][kind] = inventory
    share = azure.get(account["id"] + "/fileServices/default/shares/la-swutgt-sentinel",
                      "2023-05-01", query={"$expand": "stats"})
    usage = share.get("properties", {}).get("shareUsageBytes")
    if type(usage) is not int or usage != 0:
        raise ValueError("Host content share has data or unknown usage; removal held")
    proof["shareUsageBytes"] = 0
    return proof


def down(azure, directory, confirmation, *, abort_empty_bootstrap=False):
    if confirmation != CONFIRMATION:
        raise ValueError("Exact compute-only removal confirmation required")
    value = load(directory)
    before = status(azure)
    if not before["runtimePresent"]:
        raise ValueError("No disposable Sentinel runtime found; no delete issued")
    operation = directory / ("down-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    operation.mkdir()
    bootstrap_proof = None
    if abort_empty_bootstrap:
        proof = empty_bootstrap(azure, before)
        bootstrap_proof = retain_history(azure, value["settings"]["storageAccount"], "empty-bootstrap", proof)
        latest = status(azure)
        if latest.get("workflow") is not None or not latest.get("workflowUnavailable") or latest["automationRules"]:
            raise ValueError("Runtime readiness/automation changed; removal held")
        record(operation, "empty-bootstrap-proof", proof)
        completed_runs = []
    else:
        automation(azure, operation, False)
        runs = azure.get(WORKFLOW + "/runs", "2018-11-01")
        terminal = {"Succeeded", "Failed", "Cancelled", "TimedOut", "Aborted", "Skipped"}
        if (not isinstance(runs.get("value"), list) or runs.get("nextLink")
                or any(item["properties"]["status"] not in terminal for item in runs["value"])):
            raise ValueError("Workflow history is paginated or a run is in flight; export/drain before removal")
        completed_runs = runs.get("value", [])
    for run in completed_runs:
        actions = azure.get(WORKFLOW + f"/runs/{run['name']}/actions", "2018-11-01")
        if not isinstance(actions.get("value"), list) or actions.get("nextLink"):
            raise ValueError("Complete workflow actions export required before removing host history")
        retain_history(azure, value["settings"]["storageAccount"], run["name"], {"run": run, "actions": actions})
    record(operation, "before", without_signed_links(before))
    azure.invoke("group", "delete", "--name", "rg-swutgt-sentinel-runtime", "--yes", timeout=900)
    after = status(azure)
    if after["runtimePresent"]:
        raise RuntimeError("Sentinel compute group removal is not confirmed")
    for resource_id in value["retained"]:
        resource = azure.get(resource_id, "2023-09-01" if resource_id == WORKSPACE
                             else "2023-05-01" if "/Microsoft.Storage/" in resource_id else "2024-05-15")
        if resource.get("tags", {}).get("managedBy") != "smwtarget":
            raise RuntimeError("Retained data resource ownership could not be verified")
    return record(operation, "removed", {"runtimeRemoved": True, "retainedDataResourcesVerified": True,
                                         "automationDisabled": True, "emptyBootstrapProof": bootstrap_proof,
                                         "e2eVerified": False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "foundation", "publish", "preview", "up", "resume", "status", "down"))
    parser.add_argument("--cli-python", type=Path, required=True)
    parser.add_argument("--azure-config", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--publication", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--build-receipt", type=Path)
    parser.add_argument("--build-run")
    parser.add_argument("--configuration-version", type=int)
    parser.add_argument("--configuration-sha256")
    parser.add_argument("--approve-costs", action="store_true")
    parser.add_argument("--confirmation")
    parser.add_argument("--abort-empty-bootstrap", action="store_true")
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not directory.is_relative_to(ROOT / ".local"):
        parser.error("Receipts must stay inside this worktree's .local directory")
    os.environ["AZURE_CONFIG_DIR"] = str(args.azure_config.resolve(strict=True))
    azure = AzureRead(args.cli_python.resolve(strict=True))
    if args.operation == "prepare":
        result = prepare(azure, directory, args.configuration_version, args.configuration_sha256)
    elif args.operation == "status":
        result = status(azure)
    elif args.operation == "down":
        result = down(azure, directory, args.confirmation, abort_empty_bootstrap=args.abort_empty_bootstrap)
    elif args.operation == "publish":
        if not all((args.archive, args.build_receipt, args.build_run)):
            parser.error("publish requires the tested GitHub archive, build receipt and exact successful run ID")
        result = publish_worker(azure, directory, args.archive, args.build_receipt, args.build_run)
    elif args.operation == "resume":
        if args.publication is None:
            parser.error("resume requires the exact tested private image publication receipt")
        operation = directory / ("resume-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        operation.mkdir()
        result = activate(azure, operation, load(directory), publication(args.publication))
    else:
        value = load(directory)
        operation = directory / (args.operation + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        operation.mkdir()
        if args.operation == "foundation":
            identity_parameters = {**common(), "integrationApproved": True}
            deploy(azure, operation, "sentinel-identities", identity_parameters, preview=True)
            identity_result = deploy(azure, operation, "sentinel-identities", identity_parameters)["outputs"]
            parameters = {**common(), "integrationApproved": True,
                          "publisherObjectId": value["publisherObjectId"], "settings": value["settings"],
                          "workerIdentity": identity_result["workerIdentity"]["value"],
                          "playbookIdentity": identity_result["playbookIdentity"]["value"]}
            deploy(azure, operation, "sentinel-foundation", parameters, preview=True)
            result = deploy(azure, operation, "sentinel-foundation", parameters)
            if (directory / "foundation.json").exists():
                previous = json.loads((directory / "foundation.json").read_text(encoding="utf-8"))
                if previous["outputs"] != result["outputs"]:
                    raise ValueError("Retained identity bindings changed; prepare a new reviewed lifecycle directory")
            else:
                record(directory, "foundation", result)
        else:
            if args.publication is None:
                parser.error("The exact tested private image publication receipt is required")
            digest = publication(args.publication)
            bindings = json.loads((directory / "foundation.json").read_text(encoding="utf-8"))["outputs"]
            sha = hashlib.sha256(package()).hexdigest()
            parameters = {
                **common(), "runtimeApproved": True, "settings": value["settings"],
                "workerIdentity": bindings["workerBinding"]["value"],
                "playbookIdentity": bindings["playbookBinding"]["value"],
                "sentinelPrincipalId": value["sentinelPrincipalId"], "packageSha256": sha,
                "runtimeDigest": digest,
            }
            if args.operation == "up":
                require_host_auth(azure, existing_only=True)
            deploy(azure, operation, "sentinel-runtime", parameters, preview=True)
            if args.operation == "preview":
                result = {"previewOnly": True, "e2eVerified": False}
            else:
                if not args.approve_costs:
                    parser.error("up requires explicit --approve-costs; stopping a Standard app does not stop plan billing")
                if upload_package(azure, value["settings"]) != sha:
                    raise ValueError("Playbook package changed after preview")
                deploy(azure, operation, "sentinel-runtime", parameters)
                result = activate(azure, operation, value, digest)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
