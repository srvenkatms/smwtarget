"""On-demand Sentinel compute; exact-scope removal never deletes retained evidence."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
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

import lifecycle
from replacement_pair import AzureRead

ROOT = lifecycle.ROOT
SUB = f"/subscriptions/{lifecycle.SUBSCRIPTION}"
PLATFORM = SUB + "/resourceGroups/rg-swutgt-platform"
DATA = SUB + "/resourceGroups/rg-swutgt-u001-data"
RUNTIME = SUB + "/resourceGroups/rg-swutgt-sentinel-runtime"
WORKSPACE = DATA + "/providers/Microsoft.OperationalInsights/workspaces/law-target-full-d1fe7993eaa1c"
WORKFLOW = RUNTIME + "/providers/Microsoft.Logic/workflows/la-swutgt-sentinel"
WORKFLOW_API = "2019-05-01"
DISPATCH = RUNTIME + "/providers/Microsoft.App/jobs/job-swutgt-sentinel-dispatch"
WORKER = RUNTIME + "/providers/Microsoft.App/containerApps/ca-swutgt-sentinel-worker"
CONFIRMATION = "REMOVE SENTINEL COMPUTE; KEEP ALERTS AND IQ DATA"


def record(directory, name, value):
    path = directory / (name + ".json")
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, allow_nan=False)
    return value


def native_callers(azure):
    native = azure.get(SUB + "/providers/Microsoft.Network/locations/westus3/serviceTags", "2023-11-01")
    if native.get("cloud") != "Public":
        raise ValueError("Current public-Azure service tags required for native Sentinel callbacks")
    services = ("AzureSentinel", "AzureConnectors.WestUS3")
    tags = [item for item in native["values"] if item["name"] in services]
    if len(tags) != 2 or len({item["name"] for item in tags}) != 2:
        raise ValueError("Both exact native Sentinel and managed-connector service tags required")
    networks = [ipaddress.ip_network(prefix) for tag in tags for prefix in tag["properties"]["addressPrefixes"]]
    if not networks or any(not item.is_global or item.prefixlen == 0 for item in networks):
        raise ValueError("Only published global native callback address ranges are admitted")
    prefixes = [str(item) for version in (4, 6)
                for item in ipaddress.collapse_addresses(item for item in networks if item.version == version)]
    if not 1 <= len(prefixes) <= 1000:
        raise ValueError("Published callback ranges exceed the explicit workflow allowlist bound")
    return {"changeNumber": native["changeNumber"], "serviceTags": sorted(tag["name"] for tag in tags),
            "callerCidrs": prefixes}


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
    if monitoring["enabled"] is not False and not (
            monitoring.get("scheduledEnabled") is False
            and monitoring.get("sentinelStorageAccount") == "sttgtyrdoxikwabeak"
            and monitoring["configurationVersion"] == configuration_version):
        raise ValueError("Unrelated periodic Monitoring must remain paused")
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
        "evidencePrincipalId": app["identity"]["principalId"],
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
        "triggerNetwork": native_callers(azure),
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
    network = value.get("triggerNetwork", {})
    if (network.get("serviceTags") != ["AzureConnectors.WestUS3", "AzureSentinel"]
            or not isinstance(network.get("callerCidrs"), list) or not 1 <= len(network["callerCidrs"]) <= 1000
            or any(not ipaddress.ip_network(cidr).is_global or ipaddress.ip_network(cidr).prefixlen == 0
                   for cidr in network["callerCidrs"])):
        raise ValueError("Prepare a new keyless lifecycle directory with a native callback allowlist")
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
    # Do not persist expanded runtime settings or connector authentication material.
    return record(directory, entry + "-deployment", {
        "id": result["id"], "status": result["properties"]["provisioningState"],
        "outputs": result["properties"].get("outputs", {}),
    })


def common():
    return {"allowedTenantId": lifecycle.TENANT, "allowedSubscriptionId": lifecycle.SUBSCRIPTION}


def monitoring_principal(azure, value):
    app = azure.get(PLATFORM + "/providers/Microsoft.App/containerApps/ca-swutgt-evidence", "2025-07-01")
    principal = value["settings"].get("evidencePrincipalId")
    if (app.get("tags", {}).get("managedBy") != "smwtarget"
            or not isinstance(principal, str)
            or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", principal)
            or app.get("identity", {}).get("principalId") != principal):
        raise ValueError("Re-prepare the exact existing Monitoring identity before granting queue or packet access")
    return principal


def blob_request(azure, account, method, name, payload=None):
    sys.path.insert(0, str(ROOT / "site"))
    from target.evidence_query import PrivateConnection
    if account != "sttgtyrdoxikwabeak" or not re.fullmatch(r"sentinel-(?:packages|iq|notifications)/[a-zA-Z0-9/.-]{1,250}", name):
        raise ValueError("Only Target Sentinel private data/history paths are admitted")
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


def publish_archive(azure, directory, archive, build, config_id, client):
    """Publish the exact CI-tested archive without depending on a shared Docker daemon."""
    client = client.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="sentinel-registry-auth-", dir=ROOT / ".local") as auth:
        environment = {**os.environ, "REGCTL_CONFIG": str(Path(auth) / "config.json"),
                       "DOCKER_CONFIG": auth}

        def registry(*args, password=None):
            result = subprocess.run([str(client), *args], input=password, capture_output=True,
                                    text=True, env=environment, timeout=300, check=False)
            if result.returncode:
                raise RuntimeError(
                    f"Private registry {args[0]} failed ({result.returncode}); "
                    "raw authentication output withheld; inspect any publication intent before retrying")
            return result.stdout.strip()

        registry("config", "set", "--docker-cred=false", "--docker-cert=false")
        credential = azure.invoke("acr", "login", "--name", "acrtgtyrdoxikwabeak", "--expose-token")
        if (credential.get("loginServer") != "acrtgtyrdoxikwabeak.azurecr.io"
                or not isinstance(credential.get("accessToken"), str) or not credential["accessToken"]):
            raise ValueError("Exact private registry credential required")
        registry("registry", "login", credential["loginServer"], "--user",
                 "00000000-0000-0000-0000-000000000000", "--pass-stdin",
                 # Windows text-mode CRLF leaves a trailing CR in regctl's token.
                 password=credential["accessToken"])
        target = credential["loginServer"] + "/target-runtime:evidence-" + build["sourceSha"]
        record(directory, "publication-intent", {
            "status": "push-submitted-outcome-unknown", "imageSourceSha": build["sourceSha"],
            "imageId": config_id, "archiveSha256": build["archiveSha256"],
            "registryClientSha256": hashlib.sha256(client.read_bytes()).hexdigest(),
            "limitedListenerVerification": "exact-successful-ci-image",
        })
        registry("image", "import", target, str(archive.resolve(strict=True)))
        digest = registry("image", "digest", target)
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            raise ValueError("Private registry did not return one immutable image digest")
        image = credential["loginServer"] + "/target-runtime@" + digest
        manifest = json.loads(registry("manifest", "get", image, "--platform", "linux/amd64",
                                       "--format", "raw-body"))
        if manifest.get("config", {}).get("digest") != config_id:
            raise ValueError("Published platform configuration differs from the exact tested archive")
        return image


def publish_worker(azure, directory, archive, receipt_path, build_run, *, registry_client=None):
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
    if registry_client is not None:
        image = publish_archive(azure, directory, archive, build, config_id, registry_client)
        return record(directory, "publication", {
            "imageSourceSha": build["sourceSha"], "buildRunId": str(build_run),
            "archiveSha256": build["archiveSha256"], "imageId": config_id, "image": image,
            "privatePublicationVerified": True, "hostingDeployed": False,
            "limitedListenerVerification": "exact-successful-ci-image",
        })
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


def runtime_parameters(directory, value, digest, *, enabled=True):
    bindings = json.loads((directory / "foundation.json").read_text(encoding="utf-8"))["outputs"]
    return {
        **common(), "runtimeApproved": True, "settings": value["settings"],
        "workerIdentity": bindings["workerBinding"]["value"],
        "playbookIdentity": bindings["playbookBinding"]["value"],
        "sentinelPrincipalId": value["sentinelPrincipalId"], "runtimeDigest": digest,
        "callerCidrs": value["triggerNetwork"]["callerCidrs"], "workflowEnabled": enabled,
    }


def workflow_snapshot(workflow):
    properties = workflow["properties"]
    writable = {"state", "definition", "parameters", "accessControl"}
    computed = {"provisioningState", "createdTime", "changedTime", "version", "accessEndpoint",
                "endpointsConfiguration"}
    identity = workflow["identity"]
    expected_identity = DATA + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-swutgt-sentinel-playbook"
    if (workflow.get("id", "").casefold() != WORKFLOW.casefold() or workflow.get("location") != "westus3"
            or workflow.get("tags", {}).get("component") != "sentinel-runtime"
            or set(properties) - writable - computed or not writable <= set(properties)
            or identity.get("type") != "UserAssigned"
            or set(identity.get("userAssignedIdentities", {})) != {expected_identity}):
        raise ValueError("Only the exact owned workflow and supported existing properties may be quiesced")
    return {"location": workflow["location"], "tags": workflow["tags"],
            "identity": {"type": "UserAssigned", "userAssignedIdentities": {expected_identity: {}}},
            "properties": {key: properties[key] for key in writable}}


def quiesce(azure, directory, operation, value):
    workflow = azure.get(WORKFLOW, WORKFLOW_API, missing=True)
    if workflow is None or workflow["properties"]["state"] == "Disabled":
        return
    image = workflow["properties"]["parameters"]["runtimeImage"]["value"]
    if not re.fullmatch(r"acrtgtyrdoxikwabeak\.azurecr\.io/target-runtime@sha256:[a-f0-9]{64}", image):
        raise ValueError("Only the owned pinned runtime may be quiesced")
    parameters = runtime_parameters(directory, value, image.split("@")[1], enabled=False)
    snapshot = workflow_snapshot(workflow)
    parameters.update(quiesceOnly=True, workflowSnapshot=snapshot)
    preview = deploy(azure, operation, "sentinel-runtime", parameters, preview=True)
    for change in preview["changes"]:
        if change["changeType"] in ("Ignore", "NoChange"):
            continue
        if (change["changeType"] != "Modify" or change["resourceId"].casefold() != WORKFLOW.casefold()
                or not change.get("delta")
                or any(item["path"] != "properties.state" for item in change["delta"])
                or change["after"]["properties"]["state"] != "Disabled"):
            raise ValueError("Quiesce would change more than the existing workflow state; removal held")
    deploy(azure, operation, "sentinel-runtime", parameters)
    expected = {**snapshot, "properties": {**snapshot["properties"], "state": "Disabled"}}
    if workflow_snapshot(azure.get(WORKFLOW, WORKFLOW_API)) != expected:
        raise ValueError("Workflow state or retained definition/settings differ; removal held")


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
            result["workflow"] = azure.get(WORKFLOW, WORKFLOW_API, missing=True)
        except TimeoutError:
            result["workflow"] = None
            result["workflowUnavailable"] = {"reason": "workflow-request-timed-out"}
        except urllib.error.HTTPError as error:
            if error.code not in (502, 503, 504):
                raise
            result["workflow"] = None
            result["workflowUnavailable"] = {"reason": "workflow-unavailable", "statusCode": error.code}
        worker = azure.get(WORKER, "2025-07-01", missing=True)
        result["worker"] = None if worker is None else {
            key: worker["properties"].get(key) for key in
            ("provisioningState", "latestRevisionName", "latestReadyRevisionName")}
        delivery = azure.get(DISPATCH, "2025-07-01", missing=True)
        result["dispatchJob"] = None if delivery is None else {
            "provisioningState": delivery["properties"].get("provisioningState"),
            "image": delivery["properties"]["template"]["containers"][0]["image"]}
    return result


def activate(azure, directory, value, digest):
    live = azure.get(WORKER, "2025-07-01")
    expected_image = f"acrtgtyrdoxikwabeak.azurecr.io/target-runtime@{digest}"
    if live["properties"]["template"]["containers"][0]["image"] != expected_image:
        raise ValueError("Only the exact tested/published private worker may be activated")
    delivery = azure.get(DISPATCH, "2025-07-01")
    identities = {identifier.casefold() for identifier in delivery["identity"]["userAssignedIdentities"]}
    allowed = {value["settings"]["pullIdentityId"].casefold(),
               (DATA + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-swutgt-sentinel-playbook").casefold()}
    config = delivery["properties"]["configuration"]
    if (delivery["properties"]["template"]["containers"][0]["image"] != expected_image
            or identities != allowed or config["replicaRetryLimit"] != 0
            or config.get("secrets") or config["triggerType"] != "Manual"):
        raise ValueError("Exact reviewed keyless delivery job required; worker identity/secrets/retries are prohibited")
    deadline = time.monotonic() + 360
    while True:
        result = status(azure)
        worker = result.get("worker")
        workflow, dispatch = result.get("workflow"), result.get("dispatchJob")
        if (workflow and workflow["properties"]["state"] == "Enabled"
                and workflow["properties"]["parameters"]["runtimeImage"]["value"] == expected_image
                and dispatch and dispatch["provisioningState"] == "Succeeded"
                and worker and worker["provisioningState"] == "Succeeded"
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


def drained(azure):
    workflow = azure.get(WORKFLOW, WORKFLOW_API, missing=True)
    job = azure.get(DISPATCH, "2025-07-01", missing=True)
    runs = {"value": []} if workflow is None else azure.get(WORKFLOW + "/runs", WORKFLOW_API)
    executions = {"value": []} if job is None else azure.get(DISPATCH + "/executions", "2025-07-01")
    for inventory, terminal in (
            (runs, {"Succeeded", "Failed", "Cancelled", "TimedOut", "Aborted", "Skipped"}),
            (executions, {"Succeeded", "Failed", "Stopped"})):
        if (not isinstance(inventory.get("value"), list) or inventory.get("nextLink")
                or any(item["properties"]["status"] not in terminal for item in inventory["value"])):
            raise ValueError("History is paginated or work is in flight; export/drain before removal")
    return runs["value"], executions["value"]


def down(azure, directory, confirmation):
    if confirmation != CONFIRMATION:
        raise ValueError("Exact compute-only removal confirmation required")
    value = load(directory)
    before = status(azure)
    if not before["runtimePresent"]:
        raise ValueError("No disposable Sentinel runtime found; no delete issued")
    operation = directory / ("down-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    operation.mkdir()
    automation(azure, operation, False)
    quiesce(azure, directory, operation, value)
    completed_runs, executions = drained(azure)
    for run in completed_runs:
        actions = azure.get(WORKFLOW + f"/runs/{run['name']}/actions", WORKFLOW_API)
        if not isinstance(actions.get("value"), list) or actions.get("nextLink"):
            raise ValueError("Complete workflow actions export required before removing host history")
        retain_history(azure, value["settings"]["storageAccount"], run["name"], {"run": run, "actions": actions})
    retain_history(azure, value["settings"]["storageAccount"], "dispatch-executions", {"executions": executions})
    latest_runs, latest_executions = drained(azure)
    if ({item["id"] for item in latest_runs} != {item["id"] for item in completed_runs}
            or {item["id"] for item in latest_executions} != {item["id"] for item in executions}):
        raise ValueError("Workflow/job history changed during export; inspect before removal")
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
                                         "automationDisabled": True, "dispatchHistoryRetained": True,
                                         "e2eVerified": False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "foundation", "publish", "preview", "up", "resume", "status", "down",
                                              "monitoring"))
    parser.add_argument("--cli-python", type=Path, required=True)
    parser.add_argument("--azure-config", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--publication", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--build-receipt", type=Path)
    parser.add_argument("--build-run")
    parser.add_argument("--registry-client", type=Path,
                        help="Explicit trusted regctl binary for daemonless publication of the exact CI-tested archive")
    parser.add_argument("--configuration-version", type=int)
    parser.add_argument("--configuration-sha256")
    parser.add_argument("--approve-costs", action="store_true")
    parser.add_argument("--enable-monitoring", action="store_true",
                        help="Explicitly activate Sentinel-event-only Monitoring; regular periodic work stays paused")
    parser.add_argument("--confirmation")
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
        result = down(azure, directory, args.confirmation)
    elif args.operation == "publish":
        if not all((args.archive, args.build_receipt, args.build_run)):
            parser.error("publish requires the tested GitHub archive, build receipt and exact successful run ID")
        result = publish_worker(azure, directory, args.archive, args.build_receipt, args.build_run,
                                registry_client=args.registry_client)
    elif args.operation == "resume":
        if args.publication is None:
            parser.error("resume requires the exact tested private image publication receipt")
        operation = directory / ("resume-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        operation.mkdir()
        result = activate(azure, operation, load(directory), publication(args.publication))
    elif args.operation == "monitoring":
        if args.publication is None:
            parser.error("Monitoring wiring requires the exact tested private image publication receipt")
        import evidence_portal

        value = load(directory)
        monitoring_principal(azure, value)
        publication(args.publication)
        published = json.loads(args.publication.read_text(encoding="utf-8"))
        published["sourceSha"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        operation = directory / ("monitoring-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        result = evidence_portal.rollout_current_generation(
            azure, operation, published, sentinel_settings=value["settings"], enable_sentinel=args.enable_monitoring)
    else:
        value = load(directory)
        operation = directory / (args.operation + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        operation.mkdir()
        if args.operation == "foundation":
            monitoring_principal(azure, value)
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
            parameters = runtime_parameters(directory, value, digest)
            deploy(azure, operation, "sentinel-runtime", parameters, preview=True)
            if args.operation == "preview":
                result = {"previewOnly": True, "e2eVerified": False}
            else:
                if not args.approve_costs:
                    parser.error("up requires explicit --approve-costs for the worker and keyless delivery runtime")
                deploy(azure, operation, "sentinel-runtime", parameters)
                result = activate(azure, operation, value, digest)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
