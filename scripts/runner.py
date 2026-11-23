"""Owner-authorized temporary runner controller; never opens public Target data access."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import time
from urllib.parse import urlsplit

import environment
import lifecycle
import runner_guest

GROUP = lifecycle.GROUPS[2]
REPO = "srvenkatms/smwtarget"
MAX_ARCHIVE = 8 * 1024 ** 3


def reference():
    parts = [os.environ.get(key, "") for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")]
    if any(not re.fullmatch(r"[1-9][0-9]{0,17}", part) for part in parts):
        raise ValueError("Current immutable GitHub run ID and attempt required")
    value = "-".join(parts)
    if len(value) > 30:
        raise ValueError("Run reference exceeds the reviewed Azure naming bound")
    return value


def runner_name():
    return f"target-private-{reference()}"


def names():
    return {
        "Microsoft.Compute/virtualMachines": f"vm-tgt-runner-{reference()}",
        "Microsoft.Network/networkInterfaces": f"nic-tgt-runner-{reference()}",
        "Microsoft.Compute/disks": f"osdisk-tgt-runner-{reference()}",
    }


def github(method, suffix):
    args = ["gh", "api", "--method", method, f"repos/{REPO}/actions/runners{suffix}"]
    return json.loads(lifecycle.run(args) or "null")


def runners():
    pages = json.loads(lifecycle.run([
        "gh", "api", "--paginate", "--slurp", f"repos/{REPO}/actions/runners?per_page=100"]))
    if not isinstance(pages, list) or not pages or any(
            not isinstance(page, dict) or not isinstance(page.get("runners"), list) for page in pages):
        raise RuntimeError("Incomplete GitHub runner inventory")
    return [runner for page in pages for runner in page["runners"]]


def matching_runners():
    matches = [item for item in runners() if item.get("name") == runner_name()]
    for item in matches:
        if (type(item.get("id")) is not int or item["id"] <= 0
                or runner_name() not in {label.get("name") for label in item.get("labels", [])}):
            raise RuntimeError("Runner name matched without exact current-run ID/label ownership")
    if len(matches) > 1:
        raise RuntimeError("Ambiguous duplicate run-specific GitHub runners; no unregister attempted")
    return matches


def private_hosts(foundation):
    hosts = {"api.loganalytics.azure.com"}
    fields = {
        "registry": (".azurecr.io", [foundation.get("registry")]),
        "storageUrl": (".blob.core.windows.net", [foundation.get("storageUrl")]),
        "cosmosUrl": (".documents.azure.com", [foundation.get("cosmosUrl")]),
        "searchUrl": (".search.windows.net", [foundation.get("searchUrl")]),
        "dceEndpoint": (".ingest.monitor.azure.com", [foundation.get("dceEndpoint")]),
        "runtimeVaultUrl": (".vault.azure.net", [foundation.get("runtimeVaultUrl")]),
        "registryDataEndpoints": (".data.azurecr.io", foundation.get("registryDataEndpoints")),
        "cosmosRegionalEndpoints": (".documents.azure.com", foundation.get("cosmosRegionalEndpoints")),
    }
    for key, (suffix, values) in fields.items():
        if not isinstance(values, list) or not values:
            raise ValueError(f"Complete private endpoint DNS outputs required: {key}")
        for value in values:
            if not isinstance(value, str):
                raise ValueError(f"Invalid private DNS output: {key}")
            host = urlsplit(value if "://" in value else "https://" + value).hostname or ""
            if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,250}", host) or not host.endswith(suffix):
                raise ValueError(f"Unexpected private service hostname: {key}")
            hosts.add(host)
    return sorted(hosts)


def cloud_init(foundation, *, foundation_trial=False):
    config = {"privateHosts": private_hosts(foundation)}
    if foundation_trial:
        config["publisherUrls"] = {
            "blob": foundation["storageUrl"].rstrip("/") + "/context-versions?restype=container&comp=list&maxresults=1",
            "cosmos": foundation["cosmosUrl"].rstrip("/") + "/dbs/target/colls/context",
            "search": foundation["searchUrl"].rstrip("/") + "/indexes?api-version=2023-11-01",
        }
    document = {
        "write_files": [
            {"path": "/opt/target-runner/guest.py", "permissions": "0644",
             "content": (lifecycle.ROOT / "scripts" / "runner_guest.py").read_text()},
            {"path": "/opt/target-runner/config.json", "permissions": "0644", "content": json.dumps(config)},
        ],
        "runcmd": [["python3", "/opt/target-runner/guest.py", "setup"]],
    }
    raw = ("#cloud-config\n" + json.dumps(document)).encode()
    if len(raw) > 64 * 1024:
        raise ValueError("Runner cloud-init exceeds Azure's decoded 64 KiB limit")
    return base64.b64encode(raw).decode()


def assert_no_legacy_site_links():
    if not lifecycle.az("group", "exists", "--name", lifecycle.GROUPS[1]):
        return
    zones = lifecycle.az("network", "private-dns", "zone", "list", "--resource-group", lifecycle.GROUPS[1])
    if not isinstance(zones, list):
        raise RuntimeError("Cannot verify Site private-DNS link inventory")
    site_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
               "/providers/Microsoft.Network/virtualNetworks/vnet-site").casefold()
    for zone in zones:
        links = lifecycle.az("network", "private-dns", "link", "vnet", "list",
                             "--resource-group", lifecycle.GROUPS[1], "--zone-name", zone["name"])
        if not isinstance(links, list):
            raise RuntimeError("Cannot verify Site private-DNS link inventory")
        if any(link["virtualNetwork"]["id"].casefold() == site_id and not (
                zone["name"].casefold() == "site.swutgt.internal"
                and link.get("name") == "site-registration"
                and link.get("registrationEnabled") is True) for link in links):
            raise RuntimeError("Legacy Site private-DNS link blocks runner public dependency DNS. "
                               "Perform a separately confirmed full teardown before this topology; "
                               "incremental Bicep cannot remove old links. No link was deleted.")


def check_quota(manifest):
    skus = lifecycle.az("vm", "list-skus", "--location", manifest["location"],
                        "--resource-type", "virtualMachines", "--all")
    required = {}
    total = 0
    requests = (("Standard_D2s_v4", 1),)
    if not manifest.get("fullDeployment", {}).get("finalizeProvisionReference"):
        requests = ((manifest["linuxVmSize"], 3), (manifest["windowsVmSize"], 1), *requests)
    for name, count in requests:
        candidates = [sku for sku in skus if sku["name"] == name
                      and lifecycle.sku_supports_deployment(sku, manifest["location"])]
        if len(candidates) != 1:
            raise RuntimeError(f"Temporary runner SKU eligibility is unavailable/ambiguous: {name}")
        sku = candidates[0]
        capabilities = {item["name"]: item["value"] for item in sku["capabilities"]}
        cores = int(capabilities["vCPUs"]) * count
        family = sku["family"].casefold()
        required[family] = required.get(family, 0) + cores
        total += cores
    required["cores"] = total
    usage = lifecycle.az("vm", "list-usage", "--location", manifest["location"])
    quotas = {item["name"]["value"].casefold(): item for item in usage}
    for name, cores in required.items():
        quota = quotas.get(name)
        if not quota:
            raise RuntimeError(f"Insufficient regional/family quota including temporary runner: {name}, "
                               f"{cores} additional vCPUs required")
        values = (quota.get("limit"), quota.get("currentValue"))
        if any(not (type(value) is int and value >= 0
                    or isinstance(value, str) and re.fullmatch(r"[0-9]+", value))
               for value in values):
            raise RuntimeError(f"Malformed regional/family quota values: {name}")
        limit, used = map(int, values)
        if limit - used < cores:
            raise RuntimeError(f"Insufficient regional/family quota including temporary runner: {name}, "
                               f"{cores} additional vCPUs required")


def all_resources():
    if not lifecycle.az("group", "exists", "--name", GROUP):
        return []
    lifecycle.assert_owned(lifecycle.az("group", "show", "--name", GROUP))
    resources = lifecycle.az("resource", "list", "--resource-group", GROUP)
    if not isinstance(resources, list):
        raise RuntimeError("Incomplete Azure runner inventory")
    return resources


def inventory():
    expected = {value.casefold(): key.casefold() for key, value in names().items()}
    result = []
    for resource in all_resources():
        name = resource.get("name", "").casefold()
        if name not in expected:
            continue
        tags = resource.get("tags") or {}
        if resource.get("type", "").casefold() != expected[name] or any(
                tags.get(key) != value for key, value in {
                    "managedBy": "smwtarget", "environment": "swutgt-phase1",
                    "component": "temporary-runner", "targetRun": reference(),
                }.items()):
            raise RuntimeError("Runner resource lacks exact type/ownership/run tags; no deletion attempted. "
                               "A partial VM failure can leave an untagged disk requiring reviewed recovery.")
        expected_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{GROUP}"
                       f"/providers/{resource['type']}/{resource['name']}")
        if resource.get("id", "").casefold() != expected_id.casefold():
            raise RuntimeError("Unexpected runner resource scope")
        result.append(resource)
    return result


def deploy_template(template, name, values, *, resource_group=GROUP):
    if resource_group not in lifecycle.GROUPS:
        raise ValueError("Declarative guest/runner deployment requires a managed resource group")
    payload = {"parameters": {key: {"value": value} for key, value in values.items()}}
    with tempfile.TemporaryDirectory(prefix="target-runner-") as directory:
        path = Path(directory) / "parameters.json"
        environment.write_json(path, payload)
        lifecycle.az("deployment", "group", "create", "--resource-group", resource_group, "--name", name,
                     "--template-file", str(lifecycle.bicep_template(Path(template).stem)), "--parameters", f"@{path}")


def command_deployment(manifest, operation, token=""):
    deploy_template("runner-command.bicep", f"runner-{operation}-{reference()}", {
        "location": manifest["location"], "vmName": names()["Microsoft.Compute/virtualMachines"],
        "operation": operation, "runnerName": runner_name(), "registrationToken": token,
    })
    result = lifecycle.az("vm", "run-command", "show", "--resource-group", GROUP,
                          "--vm-name", names()["Microsoft.Compute/virtualMachines"],
                          "--name", f"target-{operation}", "--expand", "instanceView")
    view = result.get("instanceView") or {}
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError(f"Runner guest {operation} did not complete successfully; output not logged")


def prepare(manifest_path, context_path):
    environment.authorize_github()
    reference()
    manifest = environment.check_provision(manifest_path, context_path)
    policy = manifest.get("fullDeployment", {})
    if policy.get("resumeFoundationReference") and not policy.get("finalizeProvisionReference"):
        from foundation_trial import assert_resumable_foundation
        assert_resumable_foundation(manifest)
    check_quota(manifest)
    assert_no_legacy_site_links()
    if any((item.get("tags") or {}).get("component") == "temporary-runner"
           or item.get("name", "").startswith(("vm-tgt-runner-", "nic-tgt-runner-", "osdisk-tgt-runner-"))
           for item in all_resources()) or any(
               item.get("name", "").startswith("target-private-") for item in runners()):
        raise RuntimeError("Current/stale temporary runner already exists; refuse replacement/reuse. "
                           "Review its original run's cleanup before spending again.")
    if not os.environ.get("TARGET_RUNNER_APP_ID") or not os.environ.get("TARGET_RUNNER_APP_KEY"):
        raise ValueError("Dedicated repository GitHub App credentials must exist before paid foundations")
    return manifest


def create(manifest_path, context_path):
    manifest = prepare(manifest_path, context_path)
    if not manifest.get("fullDeployment", {}).get("finalizeProvisionReference"):
        if "fullDeployment" in manifest:
            from foundation_trial import bootstrap_workspace
            bootstrap_workspace(manifest)
        lifecycle.deploy(manifest, "foundation")
    foundation = lifecycle.outputs()["foundation"]
    deploy_template("runner.bicep", f"runner-{reference()}", {
        "location": manifest["location"], "runReference": reference(),
        "linuxImageVersion": manifest["linuxImageVersion"],
        "sshPublicKey": Path(manifest["sshPublicKeyPath"]).read_text().strip(),
        "customData": cloud_init(foundation), "approvalReference": manifest["approvalReference"],
    })
    command_deployment(manifest, "ready")


def register(manifest_path):
    environment.authorize_github()
    manifest = lifecycle.load_manifest(manifest_path)
    lifecycle.preparation_gates(manifest)
    lifecycle.context()
    if len(inventory()) != 3 or matching_runners():
        raise RuntimeError("Fresh complete temporary runner required before registration")
    response = github("POST", "/registration-token")
    if not isinstance(response.get("token"), str) or not response["token"]:
        raise RuntimeError("GitHub did not issue a registration token")
    command_deployment(manifest, "register", response["token"])
    for _ in range(60):
        matches = matching_runners()
        if matches and matches[0].get("status") == "online" and matches[0].get("busy") is False:
            return
        time.sleep(5)
    raise RuntimeError("Temporary runner failed to become online within five minutes")


def cleanup_azure():
    environment.authorize_github()
    lifecycle.context()
    inventory()
    for kind in names():
        for resource in inventory():
            if resource["type"].casefold() == kind.casefold():
                lifecycle.az("resource", "delete", "--ids", resource["id"])
    if inventory():
        raise RuntimeError("Temporary runner cleanup incomplete; VM/NIC/disk still present and may bill")
    print("Current-run management VM/NIC/disk verified absent; this does NOT destroy the lab foundations.")


def cleanup_github():
    environment.authorize_github()
    for item in matching_runners():
        if item.get("busy") is not False:
            raise RuntimeError("Refusing to unregister a busy runner; inspect the original job")
        github("DELETE", f"/{item['id']}")
    if matching_runners():
        raise RuntimeError("Temporary GitHub runner registration cleanup incomplete")


def archive_hash(path, expected=None):
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("Image archive must be nonempty and at most 8 GiB")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if expected is not None and (not re.fullmatch(r"[0-9a-f]{64}", expected) or digest != expected):
        raise ValueError("Image archive does not match this run's hosted build hash")
    return digest


def check_private_host():
    environment.authorize_github()
    if os.environ.get("RUNNER_NAME") != runner_name():
        raise RuntimeError("Private operation must run on this attempt's exact temporary runner")
    runner_guest.ready()
    foundation = lifecycle.outputs()["foundation"]
    for host in private_hosts(foundation):
        environment.private_endpoint(host)
    # Negative probes supplement, but do not replace, effective NSG inspection.
    for host, port in (("10.50.1.4", 502), ("10.50.2.4", 443), ("10.50.2.4", 8443),
                       ("10.50.2.5", 3389), ("10.50.4.4", 22)):
        try:
            connection = socket.create_connection((host, port), timeout=2)
        except OSError as error:
            if not isinstance(error, (TimeoutError, ConnectionRefusedError)) and getattr(error, "errno", None) not in (101, 113):
                raise RuntimeError("Cannot evaluate runner isolation probe") from error
        else:
            connection.close()
            raise RuntimeError(f"Runner unexpectedly reached an OT service: {host}:{port}")
    verify_management_network()


def verify_management_network():
    nsg = lifecycle.az("network", "nsg", "show", "--resource-group", lifecycle.GROUPS[0], "--name", "nsg-management")
    rules = {rule["name"]: rule for rule in nsg["securityRules"]}
    if (rules.get("deny-inbound", {}).get("access") != "Deny"
            or rules.get("deny-other-outbound", {}).get("access") != "Deny"):
        raise RuntimeError("Management NSG deny policy missing")
    effective = lifecycle.az("network", "nic", "list-effective-nsg", "--resource-group", GROUP,
                             "--name", names()["Microsoft.Network/networkInterfaces"])
    expected = nsg["id"].casefold()
    if not any(item.get("networkSecurityGroup", {}).get("id", "").casefold() == expected
               for item in effective.get("value", [])):
        raise RuntimeError("Management NSG is not effective on the runner NIC")
    routes = lifecycle.az("network", "nic", "show-effective-route-table", "--resource-group", GROUP,
                          "--name", names()["Microsoft.Network/networkInterfaces"])
    for prefix in ("0.0.0.0/0", "10.50.0.0/16", "10.60.0.0/16", "10.250.0.0/24"):
        if not any(route.get("state") == "Active" and prefix in route.get("addressPrefix", [])
                   and route.get("nextHopType") == "VirtualAppliance"
                   and route.get("nextHopIpAddress") == ["10.50.0.4"] for route in routes.get("value", [])):
            raise RuntimeError(f"Runner traffic does not have the required effective firewall route: {prefix}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "create", "register", "cleanup-azure", "cleanup-github",
                                           "hash", "verify-host", "metadata"])
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--context-file", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    try:
        if args.action == "metadata":
            environment.authorize_github()
            with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
                output.write(f"run-ref={reference()}\nrunner-label={runner_name()}\n")
        elif args.action == "hash":
            print(archive_hash(args.archive, args.sha256))
        elif args.action == "prepare":
            prepare(args.manifest, args.context_file)
        elif args.action == "create":
            create(args.manifest, args.context_file)
        elif args.action == "register":
            register(args.manifest)
        elif args.action == "cleanup-azure":
            cleanup_azure()
        elif args.action == "cleanup-github":
            cleanup_github()
        else:
            check_private_host()
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        print("No lab rollback, evidence deletion or permission change was attempted. "
              "Partial foundations/runner resources can still bill; review cleanup failures.", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
