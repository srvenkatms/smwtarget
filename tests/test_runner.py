import base64
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

import environment
import lifecycle
import runner
import runner_guest


@pytest.fixture
def operation(monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    monkeypatch.setattr(environment, "authorize_github", lambda: None)
    monkeypatch.setattr(lifecycle, "context", lambda: None)


@pytest.fixture
def foundation():
    return dict(registry="owned.azurecr.io", registryDataEndpoints=["owned.westus3.data.azurecr.io"],
                storageUrl="https://owned.blob.core.windows.net",
                cosmosUrl="https://owned.documents.azure.com:443/",
                cosmosRegionalEndpoints=["https://owned-westus3.documents.azure.com:443/"],
                searchUrl="https://owned.search.windows.net",
                dceEndpoint="https://owned.westus3-1.ingest.monitor.azure.com",
                runtimeVaultUrl="https://owned.vault.azure.net")


def test_split_dns_only_forwards_owned_service_names_and_preserves_public_artifacts(foundation):
    config = runner_guest.dns_config(runner.private_hosts(foundation))
    assert "server=/owned.blob.core.windows.net/10.60.3.4" in config
    assert "server=/owned.westus3.data.azurecr.io/10.60.3.4" in config
    assert "server=/owned-westus3.documents.azure.com/10.60.3.4" in config
    assert "server=/owned.vault.azure.net/10.60.3.4" in config
    assert "server=/api.loganalytics.azure.com/10.60.3.4" in config
    assert "server=/loganalytics.azure.com/" not in config
    assert "server=/blob.core.windows.net/" not in config
    assert "server=/privatelink.blob.core.windows.net/" not in config
    assert "server=168.63.129.16" in config


@pytest.mark.parametrize("key,value", [
    ("registryDataEndpoints", []), ("cosmosRegionalEndpoints", None),
    ("runtimeVaultUrl", None),
    ("runtimeVaultUrl", "https://owned.vault.azure.net.attacker.example"),
    ("storageUrl", "https://owned.blob.core.windows.net.attacker.example"),
    ("registry", "owned.azurecr.io\nserver=/./attacker.example"),
])
def test_missing_or_unexpected_private_dns_metadata_fails_closed(foundation, key, value):
    foundation[key] = value
    with pytest.raises(ValueError):
        runner.private_hosts(foundation)


def test_cloud_init_has_no_registration_or_app_credential(foundation, monkeypatch):
    monkeypatch.setenv("ACTIONS_RUNNER_INPUT_TOKEN", "registration-secret-not-for-custom-data")
    monkeypatch.setenv("TARGET_RUNNER_APP_KEY", "app-secret-not-for-custom-data")
    raw = base64.b64decode(runner.cloud_init(foundation))
    assert b"registration-secret-not-for-custom-data" not in raw
    assert b"app-secret-not-for-custom-data" not in raw
    assert len(raw) <= 64 * 1024
    document = json.loads(raw.decode().split("\n", 1)[1])
    assert document["runcmd"] == [["python3", "/opt/target-runner/guest.py", "setup"]]


def test_trial_custom_data_contains_only_scoped_nonsecret_publisher_endpoints(foundation, monkeypatch):
    monkeypatch.setenv("TARGET_VERIFICATION_TOKENS", '{"blob":"not-for-cloud-init"}')
    raw = base64.b64decode(runner.cloud_init(foundation, foundation_trial=True))
    assert b"not-for-cloud-init" not in raw
    files = json.loads(raw.decode().split("\n", 1)[1])["write_files"]
    config = json.loads(next(item["content"] for item in files if item["path"].endswith("/config.json")))
    assert config["publisherUrls"]["cosmos"].endswith("/dbs/target/colls/context")
    assert set(config["publisherUrls"]) == {"blob", "cosmos", "search"}
    assert all(url.split("/")[2].split(":")[0] in config["privateHosts"]
               for url in config["publisherUrls"].values())


def test_registration_uses_only_protected_environment_not_arguments_or_reusable_agent(tmp_path, monkeypatch):
    (tmp_path / "ready").touch()
    monkeypatch.setattr(runner_guest, "HOME", tmp_path)
    monkeypatch.setattr(runner_guest, "AGENT", tmp_path / "agent")
    monkeypatch.setenv("TARGET_RUNNER_NAME", "target-private-12345-2")
    monkeypatch.setenv("ACTIONS_RUNNER_INPUT_TOKEN", "short-lived-secret")
    calls = []
    monkeypatch.setattr(runner_guest, "command", lambda args, **kwargs: calls.append((args, kwargs)))
    runner_guest.register()
    args, kwargs = calls[0]
    assert "short-lived-secret" not in " ".join(args)
    assert kwargs["env"]["ACTIONS_RUNNER_INPUT_TOKEN"] == "short-lived-secret"
    assert kwargs["sensitive"] is True
    assert "--ephemeral" in args and "--disableupdate" in args and "--replace" not in args
    assert "--no-default-labels" in args
    assert "ACTIONS_RUNNER_INPUT_TOKEN" not in os.environ
    (tmp_path / "agent").mkdir()
    (tmp_path / "agent" / ".runner").touch()
    with pytest.raises(RuntimeError, match="never previously"):
        runner_guest.register()


@pytest.mark.parametrize("github_cli", ["expected", "missing", "unreviewed"])
def test_readiness_exercises_runner_startup_as_the_registration_user(monkeypatch, github_cli):
    monkeypatch.setattr(runner_guest.sys, "version_info", (3, 12))
    monkeypatch.setattr(runner_guest.shutil, "disk_usage", lambda path: SimpleNamespace(free=64 * 1024 ** 3))
    calls = []
    def command(args):
        calls.append(args)
        if args == ["python", "--version"]:
            return "Python 3.12.3"
        if args == ["az", "version"]:
            return '{"azure-cli":"2.88.0"}'
        if args == ["gh", "--version"]:
            if github_cli == "missing":
                raise FileNotFoundError("gh")
            return f"gh version {runner_guest.GITHUB_CLI_VERSION if github_cli == 'expected' else '0.0.0'} (date)"
        if args == ["bicep", "--version"]:
            return "Bicep CLI version 0.49.2"
        if args[-1] == "--version":
            return runner_guest.RUNNER_VERSION
        return ""
    monkeypatch.setattr(runner_guest, "command", command)
    monkeypatch.setattr(runner_guest, "service_command",
                        lambda args: command(["runuser", "-u", runner_guest.USER, "--", *args]))
    if github_cli != "expected":
        with pytest.raises((RuntimeError, FileNotFoundError), match="GitHub CLI|gh"):
            runner_guest.ready()
        return
    runner_guest.ready()
    assert ["python", "--version"] in calls
    assert ["gh", "--version"] in calls
    agent_calls = [args for args in calls if any(str(runner_guest.AGENT) in value for value in args)]
    assert agent_calls == [
        ["runuser", "-u", runner_guest.USER, "--",
         str(runner_guest.AGENT / "bin" / "Runner.Listener"), "--version"],
        ["runuser", "-u", runner_guest.USER, "--", str(runner_guest.AGENT / "config.sh"), "--help"],
    ]


@pytest.mark.parametrize("uid,user,allowed", [(0, "root", True), (1001, "targetagent", True),
                                            (1002, "another-user", False)])
def test_service_startup_does_not_require_nested_runuser_for_private_job(monkeypatch, uid, user, allowed):
    monkeypatch.setattr(runner_guest.os, "geteuid", lambda: uid, raising=False)
    monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(
        getpwuid=lambda value: SimpleNamespace(pw_name=user)))
    calls = []
    monkeypatch.setattr(runner_guest, "command", lambda args: calls.append(args) or "ok")
    if allowed:
        assert runner_guest.service_command(["listener", "--version"]) == "ok"
        assert calls == ([["runuser", "-u", "targetagent", "--", "listener", "--version"]]
                         if uid == 0 else [["listener", "--version"]])
    else:
        with pytest.raises(RuntimeError, match="exact runner service account"):
            runner_guest.service_command(["listener", "--version"])
        assert not calls


@pytest.mark.parametrize("limit,used,eligible,passes", [
    (10, 0, True, True), (9, 0, True, False), (10, 1, True, False), (100, 0, False, False),
    ("100", "0", True, True), ("9", "0", True, False), ("10", "1", True, False),
    (None, 0, True, False), (True, 0, True, False), (-1, 0, True, False),
    ("100.0", "0", True, False), ("100", "-1", True, False),
])
def test_runner_quota_includes_all_four_utility_vms_and_does_not_override_eligibility(
        monkeypatch, limit, used, eligible, passes):
    sku = dict(name="Standard_D2s_v4", family="standardDSv4Family",
               capabilities=[dict(name="vCPUs", value="2")],
               restrictions=[] if eligible else [dict(type="Location", values=["westus3"])])
    usage = [dict(name=dict(value=name), limit=limit, currentValue=used)
             for name in ("cores", "standardDSv4Family")]
    monkeypatch.setattr(lifecycle, "az", lambda *args: [sku] if args[1] == "list-skus" else usage)
    manifest = dict(location="westus3", linuxVmSize="Standard_D2s_v4", windowsVmSize="Standard_D2s_v4")
    if passes:
        runner.check_quota(manifest)
    else:
        with pytest.raises(RuntimeError, match="quota|eligibility"):
            runner.check_quota(manifest)


def test_finalization_quota_counts_only_the_new_runner_not_existing_site(monkeypatch):
    sku = dict(name="Standard_D2s_v4", family="standardDSv4Family",
               capabilities=[dict(name="vCPUs", value="2")], restrictions=[])
    usage = [dict(name=dict(value=name), limit=10, currentValue=8)
             for name in ("cores", "standardDSv4Family")]
    monkeypatch.setattr(lifecycle, "az", lambda *args: [sku] if args[1] == "list-skus" else usage)
    runner.check_quota({"location": "westus3", "fullDeployment": {"finalizeProvisionReference": "123-1"}})


def test_finalization_creates_only_temporary_runner_without_redeploying_site(
        operation, foundation, tmp_path, monkeypatch):
    key = tmp_path / "ssh.pub"
    key.write_text("test-key")
    manifest = {"location": "westus3", "linuxImageVersion": "1.2.3", "sshPublicKeyPath": str(key),
                "approvalReference": "approved", "fullDeployment": {"finalizeProvisionReference": "123-1"}}
    monkeypatch.setattr(runner, "prepare", lambda *args: manifest)
    monkeypatch.setattr(lifecycle, "outputs", lambda: {"foundation": foundation})
    monkeypatch.setattr(lifecycle, "deploy", lambda *a, **k: pytest.fail("No foundation or VM redeployment"))
    calls = []
    monkeypatch.setattr(runner, "deploy_template", lambda *args: calls.append(args))
    monkeypatch.setattr(runner, "command_deployment", lambda *args: calls.append(args))
    runner.create(tmp_path / "manifest.json", tmp_path / "context.json")
    assert len(calls) == 2 and calls[0][0] == "runner.bicep" and calls[1] == (manifest, "ready")


def resources():
    return [dict(name=name, type=kind, id=(
        f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{runner.GROUP}/providers/{kind}/{name}"),
        tags=dict(managedBy="smwtarget", environment="swutgt-phase1",
                  component="temporary-runner", targetRun="12345-2"))
        for kind, name in runner.names().items()]


def test_independent_cleanup_deletes_only_current_run_and_verifies_absence(operation, monkeypatch):
    current = resources()
    unrelated = dict(name="vpn-cloud", type="Microsoft.Network/virtualNetworkGateways")
    deletes = []
    monkeypatch.setattr(runner, "all_resources", lambda: current + [unrelated])
    monkeypatch.setattr(runner, "github", lambda *args: pytest.fail("Azure cleanup must not depend on GitHub"))

    def az(*args):
        assert args[:2] == ("resource", "delete")
        deletes.append(args[-1])
        current[:] = [item for item in current if item["id"] != args[-1]]

    monkeypatch.setattr(lifecycle, "az", az)
    runner.cleanup_azure()
    assert len(deletes) == 3 and not current
    assert all("12345-2" in value for value in deletes)


@pytest.mark.parametrize("mutation", ["tag", "scope", "type", "untagged-disk"])
def test_cleanup_refuses_mismatched_or_untagged_partial_resources(operation, monkeypatch, mutation):
    current = resources()
    item = current[-1]
    if mutation == "tag":
        item["tags"]["targetRun"] = "previous-attempt"
    elif mutation == "scope":
        item["id"] = item["id"].replace(runner.GROUP, "unrelated-group")
    elif mutation == "type":
        item["type"] = "Microsoft.Storage/storageAccounts"
    else:
        item["tags"] = {}
    monkeypatch.setattr(runner, "all_resources", lambda: current)
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No destructive call allowed"))
    with pytest.raises(RuntimeError, match="ownership|scope"):
        runner.cleanup_azure()


def test_cleanup_never_claims_absence_when_delete_did_not_remove_resources(operation, monkeypatch):
    monkeypatch.setattr(runner, "all_resources", resources)
    monkeypatch.setattr(lifecycle, "az", lambda *args: None)
    with pytest.raises(RuntimeError, match="incomplete"):
        runner.cleanup_azure()


def test_github_cleanup_never_unregisters_other_runs_or_busy_agents(operation, monkeypatch):
    current = dict(id=19, name=runner.runner_name(), busy=False,
                   labels=[dict(name=runner.runner_name())])
    previous = dict(id=18, name="target-private-12344-1")
    agents = [current, previous]
    monkeypatch.setattr(runner, "runners", lambda: agents)
    deleted = []

    def delete(method, suffix):
        deleted.append((method, suffix))
        agents.remove(current)

    monkeypatch.setattr(runner, "github", delete)
    runner.cleanup_github()
    assert deleted == [("DELETE", "/19")] and agents == [previous]
    agents.append({**current, "busy": True})
    with pytest.raises(RuntimeError, match="busy"):
        runner.cleanup_github()
    assert len(deleted) == 1


def test_legacy_site_dns_links_block_before_foundation_and_are_not_deleted(monkeypatch):
    calls = []

    def az(*args):
        calls.append(args)
        if args[:2] == ("group", "exists"):
            return True
        if args[1:4] == ("private-dns", "zone", "list"):
            return [dict(name="privatelink.blob.core.windows.net")]
        return [dict(virtualNetwork=dict(id=(
            f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
            "/providers/Microsoft.Network/virtualNetworks/vnet-site")))]

    monkeypatch.setattr(lifecycle, "az", az)
    with pytest.raises(RuntimeError, match="Legacy Site"):
        runner.assert_no_legacy_site_links()
    assert not any("delete" in call or "create" in call for call in calls)


@pytest.mark.parametrize("zone,name,registration,allowed", [
    ("site.swutgt.internal", "site-registration", True, True),
    ("privatelink.blob.core.windows.net", "site-registration", True, False),
    ("site.swutgt.internal", "unexpected-link", True, False),
    ("site.swutgt.internal", "site-registration", False, False),
])
def test_required_device_registration_link_is_not_a_legacy_service_zone(
        monkeypatch, zone, name, registration, allowed):
    calls = []
    def azure(*args):
        calls.append(args)
        if args[:2] == ("group", "exists"):
            return True
        if args[1:4] == ("private-dns", "zone", "list"):
            return [{"name": zone}]
        return [{"name": name, "registrationEnabled": registration, "virtualNetwork": {"id": (
            f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
            "/providers/Microsoft.Network/virtualNetworks/vnet-site")}}]
    monkeypatch.setattr(lifecycle, "az", azure)
    if allowed:
        runner.assert_no_legacy_site_links()
    else:
        with pytest.raises(RuntimeError, match="Legacy Site"):
            runner.assert_no_legacy_site_links()
    assert not any("delete" in call or "create" in call for call in calls)

def test_archive_tampering_and_missing_build_artifacts_are_rejected(tmp_path):
    path = tmp_path / "images.tar"
    with pytest.raises(ValueError, match="nonempty"):
        runner.archive_hash(path)
    path.write_bytes(b"the actual hosted image archive")
    expected = runner.archive_hash(path)
    path.write_bytes(b"modified archive")
    with pytest.raises(ValueError, match="hosted build hash"):
        runner.archive_hash(path, expected)


def test_temporary_bootstrap_does_not_spend_or_read_azure_when_approval_is_missing(
        operation, tmp_path, monkeypatch):
    source = lifecycle.ROOT / "config" / "deployment.example.json"
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(source.read_bytes())
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("Unapproved Azure call"))
    monkeypatch.setattr(lifecycle, "deploy", lambda *args: pytest.fail("Unapproved foundation deployment"))
    with pytest.raises(ValueError, match="deployment approval"):
        runner.create(manifest, tmp_path / "unneeded-context.json")


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("dnsmasq"), reason="Linux dnsmasq integration")
def test_real_dnsmasq_routes_private_names_without_public_nxdomain_fallback(tmp_path):
    import pwd

    queries = {"public": [], "private": []}
    servers = []
    threads = []
    stopping = threading.Event()

    def upstream(kind):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(0.1)
        servers.append(server)

        def serve():
            while not stopping.is_set():
                try:
                    packet, client = server.recvfrom(1024)
                except socket.timeout:
                    continue
                position, labels = 12, []
                while packet[position]:
                    length = packet[position]
                    labels.append(packet[position + 1:position + 1 + length].decode())
                    position += length + 1
                name = ".".join(labels)
                queries[kind].append(name)
                missing = name.startswith("missing.")
                header = packet[:2] + struct.pack("!HHHHH", 0x8183 if missing else 0x8180, 1, 0 if missing else 1, 0, 0)
                answer = b"" if missing else b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(
                    "10.60.2.4" if kind == "private" else "203.0.113.7")
                server.sendto(header + packet[12:position + 5] + answer, client)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        threads.append(thread)
        return server.getsockname()[1]

    public = upstream("public")
    private = upstream("private")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    config = runner_guest.dns_config(["owned.blob.core.windows.net"]).replace(
        "168.63.129.16", f"127.0.0.1#{public}").replace("10.60.3.4", f"127.0.0.1#{private}")
    path = tmp_path / "dnsmasq.conf"
    path.write_text(config)
    process = subprocess.Popen(["dnsmasq", "--keep-in-foreground", f"--conf-file={path}",
                                f"--port={port}", "--pid-file=", "--no-hosts",
                                f"--user={pwd.getpwuid(os.getuid()).pw_name}"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def query(name):
        wire = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
        packet = struct.pack("!HHHHHH", 23, 0x0100, 1, 0, 0, 0) + wire + struct.pack("!HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(0.2)
            for _ in range(30):
                client.sendto(packet, ("127.0.0.1", port))
                try:
                    return client.recv(1024)
                except socket.timeout:
                    if process.poll() is not None:
                        pytest.fail(process.stderr.read().decode())
            pytest.fail("dnsmasq did not become responsive")

    try:
        assert query("owned.blob.core.windows.net")[-4:] == socket.inet_aton("10.60.2.4")
        assert query("artifact.privatelink.blob.core.windows.net")[-4:] == socket.inet_aton("203.0.113.7")
        assert query("missing.owned.blob.core.windows.net")[3] & 15 == 3
        assert "missing.owned.blob.core.windows.net" in queries["private"]
        assert not any("owned.blob" in name for name in queries["public"])
    finally:
        process.terminate()
        process.communicate(timeout=5)
        stopping.set()
        for thread in threads:
            thread.join(timeout=2)
        for server in servers:
            server.close()
