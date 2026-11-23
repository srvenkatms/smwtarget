"""Secret-free Ubuntu runner bootstrap, plus protected guest-agent registration."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import urllib.request
import urllib.error
from urllib.parse import quote, urlsplit
from email.utils import formatdate

HOME = Path("/opt/target-runner")
AGENT = HOME / "agent"
USER = "targetagent"
RUNNER_VERSION = "2.338.2"
GITHUB_CLI_VERSION = "2.105.0"
PACKAGES = {
    "runner": (
        f"https://github.com/actions/runner/releases/download/v{RUNNER_VERSION}/actions-runner-linux-x64-{RUNNER_VERSION}.tar.gz",
        "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"),
    "bicep": (
        "https://github.com/Azure/bicep/releases/download/v0.49.2/bicep-linux-x64",
        "0ab9de90c2493f206f8281bae74f9ee2d5ed3605548dab1adf41fef185e1f7c5"),
    "azure-cli.deb": (
        "https://packages.microsoft.com/repos/azure-cli/pool/main/a/azure-cli/azure-cli_2.88.0-1~noble_amd64.deb",
        "dedb0d666ad557edce8548e025c36fa3a28ac00df4f3d1e889e1246d2a261c36"),
    "docker.deb": (
        "https://azure.archive.ubuntu.com/ubuntu/pool/universe/d/docker.io-app/docker.io_29.1.3-0ubuntu3~24.04.2_amd64.deb",
        "bd5c22d42d4ce3021958b7a8d627701597f61a1a9867ba83fe3c841f04991e3a"),
    "github-cli.deb": (
        f"https://github.com/cli/cli/releases/download/v{GITHUB_CLI_VERSION}/gh_{GITHUB_CLI_VERSION}_linux_amd64.deb",
        "1dac939af3e84fb3861927c984b357531341be9403b889e4aa86e8822145a09d"),
}


def command(args, env=None, sensitive=False):
    result = subprocess.run(args, env=env, text=True, capture_output=True, check=False)
    if result.returncode:
        detail = "" if sensitive else result.stderr[-4000:]
        raise RuntimeError(f"Runner prerequisite command {args[0]} failed ({result.returncode}): {detail}")
    return result.stdout


def service_command(args):
    import pwd
    if os.geteuid() == 0:
        return command(["runuser", "-u", USER, "--", *args])
    if pwd.getpwuid(os.geteuid()).pw_name != USER:
        raise RuntimeError("Runner startup checks require root or the exact runner service account")
    return command(args)


def dns_config(hosts):
    if not hosts or any(not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,250}", host) for host in hosts):
        raise ValueError("Explicit safe private service DNS names required")
    # Domain-specific upstreams do not fall back to the public default on NXDOMAIN.
    return "\n".join([
        "no-resolv", "bind-interfaces", "listen-address=127.0.0.1", "cache-size=0",
        "server=168.63.129.16", *[f"server=/{host}/10.60.3.4" for host in sorted(set(hosts))], "",
    ])


def download(name):
    url, expected = PACKAGES[name]
    destination = HOME / name
    digest = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(url, timeout=120) as response, destination.open("wb") as target:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > 1024 ** 3:
                raise RuntimeError("Runner prerequisite download exceeded 1 GiB")
            digest.update(chunk)
            target.write(chunk)
    if digest.hexdigest() != expected:
        destination.unlink()
        raise RuntimeError(f"Pinned runner prerequisite checksum mismatch: {name}")
    return destination


def install_tools():
    HOME.mkdir(parents=True, exist_ok=True)
    command(["apt-get", "update"])
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    command(["apt-get", "install", "-y", "ca-certificates", "curl", "git", "dnsmasq-base",
             "python3-venv", "python-is-python3", "libicu74", "libkrb5-3", "liblttng-ust1t64", "libssl3t64",
             "libunwind8", "zlib1g"], env)
    docker = download("docker.deb")
    cli = download("azure-cli.deb")
    github_cli = download("github-cli.deb")
    command(["apt-get", "install", "-y", str(docker), str(cli), str(github_cli)], env)
    binary = download("bicep")
    binary.chmod(0o755)
    shutil.copy2(binary, "/usr/local/bin/bicep")
    AGENT.mkdir()
    archive = download("runner")
    with tarfile.open(archive, "r:gz") as package:
        package.extractall(AGENT, filter="data")
    for path in (docker, cli, github_cli, archive, binary):
        path.unlink()


def setup():
    config = json.loads((HOME / "config.json").read_text())
    install_tools()
    command(["useradd", "--create-home", "--shell", "/bin/bash", "--user-group", USER])
    command(["usermod", "-aG", "docker", USER])
    toolcache = Path("/opt/hostedtoolcache")
    toolcache.mkdir(exist_ok=True)
    command(["chown", "-R", f"{USER}:{USER}", str(AGENT), str(toolcache)])
    Path("/etc/target-runner-dns.conf").write_text(dns_config(config["privateHosts"]))
    Path("/etc/systemd/system/target-runner-dns.service").write_text("""[Unit]
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/target-runner-dns.conf --pid-file=
Restart=on-failure
[Install]
WantedBy=multi-user.target
""")
    resolved = Path("/etc/systemd/resolved.conf.d")
    resolved.mkdir(exist_ok=True)
    (resolved / "target-runner.conf").write_text("[Resolve]\nDNS=127.0.0.1\nDomains=~.\n")
    Path("/etc/systemd/system/target-runner.service").write_text(f"""[Unit]
After=network-online.target docker.service target-runner-dns.service
Wants=network-online.target
[Service]
User={USER}
Group={USER}
SupplementaryGroups=docker
WorkingDirectory={AGENT}
Environment=HOME=/home/{USER}
Environment=AGENT_TOOLSDIRECTORY=/opt/hostedtoolcache
ExecStart={AGENT}/run.sh
Restart=no
""")
    command(["systemctl", "daemon-reload"])
    command(["systemctl", "enable", "--now", "docker", "target-runner-dns"])
    command(["systemctl", "restart", "systemd-resolved"])
    ready()
    (HOME / "ready").touch()


def ready():
    if sys.version_info[:2] != (3, 12):
        raise RuntimeError("Runner requires Ubuntu Python 3.12")
    if not command(["python", "--version"]).strip().startswith("Python 3.12."):
        raise RuntimeError("Private workflow requires a Python 3.12 python launcher before setup-python")
    command(["docker", "info"])
    if json.loads(command(["az", "version"]))["azure-cli"] != "2.88.0":
        raise RuntimeError("Unexpected Azure CLI version")
    if command(["gh", "--version"]).split()[:3] != ["gh", "version", GITHUB_CLI_VERSION]:
        raise RuntimeError("Unexpected GitHub CLI version")
    if service_command([str(AGENT / "bin" / "Runner.Listener"), "--version"]).strip() != RUNNER_VERSION:
        raise RuntimeError("Unexpected Actions runner version; review package pins before use")
    service_command([str(AGENT / "config.sh"), "--help"])
    if "0.49.2" not in command(["bicep", "--version"]):
        raise RuntimeError("Unexpected Bicep version")
    command(["systemctl", "is-active", "target-runner-dns"])
    if shutil.disk_usage(AGENT).free < 32 * 1024 ** 3:
        raise RuntimeError("Runner requires at least 32 GiB free before image download/load")


def register():
    if not (HOME / "ready").is_file() or (AGENT / ".runner").exists():
        raise RuntimeError("Runner must be freshly bootstrapped and never previously registered")
    name = os.environ.get("TARGET_RUNNER_NAME", "")
    if not re.fullmatch(r"target-private-[1-9][0-9]*-[1-9][0-9]*", name):
        raise ValueError("Invalid run-specific runner name")
    token = os.environ.pop("ACTIONS_RUNNER_INPUT_TOKEN", "")
    if not token or any(char.isspace() for char in token):
        raise ValueError("Protected, short-lived repository registration token required")
    # The pinned runner supports secret inputs in this environment variable and
    # masks/removes it before tracing. It is never a CLI argument or cloud-init input.
    command(["runuser", "-u", USER, "--", str(AGENT / "config.sh"),
             "--url", "https://github.com/srvenkatms/smwtarget", "--name", name,
             "--labels", name, "--no-default-labels", "--work", "_work",
             "--unattended", "--ephemeral", "--disableupdate"],
            env={**os.environ, "ACTIONS_RUNNER_INPUT_TOKEN": token}, sensitive=True)
    command(["systemctl", "start", "target-runner"])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify_foundation():
    config = json.loads((HOME / "config.json").read_text())
    network = ipaddress.ip_network("10.60.2.0/24")
    context = ssl.create_default_context()
    for host in config["privateHosts"]:
        addresses = {entry[4][0] for entry in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        if not addresses or any(ipaddress.ip_address(address) not in network for address in addresses):
            raise RuntimeError("Foundation hostname did not resolve exclusively into the private endpoint subnet")
        with socket.create_connection((host, 443), timeout=15) as connection:
            with context.wrap_socket(connection, server_hostname=host):
                pass
    tokens = json.loads(os.environ.pop("TARGET_VERIFICATION_TOKENS"))
    if set(tokens) != {"blob", "cosmos", "search"}:
        raise ValueError("Exact short-lived publisher token set required")
    if set(config["publisherUrls"]) != set(tokens):
        raise ValueError("Exact private publisher endpoint set required")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect())
    for name, url in config["publisherUrls"].items():
        if urlsplit(url).hostname not in config["privateHosts"]:
            raise ValueError("Publisher request must target an owned private hostname")
        headers = {"Authorization": "Bearer " + tokens[name]}
        if name == "blob":
            headers.update({"x-ms-version": "2023-11-03", "x-ms-date": formatdate(usegmt=True)})
        elif name == "cosmos":
            headers = {"Authorization": quote("type=aad&ver=1.0&sig=" + tokens[name], safe=""),
                       "x-ms-date": formatdate(usegmt=True), "x-ms-version": "2018-12-31"}
        request = urllib.request.Request(url, headers=headers)
        try:
            with opener.open(request, timeout=30) as response:
                if response.status != 200:
                    raise RuntimeError(f"Publisher metadata request failed for {name}")
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"Publisher metadata request failed for {name}: HTTP {error.code}") from None
    print("Owned private DNS/TLS and authenticated Blob/Cosmos/Search metadata reads passed.")


if __name__ == "__main__":
    operations = {"setup": setup, "ready": ready, "register": register,
                  "verify-foundation": verify_foundation}
    if len(sys.argv) != 2 or sys.argv[1] not in operations:
        raise SystemExit("Expected setup, ready, register or verify-foundation")
    operations[sys.argv[1]]()
