"""Read-only inventory checks; live private-network acceptance is separately explicit."""
import argparse
import ipaddress
import json
import socket
import ssl
from urllib.parse import urlsplit

from lifecycle import GROUPS, assert_owned, az, context, load_manifest, outputs


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def private_endpoint(url):
    endpoint = urlsplit(url if "://" in url else "https://" + url)
    require(endpoint.scheme == "https" and endpoint.hostname and endpoint.port in (None, 443)
            and endpoint.username is None and endpoint.password is None,
            "Private endpoint verification requires an HTTPS hostname on port 443 without credentials")
    host = endpoint.hostname
    addresses = {entry[4][0] for entry in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    network = ipaddress.ip_network("10.60.2.0/24")
    require(addresses and all(ipaddress.ip_address(address) in network for address in addresses),
            f"{host} does not resolve exclusively into managed endpoint subnet: {addresses}")
    context = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname=host):
            pass


def operator_hostname(vm):
    hostname = vm.get("osProfile", {}).get("computerName")
    require(hostname == "vm-tgt-operator", "Windows device name must match the private RDP hostname")
    addresses = {entry[4][0] for entry in socket.getaddrinfo(
        hostname + ".site.swutgt.internal", 3389, type=socket.SOCK_STREAM)}
    require(addresses == {"10.50.2.5"}, "Private operator hostname must resolve only to the intended Windows VM")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--private-network", action="store_true", help="Run from approved VPN-connected client")
    args = parser.parse_args()
    load_manifest(args.manifest)
    context()
    for group in GROUPS:
        assert_owned(az("group", "show", "--name", group))
    vms = az("vm", "list", "--resource-group", GROUPS[0], "--show-details")
    require({vm["name"] for vm in vms} == {"vm-tgt-plant", "vm-tgt-hmi", "vm-tgt-operator", "vm-tgt-gateway"},
            "Expected exactly four managed site VMs")
    require(all(not vm.get("publicIps") for vm in vms), "VM public IP found")
    nics = az("network", "nic", "list", "--resource-group", GROUPS[0])
    require(len(nics) == 4 and all(not nic.get("enableIPForwarding") for nic in nics),
            "Unexpected site NICs or forwarding enabled")
    for nic in nics:
        require(all(not config.get("publicIPAddress") for config in nic["ipConfigurations"]),
                "Public NIC configuration found")
    for group in (GROUPS[0], GROUPS[2]):
        require(not az("network", "vnet", "peering", "list", "--resource-group", group,
                       "--vnet-name", "vnet-site" if group == GROUPS[0] else "vnet-cloud"),
                "Unexpected VPN-bypassing peering")
    foundation = outputs()["foundation"]
    if args.private_network:
        for name in ("storageUrl", "cosmosUrl", "searchUrl", "dceEndpoint", "runtimeVaultUrl"):
            private_endpoint(foundation[name])
        private_endpoint(foundation["registry"])
        operator_hostname(next(vm for vm in vms if vm["name"] == "vm-tgt-operator"))
    print(json.dumps({"inventory": "passed", "privateDnsTls": "passed" if args.private_network else "NOT RUN",
                      "privateOperatorDns": "passed" if args.private_network else "NOT RUN",
                      "liveAcceptance": "NOT COMPLETE: environment-specific live acceptance required"}, indent=2))


if __name__ == "__main__":
    main()
