"""Prepare the genuine exported Entra VPN profile without changing gateway/authentication."""
import argparse
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile

import lifecycle

NS = "http://schemas.datacontract.org/2004/07/"
XSI = "http://www.w3.org/2001/XMLSchema-instance"
DNS_SERVER = "10.60.3.4"
DNS_SUFFIX = ".site.swutgt.internal"
CLOUD_DNS_SUFFIXES = (DNS_SUFFIX, ".azurecr.io", ".azurecontainerapps.io")
MONITOR_DNS_SUFFIXES_V1 = (*CLOUD_DNS_SUFFIXES, ".loganalytics.azure.com")
MONITOR_DNS_SUFFIXES = (*MONITOR_DNS_SUFFIXES_V1, ".monitor.azure.com")
COSMOS_DNS_SUFFIXES = (*MONITOR_DNS_SUFFIXES, ".documents.azure.com")
BLOB_DNS_SUFFIXES = (*COSMOS_DNS_SUFFIXES, ".blob.core.windows.net")


def prepare(content, settings, *, cloud_dns=False, monitor_dns=False, cosmos_dns=False, blob_dns=False):
    if blob_dns and not (cloud_dns and monitor_dns and cosmos_dns):
        raise ValueError("Blob DNS requires explicit private-evidence, Monitor and Cosmos DNS")
    if cosmos_dns and not (cloud_dns and monitor_dns):
        raise ValueError("Cosmos DNS requires explicit private-evidence and Monitor DNS")
    if monitor_dns and not cloud_dns:
        raise ValueError("Monitor DNS is an explicit extension of the private-evidence profile")
    if len(content) > 100000 or b"<!DOCTYPE" in content.upper() or b"<!ENTITY" in content.upper():
        raise ValueError("Unexpected VPN XML; content withheld")
    root = ET.fromstring(content)
    tag = lambda name: f"{{{NS}}}{name}"
    if root.tag != tag("AzVpnProfile") or root.findtext(f"{tag('clientauth')}/{tag('type')}") != "aad":
        raise ValueError("Only the genuine Entra Azure VPN profile is supported")
    aad = root.find(f"{tag('clientauth')}/{tag('aad')}")
    if aad is None or any((aad.findtext(tag(field)) or "").rstrip("/") != settings[setting].rstrip("/")
                          for field, setting in (("tenant", "aadTenant"), ("audience", "aadAudience"),
                                                 ("issuer", "aadIssuer"))):
        raise ValueError("VPN authentication does not match the owned Target gateway")
    config = root.find(tag("clientconfig"))
    if config is None or root.find(tag("name")) is None:
        raise ValueError("Exported VPN profile is incomplete")
    if (set(config.attrib) - {f"{{{XSI}}}nil"}
            or any(child.tag not in {tag("dnsservers"), tag("dnssuffixes")} for child in config)):
        raise ValueError("Other existing client settings are preserved; DNS-only preparation is unsupported")
    suffixes = (BLOB_DNS_SUFFIXES if blob_dns else COSMOS_DNS_SUFFIXES if cosmos_dns else MONITOR_DNS_SUFFIXES if monitor_dns
                else CLOUD_DNS_SUFFIXES if cloud_dns else (DNS_SUFFIX,))
    allowed_suffixes = ([DNS_SUFFIX], list(suffixes))
    if monitor_dns:
        allowed_suffixes += (list(CLOUD_DNS_SUFFIXES), list(MONITOR_DNS_SUFFIXES_V1))
    if cosmos_dns:
        allowed_suffixes += (list(MONITOR_DNS_SUFFIXES),)
    if blob_dns:
        allowed_suffixes += (list(COSMOS_DNS_SUFFIXES),)
    for parent, allowed in (("dnsservers", ([DNS_SERVER],)),
                            ("dnssuffixes", allowed_suffixes)):
        existing = config.find(tag(parent))
        if existing is not None:
            if [entry.text for entry in existing] not in allowed:
                raise ValueError("Different existing client DNS settings are preserved, not overridden")
    # Native import requires the original provider framing, not an XML reserialization.
    # Data-contract members must be emitted in their alphabetical wire order.
    suffix_xml = "".join(f"<dnssuffix>{suffix}</dnssuffix>" for suffix in suffixes)
    replacement = (
        "<clientconfig>\n"
        f"    <dnssuffixes>{suffix_xml}</dnssuffixes>\n"
        f"    <dnsservers><dnsserver>{DNS_SERVER}</dnsserver></dnsservers>\n"
        "  </clientconfig>"
    ).encode("utf-8")
    updated, config_count = re.subn(
        rb"<clientconfig\b[^>]*(?:/>|>.*?</clientconfig>)",
        lambda match: replacement, content, flags=re.DOTALL)
    profile_name = "smwtarget swutgt Private evidence" if cloud_dns else "smwtarget swutgt Phase 1"
    if monitor_dns:
        profile_name = "smwtarget swutgt Monitoring test v2"
    if cosmos_dns:
        profile_name = "smwtarget swutgt Azure data v3"
    if blob_dns:
        profile_name = "smwtarget swutgt Sentinel data v4"
    updated, name_count = re.subn(rb"<name>[^<]*</name>",
        f"<name>{profile_name}</name>".encode("utf-8"), updated)
    if config_count != 1 or name_count != 1:
        raise ValueError("Unsupported export formatting; original VPN material preserved")
    ET.fromstring(updated)
    return updated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--zip", type=Path)
    source.add_argument("--profile", type=Path, help="Existing genuine profile; only with --cloud-dns")
    parser.add_argument("--cloud-dns", action="store_true", help="Prepare a separate private-evidence DNS profile")
    parser.add_argument("--monitor-dns", action="store_true",
                        help="Also resolve the Monitor query API and its canonical aliases through private DNS")
    parser.add_argument("--cosmos-dns", action="store_true",
                        help="Also resolve Cosmos global/regional endpoints; requires --cloud-dns --monitor-dns")
    parser.add_argument("--blob-dns", action="store_true",
                        help="Also resolve private Sentinel Blob data; requires --cloud-dns --monitor-dns --cosmos-dns")
    args = parser.parse_args()
    if args.blob_dns and not (args.cloud_dns and args.monitor_dns and args.cosmos_dns):
        parser.error("--blob-dns requires --cloud-dns --monitor-dns --cosmos-dns")
    if args.cosmos_dns and not (args.cloud_dns and args.monitor_dns):
        parser.error("--cosmos-dns requires --cloud-dns --monitor-dns")
    if args.profile and not args.cloud_dns:
        parser.error("--profile requires --cloud-dns; the original exported-profile path is unchanged")
    lifecycle.context()
    group = lifecycle.az("group", "show", "--name", lifecycle.GROUPS[2])
    lifecycle.assert_owned(group)
    gateway = lifecycle.az("network", "vnet-gateway", "show", "--resource-group",
                           lifecycle.GROUPS[2], "--name", "vpn-cloud")
    settings = gateway["vpnClientConfiguration"]
    if settings["aadTenant"].rstrip("/") != f"https://login.microsoftonline.com/{lifecycle.TENANT}":
        raise ValueError("Target gateway tenant does not match the allowed tenant")
    if args.profile:
        path = args.profile.resolve()
        if (args.profile.is_symlink() or not path.is_relative_to(lifecycle.ROOT / ".local" / "operator-vpn")
                or path.stat().st_size > 100000):
            raise ValueError("Only the bounded existing owner-local Target profile is supported")
        content = prepare(path.read_bytes(), settings, cloud_dns=True,
                          monitor_dns=args.monitor_dns, cosmos_dns=args.cosmos_dns, blob_dns=args.blob_dns)
    else:
        with zipfile.ZipFile(args.zip) as archive:
            info = archive.getinfo("AzureVPN/azurevpnconfig.xml")
            if info.file_size > 100000 or info.flag_bits & 1:
                raise ValueError("Unexpected exported VPN archive; nothing extracted")
            content = prepare(archive.read(info), settings, cloud_dns=args.cloud_dns,
                              monitor_dns=args.monitor_dns, cosmos_dns=args.cosmos_dns, blob_dns=args.blob_dns)
    filename = "azurevpnconfig-private-evidence.xml" if args.cloud_dns else "azurevpnconfig-preserved.xml"
    if args.monitor_dns:
        filename = "azurevpnconfig-private-monitoring-v2.xml"
    if args.cosmos_dns:
        filename = "azurevpnconfig-private-azure-data-v3.xml"
    if args.blob_dns:
        filename = "azurevpnconfig-private-sentinel-data-v4.xml"
    output = lifecycle.ROOT / ".local" / "operator-vpn" / filename
    if output.is_symlink() or output.parent.is_symlink():
        raise ValueError("Prepared VPN path must not be a symbolic link")
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        if output.read_bytes() != content:
            raise ValueError("A different prepared VPN file is preserved; no overwrite attempted")
    else:
        with output.open("xb") as file:
            file.write(content)
    print(f"Prepared private client profile: {output}")
    print("Authentication, transport and certificate validation preserved. No VPN connection or human sign-in claimed.")


if __name__ == "__main__":
    main()
