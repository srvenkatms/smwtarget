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


def prepare(content, settings):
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
    for parent, child, value in (("dnsservers", "dnsserver", DNS_SERVER),
                                 ("dnssuffixes", "dnssuffix", DNS_SUFFIX)):
        existing = config.find(tag(parent))
        if existing is not None:
            if [entry.text for entry in existing] != [value]:
                raise ValueError("Different existing client DNS settings are preserved, not overridden")
    # Native import requires the original provider framing, not an XML reserialization.
    replacement = (
        "<clientconfig>\n"
        f"    <dnsservers><dnsserver>{DNS_SERVER}</dnsserver></dnsservers>\n"
        f"    <dnssuffixes><dnssuffix>{DNS_SUFFIX}</dnssuffix></dnssuffixes>\n"
        "  </clientconfig>"
    ).encode("utf-8")
    updated, config_count = re.subn(
        rb"<clientconfig\b[^>]*(?:/>|>.*?</clientconfig>)",
        lambda match: replacement, content, flags=re.DOTALL)
    updated, name_count = re.subn(rb"<name>[^<]*</name>",
        b"<name>smwtarget swutgt Phase 1</name>", updated)
    if config_count != 1 or name_count != 1:
        raise ValueError("Unsupported export formatting; original VPN material preserved")
    ET.fromstring(updated)
    return updated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip", required=True, type=Path)
    args = parser.parse_args()
    lifecycle.context()
    group = lifecycle.az("group", "show", "--name", lifecycle.GROUPS[2])
    lifecycle.assert_owned(group)
    gateway = lifecycle.az("network", "vnet-gateway", "show", "--resource-group",
                           lifecycle.GROUPS[2], "--name", "vpn-cloud")
    settings = gateway["vpnClientConfiguration"]
    if settings["aadTenant"].rstrip("/") != f"https://login.microsoftonline.com/{lifecycle.TENANT}":
        raise ValueError("Target gateway tenant does not match the allowed tenant")
    with zipfile.ZipFile(args.zip) as archive:
        info = archive.getinfo("AzureVPN/azurevpnconfig.xml")
        if info.file_size > 100000 or info.flag_bits & 1:
            raise ValueError("Unexpected exported VPN archive; nothing extracted")
        content = prepare(archive.read(info), settings)
    output = lifecycle.ROOT / ".local" / "operator-vpn" / "azurevpnconfig-preserved.xml"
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
