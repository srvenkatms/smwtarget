import xml.etree.ElementTree as ET

import pytest

import prepare_operator_vpn as vpn

SETTINGS = {"aadTenant": "https://login.microsoftonline.com/test-tenant/",
            "aadAudience": "test-audience", "aadIssuer": "https://sts.windows.net/test-tenant/"}
PROFILE = b'''<AzVpnProfile xmlns="http://schemas.datacontract.org/2004/07/" xmlns:i="http://www.w3.org/2001/XMLSchema-instance">
<clientauth><aad><tenant>https://login.microsoftonline.com/test-tenant/</tenant><audience>test-audience</audience><issuer>https://sts.windows.net/test-tenant/</issuer></aad><type>aad</type></clientauth>
<clientconfig i:nil="true"/><name>vnet-cloud</name>
<protocolconfig><transport>original</transport></protocolconfig>
<serverlist><fqdn>original-provider-endpoint</fqdn></serverlist>
<servervalidation><serversecret>synthetic-test-value</serversecret><hash>original-certificate</hash></servervalidation>
</AzVpnProfile>'''


def test_target_dns_is_added_without_replacing_authentication_or_server_validation():
    before = ET.fromstring(PROFILE)
    after = ET.fromstring(vpn.prepare(PROFILE, SETTINGS))
    tag = lambda name: f"{{{vpn.NS}}}{name}"
    for field in ("clientauth", "protocolconfig", "serverlist", "servervalidation"):
        assert ET.tostring(before.find(tag(field))) == ET.tostring(after.find(tag(field)))
    config = after.find(tag("clientconfig"))
    assert f"{{{vpn.XSI}}}nil" not in config.attrib
    assert config.findtext(f"{tag('dnsservers')}/{tag('dnsserver')}") == vpn.DNS_SERVER
    assert config.findtext(f"{tag('dnssuffixes')}/{tag('dnssuffix')}") == vpn.DNS_SUFFIX


def test_wrong_gateway_authentication_is_rejected_without_echoing_profile():
    with pytest.raises(ValueError, match="does not match"):
        vpn.prepare(PROFILE, {**SETTINGS, "aadAudience": "another-gateway"})


def test_existing_different_dns_is_not_silently_replaced():
    different = PROFILE.replace(b'<clientconfig i:nil="true"/>',
        b'<clientconfig><dnsservers><dnsserver>192.0.2.1</dnsserver></dnsservers></clientconfig>')
    with pytest.raises(ValueError, match="preserved"):
        vpn.prepare(different, SETTINGS)
