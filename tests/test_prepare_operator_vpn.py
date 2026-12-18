import re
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


def test_export_declaration_namespace_order_and_provider_bytes_are_preserved():
    original = b'<?xml version="1.0" encoding="utf-8"?>\r\n' + PROFILE.replace(
        b'xmlns="http://schemas.datacontract.org/2004/07/" xmlns:i="http://www.w3.org/2001/XMLSchema-instance"',
        b'xmlns:i="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://schemas.datacontract.org/2004/07/"')
    result = vpn.prepare(original, SETTINGS)
    assert result.split(b"<clientauth>", 1)[0] == original.split(b"<clientauth>", 1)[0]
    for element in ("clientauth", "protocolconfig", "serverlist", "servervalidation"):
        pattern = fr"<{element}>.*?</{element}>".encode()
        assert re.search(pattern, result, re.DOTALL).group() == re.search(pattern, original, re.DOTALL).group()


def test_existing_non_dns_client_configuration_is_preserved_not_discarded():
    original = PROFILE.replace(b'<clientconfig i:nil="true"/>',
        b'<clientconfig><includeroutes><route>synthetic-existing-route</route></includeroutes></clientconfig>')
    with pytest.raises(ValueError, match="Other existing client settings are preserved"):
        vpn.prepare(original, SETTINGS)


def test_cloud_dns_profile_has_native_member_order_and_preserves_provider_material():
    edited = PROFILE.replace(b'<clientconfig i:nil="true"/>', b'''<clientconfig>
<dnsservers><dnsserver>10.60.3.4</dnsserver></dnsservers>
<dnssuffixes><dnssuffix>.site.swutgt.internal</dnssuffix><dnssuffix>.azurecr.io</dnssuffix><dnssuffix>.azurecontainerapps.io</dnssuffix></dnssuffixes>
</clientconfig>''')
    result = vpn.prepare(edited, SETTINGS, cloud_dns=True)
    root = ET.fromstring(result)
    tag = lambda name: f"{{{vpn.NS}}}{name}"
    config = root.find(tag("clientconfig"))
    assert [item.tag for item in config] == [tag("dnssuffixes"), tag("dnsservers")]
    assert [item.text for item in config.find(tag("dnssuffixes"))] == list(vpn.CLOUD_DNS_SUFFIXES)
    assert root.findtext(tag("name")) == "smwtarget swutgt Private evidence"
    for field in ("clientauth", "protocolconfig", "serverlist", "servervalidation"):
        pattern = fr"<{field}>.*?</{field}>".encode()
        assert re.search(pattern, result, re.DOTALL).group() == re.search(pattern, edited, re.DOTALL).group()
    assert vpn.prepare(result, SETTINGS, cloud_dns=True) == result


def test_cloud_dns_does_not_discard_unreviewed_suffixes():
    edited = PROFILE.replace(b'<clientconfig i:nil="true"/>',
        b'<clientconfig><dnssuffixes><dnssuffix>.unrelated.internal</dnssuffix></dnssuffixes></clientconfig>')
    with pytest.raises(ValueError, match="preserved"):
        vpn.prepare(edited, SETTINGS, cloud_dns=True)


def test_monitoring_profile_adds_private_query_dns_without_changing_original_or_auth():
    original = vpn.prepare(PROFILE, SETTINGS, cloud_dns=True)
    updated = vpn.prepare(original, SETTINGS, cloud_dns=True, monitor_dns=True)
    tag = lambda name: f"{{{vpn.NS}}}{name}"
    root = ET.fromstring(updated)
    suffixes = root.find(f"{tag('clientconfig')}/{tag('dnssuffixes')}")
    assert [item.text for item in suffixes] == list(vpn.MONITOR_DNS_SUFFIXES)
    for hostname in ("api.loganalytics.azure.com", "api.monitor.azure.com",
                     "api.privatelink.monitor.azure.com"):
        assert any(hostname.endswith(item.text) for item in suffixes)
    assert root.findtext(tag("name")) == "smwtarget swutgt Monitoring test v2"
    for field in ("clientauth", "protocolconfig", "serverlist", "servervalidation"):
        pattern = fr"<{field}>.*?</{field}>".encode()
        assert re.search(pattern, updated, re.DOTALL).group() == re.search(pattern, original, re.DOTALL).group()
    assert vpn.prepare(original, SETTINGS, cloud_dns=True) == original
    assert vpn.prepare(updated, SETTINGS, cloud_dns=True, monitor_dns=True) == updated
    with pytest.raises(ValueError, match="explicit"):
        vpn.prepare(PROFILE, SETTINGS, monitor_dns=True)


def test_previous_monitoring_profile_can_be_upgraded_without_silently_downgrading_it():
    legacy = vpn.prepare(PROFILE, SETTINGS, cloud_dns=True, monitor_dns=True).replace(
        b"<dnssuffix>.monitor.azure.com</dnssuffix>", b"").replace(
        b"Monitoring test v2", b"Monitoring test")
    updated = vpn.prepare(legacy, SETTINGS, cloud_dns=True, monitor_dns=True)
    assert b"<dnssuffix>.monitor.azure.com</dnssuffix>" in updated
    for field in ("clientauth", "protocolconfig", "serverlist", "servervalidation"):
        pattern = fr"<{field}>.*?</{field}>".encode()
        assert re.search(pattern, updated, re.DOTALL).group() == re.search(pattern, legacy, re.DOTALL).group()
    with pytest.raises(ValueError, match="preserved"):
        vpn.prepare(legacy, SETTINGS, cloud_dns=True)


def test_cosmos_profile_preserves_monitoring_and_provider_material_without_downgrade():
    original = vpn.prepare(PROFILE, SETTINGS, cloud_dns=True, monitor_dns=True)
    updated = vpn.prepare(original, SETTINGS, cloud_dns=True, monitor_dns=True, cosmos_dns=True)
    tag = lambda name: f"{{{vpn.NS}}}{name}"
    root = ET.fromstring(updated)
    suffixes = root.find(f"{tag('clientconfig')}/{tag('dnssuffixes')}")
    for hostname in ("fixture-account.documents.azure.com",
                     "fixture-account-westus3.documents.azure.com",
                     "fixture-account.privatelink.documents.azure.com",
                     "api.loganalytics.azure.com", "api.monitor.azure.com",
                     "api.privatelink.monitor.azure.com"):
        assert any(hostname.endswith(item.text) for item in suffixes)
    assert root.findtext(tag("name")) == "smwtarget swutgt Azure data v3"
    for field in ("clientauth", "protocolconfig", "serverlist", "servervalidation"):
        pattern = fr"<{field}>.*?</{field}>".encode()
        assert re.search(pattern, updated, re.DOTALL).group() == re.search(pattern, original, re.DOTALL).group()
    assert vpn.prepare(original, SETTINGS, cloud_dns=True, monitor_dns=True) == original
    assert vpn.prepare(updated, SETTINGS, cloud_dns=True, monitor_dns=True, cosmos_dns=True) == updated
    with pytest.raises(ValueError, match="preserved"):
        vpn.prepare(updated, SETTINGS, cloud_dns=True, monitor_dns=True)
    unreviewed = original.replace(b"</dnssuffixes>",
        b"<dnssuffix>.unrelated.internal</dnssuffix></dnssuffixes>")
    with pytest.raises(ValueError, match="preserved"):
        vpn.prepare(unreviewed, SETTINGS, cloud_dns=True, monitor_dns=True, cosmos_dns=True)


@pytest.mark.parametrize("cloud_dns,monitor_dns", [(False, False), (False, True), (True, False)])
def test_cosmos_dns_requires_explicit_existing_private_dns_modes(cloud_dns, monitor_dns):
    with pytest.raises(ValueError, match="Cosmos DNS requires explicit"):
        vpn.prepare(PROFILE, SETTINGS, cloud_dns=cloud_dns, monitor_dns=monitor_dns, cosmos_dns=True)


def test_incomplete_cosmos_cli_options_are_rejected_before_azure_access(monkeypatch):
    monkeypatch.setattr("sys.argv", ["prepare_operator_vpn.py", "--profile", "unused.xml", "--cosmos-dns"])
    monkeypatch.setattr(vpn.lifecycle, "context", lambda: pytest.fail("Azure access is not allowed"))
    with pytest.raises(SystemExit) as result:
        vpn.main()
    assert result.value.code == 2


def test_sentinel_blob_dns_upgrade_preserves_provider_bytes_and_previous_profile():
    original = vpn.prepare(PROFILE, SETTINGS, cloud_dns=True, monitor_dns=True, cosmos_dns=True)
    modes = {"cloud_dns": True, "monitor_dns": True, "cosmos_dns": True, "blob_dns": True}
    updated = vpn.prepare(original, SETTINGS, **modes)
    root = ET.fromstring(updated)
    tag = lambda name: f"{{{vpn.NS}}}{name}"
    suffixes = root.find(f"{tag('clientconfig')}/{tag('dnssuffixes')}")
    assert [item.text for item in suffixes] == list(vpn.BLOB_DNS_SUFFIXES)
    for hostname in ("fixture.blob.core.windows.net", "fixture.privatelink.blob.core.windows.net"):
        assert any(hostname.endswith(item.text) for item in suffixes)
    for field in ("clientauth", "protocolconfig", "serverlist", "servervalidation"):
        pattern = fr"<{field}>.*?</{field}>".encode()
        assert re.search(pattern, updated, re.DOTALL).group() == re.search(pattern, original, re.DOTALL).group()
    assert vpn.prepare(original, SETTINGS, cloud_dns=True, monitor_dns=True, cosmos_dns=True) == original
    assert vpn.prepare(updated, SETTINGS, **modes) == updated
    with pytest.raises(ValueError, match="preserved"):
        vpn.prepare(updated, SETTINGS, cloud_dns=True, monitor_dns=True, cosmos_dns=True)
    unreviewed = original.replace(b"</dnssuffixes>", b"<dnssuffix>.unrelated.internal</dnssuffix></dnssuffixes>")
    with pytest.raises(ValueError, match="preserved"):
        vpn.prepare(unreviewed, SETTINGS, **modes)


def test_incomplete_blob_dns_modes_are_rejected_before_azure_access(monkeypatch):
    with pytest.raises(ValueError, match="Blob DNS requires explicit"):
        vpn.prepare(PROFILE, SETTINGS, cloud_dns=True, monitor_dns=True, blob_dns=True)
    monkeypatch.setattr("sys.argv", ["prepare_operator_vpn.py", "--profile", "unused.xml", "--blob-dns"])
    monkeypatch.setattr(vpn.lifecycle, "context", lambda: pytest.fail("Azure access is not allowed"))
    with pytest.raises(SystemExit) as result:
        vpn.main()
    assert result.value.code == 2
