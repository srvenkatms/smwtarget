from copy import deepcopy

import pytest

import hmi_vpn_access as access


def test_readback_requires_exact_https_conduit_and_preserves_existing_rules():
    before = {"nsgRules": {"existing": {"priority": 100}},
              "firewallGroups": {"existing": {"priority": 100}}}
    after = deepcopy(before)
    after["nsgRules"][access.RULE_ID.casefold()] = access.NSG_PROPERTIES
    after["firewallGroups"][access.CONDUIT_ID.casefold()] = access.CONDUIT_PROPERTIES
    access.verify(before, after)
    after["nsgRules"]["existing"]["priority"] = 101
    with pytest.raises(RuntimeError, match="unrelated"):
        access.verify(before, after)


def test_azure_readonly_metadata_does_not_hide_ipv6_or_destination_drift():
    actual = deepcopy(access.CONDUIT_PROPERTIES)
    actual.update(size="0.00158596 MB", provisioningState="Succeeded")
    rule = actual["ruleCollections"][0]["rules"][0]
    rule.update(ipv6Rule=False, destinationFqdns=[], sourceIpGroups=[], destinationIpGroups=[])
    assert access.normalized(actual) == access.normalized(access.CONDUIT_PROPERTIES)
    rule["ipv6Rule"] = True
    assert access.normalized(actual) != access.normalized(access.CONDUIT_PROPERTIES)
    rule["destinationFqdns"] = ["unexpected.example"]
    assert "destinationFqdns" in access.normalized(actual)["ruleCollections"][0]["rules"][0]


@pytest.mark.parametrize("kind", ["nsgRules", "firewallGroups"])
def test_readback_rejects_missing_or_broader_access(kind):
    before = {"nsgRules": {}, "firewallGroups": {}}
    after = {
        "nsgRules": {access.RULE_ID.casefold(): deepcopy(access.NSG_PROPERTIES)},
        "firewallGroups": {access.CONDUIT_ID.casefold(): deepcopy(access.CONDUIT_PROPERTIES)},
    }
    if kind == "nsgRules":
        after[kind][access.RULE_ID.casefold()]["destinationAddressPrefix"] = "*"
    else:
        after[kind][access.CONDUIT_ID.casefold()]["ruleCollections"][0]["rules"][0]["destinationPorts"] = ["443", "502"]
    with pytest.raises(RuntimeError):
        access.verify(before, after)


@pytest.mark.parametrize("kind", ["Delete", "Deploy", "Modify"])
def test_plan_rejects_out_of_scope_mutations(kind):
    with pytest.raises(ValueError, match="exceeds"):
        access.validate_plan({"changes": [{"changeType": kind, "resourceId": access.POLICY_ID}]})


def test_plan_accepts_only_two_additive_children():
    access.validate_plan({"changes": [
        {"changeType": "Create", "resourceId": access.RULE_ID},
        {"changeType": "Create", "resourceId": access.CONDUIT_ID},
    ]})


def test_group_preview_requires_repository_template(monkeypatch, tmp_path):
    template = tmp_path / "hmi-vpn-access.bicep"
    monkeypatch.setattr(access.lifecycle, "bicep_template", lambda name: template)
    access.lifecycle.guard_azure_command(
        ["az", "deployment", "group", "what-if", "--template-file", str(template)])
    with pytest.raises(ValueError, match="repository"):
        access.lifecycle.guard_azure_command(
            ["az", "deployment", "group", "what-if", "--template-file", str(tmp_path / "other.bicep")])


@pytest.mark.parametrize("approval", ["", None, " "])
def test_missing_approval_stops_before_azure(monkeypatch, approval):
    monkeypatch.setattr(access.site_power, "inventory", lambda manifest: pytest.fail("No Azure calls"))
    with pytest.raises(ValueError, match="approval"):
        access.operate({}, approval, deploy=True)


def test_snapshot_rejects_existing_priority_collision(monkeypatch):
    monkeypatch.setattr(access, "get", lambda rid: {
        "id": access.NSG_ID,
        "properties": {"securityRules": [{"id": access.NSG_ID + "/securityRules/other",
                                         "properties": {"priority": 120}}]},
    } if rid == access.NSG_ID else {"value": []})
    with pytest.raises(ValueError, match="occupied"):
        access.snapshot()
