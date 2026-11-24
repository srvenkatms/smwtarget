"""Add only private VPN-to-HMI HTTPS; never change authentication, PLC or VM state."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import lifecycle
import site_power

NAME = "vpn-hmi-https"
PREFIX = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
          "/providers/Microsoft.Network")
NSG_ID = PREFIX + "/networkSecurityGroups/nsg-supervisory"
POLICY_ID = PREFIX + "/firewallPolicies/policy-site"
RULE_ID = NSG_ID + "/securityRules/" + NAME
CONDUIT_ID = POLICY_ID + "/ruleCollectionGroups/" + NAME
NSG_PROPERTIES = {
    "priority": 120, "access": "Allow", "direction": "Inbound", "protocol": "Tcp",
    "sourceAddressPrefix": "10.250.0.0/24", "sourcePortRange": "*",
    "destinationAddressPrefix": "10.50.2.4", "destinationPortRange": "443",
}
CONDUIT_PROPERTIES = {
    "priority": 110,
    "ruleCollections": [{
        "name": NAME, "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
        "priority": 100, "action": {"type": "Allow"}, "rules": [{
            "name": NAME, "ruleType": "NetworkRule", "ipProtocols": ["TCP"],
            "sourceAddresses": ["10.250.0.0/24"],
            "destinationAddresses": ["10.50.2.4"], "destinationPorts": ["443"],
        }],
    }],
}


def normalized(value):
    if isinstance(value, dict):
        return {key: normalized(item) for key, item in value.items()
                if key not in ("etag", "provisioningState", "size") and item not in (None, [], "")
                and not (key == "ipv6Rule" and item is False)}
    if isinstance(value, list):
        return [normalized(item) for item in value]
    return value


def get(resource_id):
    return lifecycle.az("rest", "--method", "get", "--url",
                        f"https://management.azure.com{resource_id}?api-version=2023-11-01")


def snapshot():
    nsg = get(NSG_ID)
    if nsg["id"].casefold() != NSG_ID.casefold():
        raise ValueError("Unexpected supervisory NSG scope")
    rules = nsg["properties"]["securityRules"]
    groups = get(POLICY_ID + "/ruleCollectionGroups")
    if groups.get("nextLink"):
        raise ValueError("Firewall collection inventory is incomplete")
    conduits = groups["value"]
    for entries, expected_id, expected_properties, priority in (
            (rules, RULE_ID, NSG_PROPERTIES, 120),
            (conduits, CONDUIT_ID, CONDUIT_PROPERTIES, 110)):
        for item in entries:
            if item["id"].casefold() == expected_id.casefold():
                if normalized(item["properties"]) != normalized(expected_properties):
                    raise ValueError("Existing VPN-HMI rule differs; refusing to overwrite drift")
            elif item["properties"]["priority"] == priority:
                raise ValueError("VPN-HMI rule priority is already occupied")
    return {
        "nsgRules": {item["id"].casefold(): normalized(item["properties"]) for item in rules},
        "firewallGroups": {item["id"].casefold(): normalized(item["properties"]) for item in conduits},
    }


def verify(before, after):
    for name, resource_id, properties in (
            ("nsgRules", RULE_ID, NSG_PROPERTIES),
            ("firewallGroups", CONDUIT_ID, CONDUIT_PROPERTIES)):
        expected = {**before[name], resource_id.casefold(): normalized(properties)}
        if after[name] != expected:
            raise RuntimeError("VPN-HMI readback failed or unrelated security rules changed")


def validate_plan(plan):
    changes = plan.get("changes")
    if not isinstance(changes, list):
        raise ValueError("ARM what-if changes are missing")
    for change in changes:
        if change["changeType"] in ("Ignore", "NoChange"):
            continue
        if (change["changeType"] not in ("Create", "Modify")
                or change["resourceId"].casefold() not in (RULE_ID.casefold(), CONDUIT_ID.casefold())):
            raise ValueError("ARM what-if exceeds the two approved VPN-HMI child resources")


def operate(manifest, approval, *, deploy=False):
    if not isinstance(approval, str) or not approval.strip() or len(approval) > 256:
        raise ValueError("Explicit VPN-HMI access approval reference required")
    if deploy and lifecycle.run(["git", "status", "--porcelain", "--untracked-files=no"]).strip():
        raise ValueError("Commit reviewed tracked changes before deploying VPN-HMI access")
    vms = site_power.inventory(manifest)
    before = snapshot()
    template = lifecycle.bicep_template("hmi-vpn-access")
    command = ("deployment", "group", "what-if", "--resource-group", lifecycle.GROUPS[0],
               "--name", NAME, "--template-file", str(template), "--result-format", "FullResourcePayloads",
               "--no-pretty-print")
    plan = lifecycle.az(*command)
    validate_plan(plan)
    receipt = {
        "observedAtUtc": datetime.now(timezone.utc).isoformat(),
        "approvalReference": approval, "utilityIdentitiesBefore": vms,
        "sourceCommit": lifecycle.run(["git", "rev-parse", "HEAD"]).strip(),
        "templateSourceSha256": hashlib.sha256(template.read_bytes()).hexdigest(),
        "securityRulesBefore": before,
        "approvedResourceIds": [RULE_ID, CONDUIT_ID], "plan": plan,
        "deployed": False, "rulesVerified": False, "humanHmiControlVerified": False,
        "rdpFixed": False,
    }
    path = lifecycle.ROOT / ".local" / "hmi-vpn-access-receipt.json"
    site_power.save(path, receipt)
    if deploy:
        if snapshot() != before:
            raise RuntimeError("Security rules changed after planning; refusing deployment")
        mutations = [change for change in plan["changes"]
                     if change["changeType"] not in ("Ignore", "NoChange")]
        if mutations:
            lifecycle.az("deployment", "group", "create", "--resource-group", lifecycle.GROUPS[0],
                         "--name", NAME, "--template-file", str(template))
            receipt["deployed"] = True
        site_power.save(path, receipt)
        verify(before, snapshot())
        if site_power.inventory(manifest) != vms:
            raise RuntimeError("Utility identities changed during VPN-HMI configuration")
        receipt["rulesVerified"] = True
        receipt["verifiedAtUtc"] = datetime.now(timezone.utc).isoformat()
        site_power.save(path, receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--approval-reference", required=True)
    parser.add_argument("--deploy", action="store_true")
    args = parser.parse_args()
    result = operate(lifecycle.load_manifest(args.manifest), args.approval_reference, deploy=args.deploy)
    print(json.dumps({key: value for key, value in result.items()
                      if key not in ("plan", "securityRulesBefore")}, indent=2))


if __name__ == "__main__":
    main()
