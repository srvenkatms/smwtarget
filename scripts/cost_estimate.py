"""Candidate public retail baseline, not a quote, availability claim or full estimate."""
import argparse
import json
import math
from pathlib import Path


def on_demand(policy):
    expected = {"billingHours", "sessions", "sessionHours", "rebuildHours",
                "retainedMonthlyUSD", "sessionHourlyUSD", "rebuildHourlyUSD",
                "additionalMonthlyUSD", "costCoverageReviewed", "estimateReference"}
    if not isinstance(policy, dict) or set(policy) != expected:
        raise ValueError("Complete on-demand cost policy required; unknown fields are not accepted")
    for name in expected - {"costCoverageReviewed", "estimateReference"}:
        value = policy[name]
        try:
            valid = type(value) in (int, float) and math.isfinite(value) and value >= 0
        except OverflowError:
            valid = False
        if not valid:
            raise ValueError(f"{name} requires an explicit finite nonnegative number")
    if type(policy["sessions"]) is not int or not 1 <= policy["sessions"]:
        raise ValueError("sessions must be a positive integer")
    if not 672 <= policy["billingHours"] <= 744:
        raise ValueError("billingHours must represent a reviewed month of 672-744 hours")
    if type(policy["costCoverageReviewed"]) is not bool:
        raise ValueError("costCoverageReviewed must be an explicit boolean")
    if not isinstance(policy["estimateReference"], str) or not policy["estimateReference"].strip():
        raise ValueError("A dated, reviewed rate/retention estimate reference is required")
    active_hours = policy["sessions"] * policy["sessionHours"]
    rebuild_hours = policy["sessions"] * policy["rebuildHours"]
    if active_hours + rebuild_hours > policy["billingHours"]:
        raise ValueError("Session and rebuild/cleanup hours exceed the billing month")
    components = {
        "retained": policy["retainedMonthlyUSD"],
        "sessions": active_hours * policy["sessionHourlyUSD"],
        "rebuildAndCleanup": rebuild_hours * policy["rebuildHourlyUSD"],
        "additional": policy["additionalMonthlyUSD"],
    }
    if not all(math.isfinite(value) for value in components.values()) or not math.isfinite(sum(components.values())):
        raise ValueError("Calculated costs must be finite")
    budget = json.loads((Path(__file__).resolve().parents[1] / "config" / "environment.json").read_text())
    total = sum(components.values())
    return {
        "currency": "USD", "period": "Monthly", "assumptions": policy,
        "activeHours": active_hours, "rebuildAndCleanupHours": rebuild_hours,
        "components": components, "total": total, "budgetAmount": budget["budgetAmount"],
        "budgetComparison": ("inputs-not-reviewed" if not policy["costCoverageReviewed"] else
                             "within-estimated-budget" if total <= budget["budgetAmount"] else
                             "estimate-exceeds-budget"),
        "allRequiredCostsIncluded": policy["costCoverageReviewed"],
        "deploymentAuthorized": False, "cloudRestoreVerified": False,
        "limitations": [
            "Caller-supplied estimate, not an Azure forecast, approval or enforced spending cap.",
            "Retained resources are charged for the whole month, not just session hours.",
            "Include licensing, network minimums, retries, failed deletion, backup, tax and CI costs.",
            "VM-only pause retains firewall, VPN, DNS, disks, stores and other resource charges.",
            "Do not use full-rebuild rates until retained-data dependencies and cloud restore are proven.",
        ],
    }


def baseline(hours):
    rates = {"threeLinuxB2s": 3 * 0.0416, "windowsB2ms": 0.0912,
             "oneStandardFirewall": 1.25, "twoVpnGw1AZ": 2 * 0.21, "searchBasic": 0.101}
    costs = {name: round(rate * hours, 2) for name, rate in rates.items()}
    return {"region": "westus3", "currency": "USD", "hours": hours,
            "retailRateDate": "2026-11-19", "candidateOnly": True,
            "components": costs, "subtotal": round(sum(costs.values()), 2),
            "allRequiredCostsIncluded": False,
            "excluded": ["Actual configured Windows D2s_v5 price difference", "OS disks", "ACR Premium",
                         "Private endpoints", "Private DNS Resolver", "Public IPs", "Cosmos/Blob/Search storage",
                         "Logs ingestion/retention", "Sentinel", "Security licensing", "Traffic processing/egress",
                         "Backup/export/restore", "Tax and subscription-specific rates"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--hours", type=float)
    mode.add_argument("--on-demand-policy", type=Path)
    args = parser.parse_args()
    if args.on_demand_policy:
        try:
            result = on_demand(json.loads(args.on_demand_policy.read_text(encoding="utf-8")))
        except (ValueError, OSError) as error:
            parser.error(str(error))
        print(json.dumps(result, indent=2, allow_nan=False))
        return
    if args.hours <= 0 or args.hours > 8784:
        parser.error("--hours must be in (0,8784]")
    print(json.dumps(baseline(args.hours), indent=2))


if __name__ == "__main__":
    main()
