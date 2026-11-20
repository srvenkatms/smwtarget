"""Candidate public retail baseline, not a quote, availability claim or full estimate."""
import argparse
import json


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
    parser.add_argument("--hours", required=True, type=float)
    args = parser.parse_args()
    if args.hours <= 0 or args.hours > 8784:
        parser.error("--hours must be in (0,8784]")
    print(json.dumps(baseline(args.hours), indent=2))


if __name__ == "__main__":
    main()
