"""Offline case-bound process impact drafts; no approved impact or cyber verdict."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "site"))
from target.utility_impact import build_impact_draft, read_input


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--context", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        packet = build_impact_draft(read_input(args.input), read_input(args.context),
                                    datetime.now(timezone.utc))
        with args.output.open("x", encoding="utf-8") as output:
            output.write(json.dumps(packet, indent=2, allow_nan=False) + "\n")
        print("Impact draft saved; mappings, source authenticity and operational impact require review.")
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
