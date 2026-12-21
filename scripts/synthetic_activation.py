"""Explicit opt-in of the existing private lab's bounded Azure test-data section."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import evidence_portal
import lifecycle
from replacement_pair import AzureRead
from sentinel_lifecycle import publication

sys.path.insert(0, str(lifecycle.ROOT / "site"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli-python", type=Path, required=True)
    parser.add_argument("--azure-config", type=Path, required=True)
    parser.add_argument("--publication", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--configuration-version", type=int, required=True)
    parser.add_argument("--approval-reference", required=True)
    parser.add_argument("--enable-lab-ingestion", action="store_true", required=True)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if (not directory.is_relative_to(lifecycle.ROOT / ".local") or directory.exists()
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", args.approval_reference)):
        parser.error("A new worktree-local receipt directory and explicit approval reference are required")
    os.environ["AZURE_CONFIG_DIR"] = str(args.azure_config.resolve(strict=True))
    publication(args.publication.resolve(strict=True))
    published = json.loads(args.publication.read_text(encoding="utf-8"))
    published["sourceSha"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=lifecycle.ROOT, text=True).strip()
    azure = AzureRead(args.cli_python.resolve(strict=True))
    prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/providers/Microsoft.Insights/"
    endpoint = azure.get(prefix + "dataCollectionEndpoints/dce-target", "2023-03-11")
    rule = azure.get(prefix + "dataCollectionRules/dcr-target-evidence", "2023-03-11")
    configured = {"endpoint": endpoint["properties"]["logsIngestion"]["endpoint"],
                  "ruleId": rule["properties"]["immutableId"], "configurationVersion": args.configuration_version}
    result = evidence_portal.rollout_current_generation(
        azure, directory, published, synthetic_settings=configured)
    result["approvalReference"] = args.approval_reference
    (directory / "activation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
