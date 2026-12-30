"""Package and verify the immutable Bicep build produced by GitHub Actions."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from target_profile import check as check_target_profile

TEMPLATES = ("main", "runner", "runner-command", "authentication", "deployment-access",
             "retained-secrets", "runtime-secrets", "runtime-secret-access",
             "workspace-bootstrap", "workspace-access", "workspace-query-access", "tenant-vpn", "site-command",
             "operator-user-access", "hmi-vpn-access", "hmi-update", "session-network", "session-firewall",
             "evidence-registration", "evidence-portal", "evidence-permissions", "evidence-rollout",
             "evidence-reader-group", "evidence-utility-sync-access",
             "workspace-session-foundation", "workspace-session-registration", "workspace-session-credential",
             "replacement-pair", "replacement-addresses", "replacement-maintenance", "replacement-access",
             "paired-runtime-maintenance", "security-configuration", "utility-configuration",
             "monitoring-knowledge-read", "monitoring-foundation", "cyber-impact-agent", "target-role-groups",
             "evidence-email-egress", "monitoring-agent-update", "evidence-foundry-egress",
             "monitoring-invocation-access", "monitoring-provider-invocation-access",
             "procedure-library-access", "monitoring-model-update",
             "native-security-read-access", "evidence-native-security-egress",
             "sentinel-identities", "sentinel-foundation", "sentinel-health", "sentinel-runtime", "sentinel-automation")
MANIFEST = "bicep-build.json"
MAX_TEMPLATE_BYTES = 8 * 1024 ** 2


def property_copy_names(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "copy" and isinstance(child, list):
                yield from (item.get("name") for item in child if isinstance(item, dict))
                yield from property_copy_names(child)
            elif key not in ("template", "resources"):
                yield from property_copy_names(child)
    elif isinstance(value, list):
        for child in value:
            yield from property_copy_names(child)


def validate_copy_names(value):
    if isinstance(value, dict):
        copy = value.get("copy")
        if "type" in value and "apiVersion" in value and isinstance(copy, dict):
            name = copy.get("name")
            if name and name in property_copy_names(value.get("properties", {})):
                raise ValueError(f"ARM resource/property copy loop name collision: {name}")
        for child in value.values():
            validate_copy_names(child)
    elif isinstance(value, list):
        for child in value:
            validate_copy_names(child)


def validate_workspace_writes(value):
    if not isinstance(value, dict):
        return
    resources = value.get("resources", [])
    if isinstance(resources, dict):
        resources = list(resources.values())
    sentinel = any(r.get("type") == "Microsoft.SecurityInsights/onboardingStates" for r in resources)
    for resource in resources:
        kind = resource.get("type")
        is_link = (kind == "Microsoft.Insights/privateLinkScopes/scopedResources"
                   and "'workspace'" in resource.get("name", ""))
        if kind == "Microsoft.SecurityInsights/onboardingStates" or is_link:
            dependencies = resource.get("dependsOn", [])
            if not any("'Microsoft.OperationalInsights/workspaces/tables'" in dependency
                       and "'TargetEvidence_CL'" in dependency for dependency in dependencies):
                raise ValueError("Workspace metadata writes must wait for the evidence table")
            if is_link and sentinel and not any(
                    "'Microsoft.SecurityInsights/onboardingStates'" in dependency
                    for dependency in dependencies):
                raise ValueError("Workspace private link must wait for Sentinel metadata updates")
        properties = resource.get("properties", {})
        if isinstance(properties, dict):
            validate_workspace_writes(properties.get("template", {}))


def validate_evidence_conditions(value):
    if isinstance(value, dict):
        if (value.get("type") == "Microsoft.Authorization/roleAssignments"
                and isinstance(value.get("properties"), dict)):
            condition = value["properties"].get("condition")
            if isinstance(condition, str):
                columns = re.findall(
                    r"@Resource\[Microsoft\.OperationalInsights/workspaces/tables/record:([^\]]+)\]",
                    condition)
                if any(not column.endswith("<$key_case_sensitive$>") for column in columns):
                    raise ValueError("Evidence row conditions require the explicit case-sensitive dictionary-key marker")
        for child in value.values():
            validate_evidence_conditions(child)
    elif isinstance(value, list):
        for child in value:
            validate_evidence_conditions(child)


def template_bytes(directory, name):
    if name not in TEMPLATES:
        raise ValueError("Unknown Bicep deployment entry point")
    path = directory / f"{name}.json"
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_TEMPLATE_BYTES:
        raise ValueError(f"Missing, linked or oversized compiled Bicep template: {name}")
    raw = path.read_bytes()
    value = json.loads(raw)
    if not isinstance(value, dict) or "$schema" not in value or "resources" not in value:
        raise ValueError(f"Invalid compiled ARM template: {name}")
    validate_copy_names(value)
    validate_workspace_writes(value)
    validate_evidence_conditions(value)
    return raw


def package(directory, commit):
    check_target_profile()
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("An immutable 40-character build commit is required")
    manifest = {"commit": commit, "files": {
        f"{name}.json": hashlib.sha256(template_bytes(directory, name)).hexdigest() for name in TEMPLATES}}
    raw = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (directory / MANIFEST).write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def verify(directory, commit, expected_manifest_sha):
    check_target_profile()
    if not re.fullmatch(r"[a-f0-9]{40}", commit or ""):
        raise ValueError("Immutable GitHub workflow commit required for a compiled deployment")
    if not re.fullmatch(r"[a-f0-9]{64}", expected_manifest_sha or ""):
        raise ValueError("Bicep build job's manifest SHA-256 output is required")
    path = directory / MANIFEST
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
        raise ValueError("Missing or invalid Bicep build manifest")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_manifest_sha:
        raise ValueError("Bicep build manifest does not match the GitHub build job")
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or manifest.get("commit") != commit:
        raise ValueError("Bicep artifact belongs to another immutable commit")
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != {f"{name}.json" for name in TEMPLATES}:
        raise ValueError("Bicep artifact does not contain exactly the required deployment entry points")
    for name in TEMPLATES:
        if hashlib.sha256(template_bytes(directory, name)).hexdigest() != files[f"{name}.json"]:
            raise ValueError(f"Compiled Bicep template integrity check failed: {name}")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["package", "verify"])
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--manifest-sha256")
    args = parser.parse_args()
    try:
        if args.action == "package":
            print(package(args.directory, args.commit))
        else:
            verify(args.directory, args.commit, args.manifest_sha256)
            print("Bicep templates match the immutable build commit and trusted build-job hash.")
    except (ValueError, OSError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
