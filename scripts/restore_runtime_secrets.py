"""Owner-controlled recovery from GitHub to the retained vault through Bicep."""
import argparse
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import environment
import lifecycle
import runtime_recovery as recovery


def checked_record():
    environment.authorize_github()
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise ValueError("Runtime restore must execute in the authorized GitHub workflow")
    expected = os.environ.get("TARGET_RUNTIME_RECOVERY_SHA256", "")
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("Runtime recovery requires the independently recorded source fingerprint")
    record = json.loads(os.environ["TARGET_RUNTIME_RECOVERY_JSON"])
    if not hmac.compare_digest(expected, recovery.digest(record)):
        raise ValueError("GitHub runtime recovery differs from the recorded source fingerprint")
    metadata = recovery.validate(record)
    return record, metadata


def restore():
    record, metadata = checked_record()
    binding = recovery.target_binding()
    os.environ.pop("TARGET_RUNTIME_RECOVERY_JSON", None)
    template = lifecycle.bicep_template("runtime-secrets")
    account = lifecycle.context()
    if (account["user"]["type"] != "servicePrincipal"
            or account["user"]["name"].casefold() != binding["client"]):
        raise ValueError("Runtime restore requires the dedicated Actions identity")
    identity = lifecycle.az("identity", "show", "--name", "id-swutgt-github-actions",
                            "--resource-group", "rg-swutgt-authentication")
    expected_identity = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/rg-swutgt-authentication/"
                         "providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-swutgt-github-actions")
    if (identity.get("id", "").casefold() != expected_identity.casefold()
            or identity.get("clientId", "").casefold() != binding["client"]):
        raise ValueError("Runtime restore caller is not the canonical target automation identity")
    vault_name = binding["vault"].rsplit("/", 1)[1]
    vault = lifecycle.az("keyvault", "show", "--name", vault_name)
    if (vault["id"].casefold() != binding["vault"].casefold()
            or vault.get("tags", {}).get("managedBy") != "smwtarget"
            or vault.get("tags", {}).get("environment") != "swutgt-retained-secrets"
            or vault["properties"].get("enableRbacAuthorization") is not True
            or vault["properties"].get("publicNetworkAccess") != "Disabled"
            or vault["properties"].get("enablePurgeProtection") is not True
            or vault["properties"].get("networkAcls", {}).get("bypass") != "None"):
        raise ValueError("Retained vault identity, ownership or security configuration changed")
    values = {
        "allowedTenantId": recovery.TENANT, "allowedSubscriptionId": recovery.SUBSCRIPTION,
        "hmiPayload": record["hmi"], "edgePayload": record["edge"],
        "expiresOn": metadata["expiresOn"],
    }
    with tempfile.TemporaryDirectory(prefix="target-runtime-restore-") as directory:
        path = Path(directory) / "secure.parameters.json"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
                       "contentVersion": "1.0.0.0",
                       "parameters": {name: {"value": value} for name, value in values.items()}}, stream)
        command = ["az", "deployment", "group", "create", "--name", "smwtarget-runtime-secrets",
                   "--resource-group", recovery.GROUP, "--subscription", recovery.SUBSCRIPTION,
                   "--template-file", str(template), "--parameters", f"@{path}",
                   "--query", "properties.outputs", "--only-show-errors", "-o", "json"]
        lifecycle.guard_azure_command(command)
        executable = shutil.which("az")
        if not executable:
            raise RuntimeError("Azure CLI is unavailable")
        result = subprocess.run([executable, *command[1:]], capture_output=True, text=True,
                                check=False, cwd=lifecycle.ROOT)
        if result.returncode:
            raise RuntimeError(f"Runtime ARM publication failed ({result.returncode}); secure output suppressed")
        outputs = json.loads(result.stdout)
    receipt = {"workflowSha": os.environ["GITHUB_WORKFLOW_SHA"],
               "recoverySha256": recovery.digest(record),
               "payloadSha256": {role: metadata[role] for role in ("hmi", "edge")},
               "expiresOn": metadata["expiresOn"],
               "privateValueReadVerified": False}
    for role in ("hmi", "edge"):
        uri = outputs[f"{role}SecretUri"]["value"]
        if not re.fullmatch(
                rf"https://{re.escape(vault_name)}\.vault\.azure\.net/secrets/{role}-runtime/[a-f0-9]{{32}}", uri):
            raise ValueError("ARM did not return the expected versioned runtime secret URI")
        receipt[f"{role}SecretUri"] = uri
    path = lifecycle.ROOT / ".local" / "runtime-recovery-receipt.json"
    environment.write_json(path, receipt)
    print("GitHub recovery material matched its recorded fingerprint and cryptographic checks.")
    print("Bicep published both runtime secrets without enabling public vault access.")
    print("Private data-plane value comparison is still required; recovery approval was not changed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["check", "restore"])
    args = parser.parse_args()
    if args.operation == "check":
        checked_record()
        print("Runtime recovery fingerprint, scope, credentials and certificate pairs validated.")
    else:
        restore()


if __name__ == "__main__":
    main()
