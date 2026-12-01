import json
import re
import pytest

import lifecycle
import runtime_recovery as recovery
import target_profile as target

TENANT = "11111111-1111-4111-8111-111111111111"
SUBSCRIPTION = "22222222-2222-4222-8222-222222222222"


def test_candidate_preparation_keeps_active_profile_and_approvals_unchanged(tmp_path):
    before = target.check()
    destination = tmp_path / "candidate"
    candidate = target.prepare(TENANT, SUBSCRIPTION, destination)
    assert target.check() == before
    assert target.check(destination) == candidate
    manifest = json.loads((destination / "config" / "deployment.example.json").read_text())
    assert manifest["tenantId"] == TENANT and manifest["subscriptionId"] == SUBSCRIPTION
    assert not any(manifest["prerequisites"].values())
    assert manifest["approvalReference"] == ""
    assert manifest["runtimeImage"] == "" and manifest["hmiSecretUri"] == ""
    assert manifest["estimate"]["allRequiredCostsIncluded"] is False
    assert "costApproval" not in manifest
    assert json.loads((destination / "review-status.json").read_text())["deploymentAuthorized"] is False
    with pytest.raises(ValueError, match="allowed tenant"):
        lifecycle.load_manifest(destination / "config" / "deployment.example.json")
    with pytest.raises(FileExistsError):
        target.prepare(TENANT, SUBSCRIPTION, destination)


@pytest.mark.parametrize("file", ["infra/target-profile.bicep", "site/target/target_scope.json"])
def test_inconsistent_profile_derivatives_fail_closed(tmp_path, file):
    destination = tmp_path / "candidate"
    target.prepare(TENANT, SUBSCRIPTION, destination)
    path = destination.joinpath(*file.split("/"))
    path.write_text(path.read_text().replace(TENANT, SUBSCRIPTION))
    with pytest.raises(ValueError, match="match the reviewed target profile"):
        target.check(destination)


@pytest.mark.parametrize("tenant,subscription", [
    ("not-a-tenant", SUBSCRIPTION), (TENANT.upper(), SUBSCRIPTION + "\n"),
])
def test_invalid_candidate_cannot_create_output(tmp_path, tenant, subscription):
    with pytest.raises(ValueError):
        target.prepare(tenant, subscription, tmp_path / "candidate")
    assert not (tmp_path / "candidate").exists()


def test_blueprint_or_profile_scope_cannot_be_silently_expanded(tmp_path):
    profile = target.check()
    for change in ({"resourceGroups": ["foreign"]}, {"preferredLocation": "eastus"},
                   {"environment": "other"}, {"clientSecret": "not-a-real-secret"}):
        path = tmp_path / "profile.json"
        path.write_text(json.dumps({**profile, **change}))
        with pytest.raises(ValueError):
            target.load_target(path)


def test_same_or_partially_changed_target_is_rejected_before_output(tmp_path):
    profile = target.check()
    for tenant, subscription in ((profile["tenantId"], SUBSCRIPTION),
                                 (TENANT, profile["subscriptionId"])):
        with pytest.raises(ValueError, match="both a different"):
            target.prepare(tenant, subscription, tmp_path / "candidate")
    assert not (tmp_path / "candidate").exists()


def test_new_target_recovery_cannot_inherit_original_vault_operator_or_client(monkeypatch):
    monkeypatch.setattr(recovery, "TENANT", TENANT)
    monkeypatch.setattr(recovery, "SUBSCRIPTION", SUBSCRIPTION)
    for key in ("TARGET_RUNTIME_VAULT_RESOURCE_ID", "TARGET_RUNTIME_OPERATOR_USERNAME",
                "TARGET_RUNTIME_AUTOMATION_CLIENT_ID"):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(ValueError, match="target-scoped"):
        recovery.generate()
    vault = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{recovery.GROUP}/providers/Microsoft.KeyVault/vaults/kv-target-test"
    monkeypatch.setenv("TARGET_RUNTIME_VAULT_RESOURCE_ID", vault)
    monkeypatch.setenv("TARGET_RUNTIME_OPERATOR_USERNAME", "fixture-new-operator")
    monkeypatch.setenv("TARGET_RUNTIME_AUTOMATION_CLIENT_ID", "33333333-3333-4333-8333-333333333333")
    record = recovery.generate()
    recovery.validate(record)
    assert record["vaultResourceId"] == vault
    assert record["operatorUsername"] == "fixture-new-operator"
    record["vaultResourceId"] = recovery.VAULT_ID
    with pytest.raises(ValueError, match="different tenant"):
        recovery.validate(record)


def test_all_workflow_logins_depend_on_owner_verified_profile():
    source = (target.ROOT / ".github" / "workflows" / "environment.yml").read_text()
    blocks = re.split(r"\n(?=  [a-z][a-z0-9-]*:\n)", source.split("\njobs:\n", 1)[1])
    owner = blocks[0]
    assert "id: target_scope" in owner
    assert owner.index("authorize_github()") < owner.index("target_profile.py check")
    logins = []
    for block in blocks:
        if "uses: azure/login@" not in block:
            continue
        assert re.search(r"^    needs: .*owner-authorization", block, re.MULTILINE)
        for login in block.split("\n      - uses: azure/login@")[1:]:
            settings = login.split("\n      - ", 1)[0]
            assert "tenant-id: ${{ needs.owner-authorization.outputs.tenant_id }}" in settings
            assert "subscription-id: ${{ needs.owner-authorization.outputs.subscription_id }}" in settings
            logins.append(settings)
    assert len(logins) == source.count("uses: azure/login@") == 9
