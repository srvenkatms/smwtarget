import base64
import copy
import json
import uuid
from pathlib import Path

import pytest

import bootstrap
import lifecycle
from publish_context import validate

ROOT = Path(__file__).resolve().parents[1]


def manifest():
    return json.loads((ROOT / "config" / "deployment.example.json").read_text())


def test_unknown_budget_period_blocks_before_any_azure_call(monkeypatch):
    calls = []
    monkeypatch.setattr(lifecycle, "az", lambda *args: calls.append(args))
    data = manifest()
    data["budgetPeriod"] = None
    with pytest.raises(ValueError, match="budget period"):
        lifecycle.preflight(data)
    assert calls == []


def test_confirmed_monthly_period_does_not_authorize_deployment(monkeypatch):
    calls = []
    monkeypatch.setattr(lifecycle, "az", lambda *args: calls.append(args))
    data = manifest()
    assert data["budgetPeriod"] == lifecycle.CONFIG["budgetPeriod"] == "Monthly"
    assert data["budgetAmount"] == lifecycle.CONFIG["budgetAmount"] == 1500
    assert data["budgetPeriodConfirmation"]
    assert data["estimate"]["period"] == "Monthly"
    assert data["estimate"]["allRequiredCostsIncluded"] is False
    assert data["prerequisites"]["costEstimateReviewed"] is False
    with pytest.raises(ValueError, match="deployment approval"):
        lifecycle.preflight(data)
    assert calls == []


def test_period_confirmation_cannot_bypass_incomplete_cost_review(monkeypatch):
    calls = []
    monkeypatch.setattr(lifecycle, "az", lambda *args: calls.append(args))
    data = manifest()
    data["approvalReference"] = "test-reference-not-real-approval"
    data["budgetContactEmails"] = ["test@example.invalid"]
    with pytest.raises(ValueError, match="all required"):
        lifecycle.preflight(data)
    assert calls == []


def test_context_never_uses_an_inherited_subscription(monkeypatch):
    monkeypatch.setattr(lifecycle, "az", lambda *args: {"id": "different", "tenantId": lifecycle.TENANT})
    with pytest.raises(RuntimeError, match="Wrong Azure context"):
        lifecycle.context()


def test_all_az_commands_have_explicit_subscription(monkeypatch):
    calls = []
    monkeypatch.setattr(lifecycle, "run", lambda args: calls.append(args) or "{}")
    lifecycle.az("group", "list")
    assert calls[0][calls[0].index("--subscription") + 1] == lifecycle.SUBSCRIPTION


@pytest.mark.parametrize("name,tags", [
    ("rg-existing-route-a", {"managedBy": "smwtarget", "environment": "swutgt-phase1"}),
    (lifecycle.GROUPS[0], {}),
    (lifecycle.GROUPS[1], {"managedBy": "other", "environment": "swutgt-phase1"}),
])
def test_destroy_rejects_nonowned_groups(name, tags):
    with pytest.raises(ValueError):
        lifecycle.assert_owned({"name": name, "tags": tags})


def test_destroy_requires_explicit_evidence_loss_confirmation(monkeypatch):
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No destructive call permitted"))
    with pytest.raises(ValueError, match="INCLUDING ALL RETAINED EVIDENCE"):
        lifecycle.destroy(manifest(), "yes")


def test_context_rejects_unreviewed_publication_and_dangling_relationships():
    seed = json.loads((ROOT / "seed" / "context.json").read_text())
    validate(seed)
    with pytest.raises(ValueError, match="approval"):
        validate(seed, approved=True)
    broken = copy.deepcopy(seed)
    broken["relationships"][0]["target"] = "missing"
    with pytest.raises(ValueError, match="Dangling"):
        validate(broken)


def test_bootstrap_digest_pins_and_excludes_secret_values():
    data = manifest()
    registry = "acrtarget.azurecr.io"
    for field in ("runtimeImage", "openplcImage"):
        data[field] = registry + "/target@sha256:" + "a" * 64
    for name in ("hmi", "edge"):
        data[name + "SecretUri"] = "https://external.vault.azure.net/secrets/" + name + "/" + "a" * 32
        data[name + "SecretResourceId"] = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/external/providers/Microsoft.KeyVault/vaults/external/secrets/{name}"
    foundation = {"registry": registry, "dceEndpoint": "https://dce.example", "dcrImmutableId": "dcr-test"}
    rendered = bootstrap.render(data, foundation)
    assert set(rendered) == {"plant", "hmi", "gateway"}
    for value in rendered.values():
        decoded = base64.b64decode(value).decode()
        assert len(decoded.encode()) < 65536
        assert "HMI_SESSION_KEY=" not in decoded
    data["runtimeImage"] = registry + "/target:latest"
    with pytest.raises(ValueError, match="digest"):
        bootstrap.render(data, foundation)


def test_partial_deployment_cleanup_matches_only_owned_external_roles(monkeypatch):
    secret = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/external/providers/Microsoft.KeyVault/vaults/auth/secrets/hmi"
    principal = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    assignment = str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
                               "-".join((secret, principal, "runtime-secret"))))
    own = {"name": assignment, "principalId": principal,
           "roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6",
           "id": secret + "/providers/Microsoft.Authorization/roleAssignments/" + assignment}
    unrelated = {**own, "name": "unrelated", "id": "do-not-delete"}
    monkeypatch.setattr(lifecycle, "az", lambda *args: [own, unrelated])
    assert lifecycle.external_assignments({"hmiSecretResourceId": secret}, [
        {"name": "vm-tgt-hmi", "identity": {"principalId": principal}}
    ]) == [own["id"]]


def test_deployment_outputs_never_overwrite_the_recreation_manifest(tmp_path, monkeypatch):
    local = tmp_path / ".local"
    local.mkdir()
    file = local / "deployment.json"
    file.write_text('{"approvalReference":"preserve-me"}')
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(lifecycle, "preflight", lambda manifest: None)
    monkeypatch.setattr(lifecycle, "compile_bicep", lambda: None)
    monkeypatch.setattr(lifecycle, "parameters", lambda *args: {})
    monkeypatch.setattr(lifecycle, "az", lambda *args: False if args[:2] == ("group", "exists") else None)
    monkeypatch.setattr(lifecycle, "outputs", lambda: {"foundation": {"registry": "test-registry"}})
    lifecycle.deploy({"location": "westus3"}, "foundation")
    assert json.loads(file.read_text()) == {"approvalReference": "preserve-me"}
    assert json.loads((local / "deployment-outputs.json").read_text())["foundation"]["registry"] == "test-registry"
