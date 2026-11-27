import io
import json
import os
import base64
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import lifecycle
import recovery_inputs as recovery
from cost_estimate import on_demand

ROOT = Path(__file__).resolve().parents[1]
KEY = b"fixture-only".ljust(32, b"-")


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    monkeypatch.setattr(lifecycle, "az", lambda *args, **kwargs: pytest.fail("No Azure calls allowed"))
    manifest = json.loads((ROOT / "config" / "deployment.example.json").read_text())
    manifest["runtimeImage"] = "acrtest.azurecr.io/target-runtime@sha256:" + "a" * 64
    manifest["openplcImage"] = "acrtest.azurecr.io/target-openplc@sha256:" + "b" * 64
    deployment = tmp_path / "deployment.json"
    deployment.write_text(json.dumps(manifest), encoding="utf-8")
    context = tmp_path / "context.json"
    context.write_bytes((ROOT / "seed" / "context.json").read_bytes())
    evidence = tmp_path / "audit.json"
    evidence.write_bytes(b'{"fixtureOnly":true,"event":"test-only-local-export"}')
    archive = tmp_path / "inputs.enc"
    return deployment, context, evidence, archive


def packaged(inputs):
    deployment, context, evidence, archive = inputs
    fingerprint = recovery.bundle(deployment, context, {"exports/audit.bin": evidence}, "a" * 40, archive, KEY)
    return archive, fingerprint


def test_encrypted_local_roundtrip_preserves_bytes_without_azure_acceptance(inputs, tmp_path):
    archive, fingerprint = packaged(inputs)
    assert inputs[2].read_bytes() not in archive.read_bytes()
    metadata, files = recovery.verify(archive, fingerprint, KEY)
    assert files["deployment.json"] == inputs[0].read_bytes()
    assert metadata["cloudRestoreVerified"] is False
    assert metadata["cloudExportCompletenessVerified"] is False
    destination = tmp_path / "restore"
    receipt = recovery.restore(archive, fingerprint, KEY, destination)
    assert (destination / "exports" / "audit.bin").read_bytes() == inputs[2].read_bytes()
    assert (destination / "context.json").read_bytes() == inputs[1].read_bytes()
    assert receipt["azureChangesPerformed"] is False
    assert receipt["cloudRestoreVerified"] is False
    assert json.loads((destination / "local-restore-receipt.json").read_text()) == receipt


def test_fingerprint_key_and_authenticated_tamper_are_independent_checks(inputs):
    archive, fingerprint = packaged(inputs)
    with pytest.raises(ValueError, match="fingerprint"):
        recovery.verify(archive, "0" * 64, KEY)
    with pytest.raises(ValueError, match="authentication failed"):
        recovery.verify(archive, fingerprint, b"x" * 32)
    body = bytearray(archive.read_bytes())
    body[-1] ^= 1
    archive.write_bytes(body)
    with pytest.raises(ValueError, match="authentication failed"):
        recovery.verify(archive, recovery.digest(body), KEY)


def test_cli_packages_verifies_and_restores_local_inputs(inputs, tmp_path):
    deployment, context, evidence, archive = inputs
    environment = {**os.environ, "TARGET_RECOVERY_KEY_B64": base64.b64encode(KEY).decode()}
    command = [sys.executable, str(ROOT / "scripts" / "recovery_inputs.py")]
    result = subprocess.run(command + [
        "bundle", "--manifest", str(deployment), "--context", str(context),
        "--source-commit", "a" * 40, "--output", str(archive),
        "--export", f"audit={evidence}",
    ], env=environment, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    fingerprint = result.stdout.strip().split()[-1]
    assert environment["TARGET_RECOVERY_KEY_B64"] not in result.stdout + result.stderr
    result = subprocess.run(command + [
        "verify", "--archive", str(archive), "--sha256", fingerprint,
    ], env=environment, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    destination = tmp_path / "cli-restore"
    result = subprocess.run(command + [
        "restore-local", "--archive", str(archive), "--sha256", fingerprint,
        "--destination", str(destination), "--confirm", "RESTORE LOCAL FILES ONLY",
    ], env=environment, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert (destination / "exports" / "audit.bin").read_bytes() == evidence.read_bytes()


def test_non_256_bit_key_and_ambiguous_core_json_are_rejected(inputs):
    with pytest.raises(ValueError, match="AES-256"):
        recovery.bundle(inputs[0], inputs[1], {}, "a" * 40, inputs[3], b"x" * 16)
    body = inputs[0].read_text()
    inputs[0].write_text(body[:-1] + ', "tenantId": "duplicate"}')
    with pytest.raises(ValueError, match="Duplicate"):
        recovery.bundle(inputs[0], inputs[1], {}, "a" * 40, inputs[3], KEY)
    assert not inputs[3].exists()


@pytest.mark.parametrize("change", [
    {"tenantId": "foreign"}, {"resourceGroups": ["foreign"]},
    {"runtimeImage": "acrtest.azurecr.io/target-runtime:latest"},
    {"password": "fixture-only-credential"},
    {"extraReference": "https://example.test/blob?sig=fixture"},
])
def test_unsafe_or_non_rebuildable_core_inputs_are_not_packaged(inputs, change):
    deployment, context, evidence, archive = inputs
    manifest = json.loads(deployment.read_text())
    manifest.update(change)
    deployment.write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        recovery.bundle(deployment, context, {}, "a" * 40, archive, KEY)
    assert not archive.exists()


def rewrite_authenticated_archive(archive, mutate, raw_backslash=False):
    body = archive.read_bytes()
    offset = len(recovery.MAGIC)
    plaintext = AESGCM(KEY).decrypt(body[offset:offset + 12], body[offset + 12:], recovery.MAGIC)
    with zipfile.ZipFile(io.BytesIO(plaintext)) as original:
        entries = [(entry.filename, original.read(entry)) for entry in original.infolist()]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as modified:
        mutate(modified, entries)
    nonce = os.urandom(12)
    plaintext = buffer.getvalue()
    if raw_backslash:
        plaintext = plaintext.replace(b"exports/escape.bin", b"exports\\escape.bin")
    body = recovery.MAGIC + nonce + AESGCM(KEY).encrypt(nonce, plaintext, recovery.MAGIC)
    archive.write_bytes(body)
    return recovery.digest(body)


@pytest.mark.parametrize("name", [
    "../escape.bin", "exports\\escape.bin", "exports/con.bin", "/absolute.bin", "unlisted.bin",
])
def test_authenticated_unsafe_archive_never_extracts(inputs, tmp_path, name):
    archive, _ = packaged(inputs)

    def mutate(modified, entries):
        for original, body in entries:
            modified.writestr(original, body)
        modified.writestr(name, b"untrusted")

    fingerprint = rewrite_authenticated_archive(archive, mutate, raw_backslash="\\" in name)
    with pytest.raises(ValueError, match="unsafe"):
        recovery.restore(archive, fingerprint, KEY, tmp_path / "restore")
    assert not (tmp_path / "restore").exists()


@pytest.mark.parametrize("mutation", ["scope", "acceptance", "hash", "compressed", "symlink", "duplicate"])
def test_authenticated_archive_scope_inventory_and_content_are_checked(inputs, mutation):
    archive, _ = packaged(inputs)

    def mutate(modified, entries):
        for name, body in entries:
            if name == "metadata.json":
                metadata = json.loads(body)
                if mutation == "scope":
                    metadata["subscriptionId"] = "foreign"
                elif mutation == "acceptance":
                    metadata["cloudRestoreVerified"] = True
                elif mutation == "hash":
                    metadata["files"]["context.json"] = "0" * 64
                body = json.dumps(metadata).encode()
            if mutation == "symlink" and name == "context.json":
                info = zipfile.ZipInfo(name)
                info.external_attr = 0o120777 << 16
                modified.writestr(info, body)
            else:
                modified.writestr(name, body, compress_type=(
                    zipfile.ZIP_DEFLATED if mutation == "compressed" else zipfile.ZIP_STORED))
        if mutation == "duplicate":
            with pytest.warns(UserWarning, match="Duplicate"):
                modified.writestr("context.json", b"duplicate")

    fingerprint = rewrite_authenticated_archive(archive, mutate)
    with pytest.raises(ValueError):
        recovery.verify(archive, fingerprint, KEY)


def test_bundle_and_restore_refuse_overwrite(inputs, tmp_path):
    archive, fingerprint = packaged(inputs)
    original = archive.read_bytes()
    with pytest.raises(FileExistsError):
        recovery.bundle(inputs[0], inputs[1], {}, "b" * 40, archive, KEY)
    assert archive.read_bytes() == original
    assert not list(tmp_path.glob(".target-recovery-*"))
    destination = tmp_path / "restore"
    destination.mkdir()
    sentinel = destination / "context.json"
    sentinel.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        recovery.restore(archive, fingerprint, KEY, destination)
    assert sentinel.read_bytes() == b"existing"


def test_combined_limit_and_partial_restore_cannot_claim_success(inputs, tmp_path, monkeypatch):
    size = len(inputs[0].read_bytes()) + len(inputs[1].read_bytes())
    with monkeypatch.context() as patch:
        patch.setattr(recovery, "LIMIT", size - 1)
        with pytest.raises(ValueError, match="size limit"):
            recovery.bundle(inputs[0], inputs[1], {}, "a" * 40, inputs[3], KEY)
    archive, fingerprint = packaged(inputs)
    write = recovery.write_new

    def fail_context(path, body):
        if Path(path).name == "context.json":
            raise OSError("fixture write failure")
        write(path, body)

    monkeypatch.setattr(recovery, "write_new", fail_context)
    destination = tmp_path / "restore"
    with pytest.raises(ValueError, match="incomplete"):
        recovery.restore(archive, fingerprint, KEY, destination)
    assert not (destination / "local-restore-receipt.json").exists()


def test_symlink_destination_parent_is_rejected(inputs, tmp_path):
    archive, fingerprint = packaged(inputs)
    actual = tmp_path / "actual"
    actual.mkdir()
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(actual, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation unavailable on this host")
    with pytest.raises(ValueError, match="symlinks"):
        recovery.restore(archive, fingerprint, KEY, alias / "restore")
    assert not (actual / "restore").exists()


def policy():
    return {"billingHours": 730, "sessions": 4, "sessionHours": 8, "rebuildHours": 5,
            "retainedMonthlyUSD": 400, "sessionHourlyUSD": 2, "rebuildHourlyUSD": 3,
            "additionalMonthlyUSD": 25, "costCoverageReviewed": False,
            "estimateReference": "Test-only assumed rates; not a live Azure quote"}


def test_cost_plan_retains_full_month_and_accounts_for_each_rebuild():
    result = on_demand(policy())
    assert result["components"] == {"retained": 400, "sessions": 64, "rebuildAndCleanup": 60, "additional": 25}
    assert result["total"] == 549
    assert result["budgetComparison"] == "inputs-not-reviewed"
    assert result["deploymentAuthorized"] is False
    assert result["cloudRestoreVerified"] is False


def test_cost_cli_requires_explicit_policy_and_emits_unapproved_plan(tmp_path):
    path = tmp_path / "policy.json"
    command = [sys.executable, str(ROOT / "scripts" / "cost_estimate.py"), "--on-demand-policy"]
    result = subprocess.run(command + [str(ROOT / "config" / "on-demand.example.json")],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode != 0
    path.write_text(json.dumps(policy()))
    result = subprocess.run(command + [str(path)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["total"] == 549
    assert json.loads(result.stdout)["deploymentAuthorized"] is False


@pytest.mark.parametrize("total,comparison", [
    (1500, "within-estimated-budget"), (1500.001, "estimate-exceeds-budget"),
])
def test_cost_comparison_never_rounds_away_budget_overrun(total, comparison):
    inputs = policy()
    inputs.update(retainedMonthlyUSD=total - 149, costCoverageReviewed=True)
    result = on_demand(inputs)
    assert result["budgetComparison"] == comparison
    assert result["deploymentAuthorized"] is False


@pytest.mark.parametrize("change", [
    {"sessions": True}, {"sessions": 0}, {"sessionHours": None}, {"sessionHours": float("nan")},
    {"sessionHourlyUSD": float("inf")}, {"additionalMonthlyUSD": -1},
    {"sessions": 10**1000}, {"sessions": 100}, {"estimateReference": ""},
    {"costCoverageReviewed": "true"},
])
def test_incomplete_or_impossible_cost_policies_are_blocked(change):
    inputs = policy()
    inputs.update(change)
    with pytest.raises(ValueError):
        on_demand(inputs)
