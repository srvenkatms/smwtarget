import hashlib
import json

import pytest

import configure_native as configure


@pytest.fixture
def host(monkeypatch, tmp_path):
    monkeypatch.setattr(configure, "POLICY", tmp_path / "managed" / "mdatp_managed.json")
    monkeypatch.setattr(configure.platform, "freedesktop_os_release",
                        lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"})
    health = {"healthy": True, "licensed": True, "realTimeProtectionAvailable": True,
              "conflictingApplications": []}
    monkeypatch.setattr(configure, "native_health", lambda: health)
    return health


def test_policy_preserves_unknown_existing_configuration_before_any_write(host):
    configure.POLICY.parent.mkdir()
    configure.POLICY.write_text('{"antivirusEngine":{"enforcementLevel":"passive"},"cloudService":{}}')
    with pytest.raises(ValueError, match="must not be overwritten"):
        configure.apply({"role": "plant"}, lambda config: pytest.fail("Must not proceed"))
    assert json.loads(configure.POLICY.read_text())["antivirusEngine"]["enforcementLevel"] == "passive"


@pytest.mark.parametrize("change", [{"licensed": False}, {"conflictingApplications": ["other-protection"]},
                                  {"realTimeProtectionAvailable": False}])
def test_unproven_prerequisites_never_write_policy(host, change):
    host.update(change)
    with pytest.raises(ValueError, match="not proven"):
        configure.apply({"role": "hmi"}, lambda config: pytest.fail("Must not proceed"))
    assert not configure.POLICY.exists()


def test_declared_policy_requires_actual_active_protection_not_only_a_written_file(host, monkeypatch):
    reads = []
    monkeypatch.setattr(configure.time, "sleep", lambda seconds: None)
    def normalize(config):
        reads.append(config)
        assert configure.POLICY.read_bytes() == configure.CONTENT
        return {"healthy": len(reads) == 2, "sensorHealthy": True}
    result = configure.apply({"role": "gateway"}, normalize)
    assert len(reads) == 2 and result["healthy"] is True and result["changed"] is True


def test_matching_external_format_is_preserved_and_actual_bytes_attested(host):
    configure.POLICY.parent.mkdir()
    original = b'{\n "antivirusEngine": {"enforcementLevel": "real_time"}\n}\n'
    configure.POLICY.write_bytes(original)
    result = configure.apply({"role": "hmi"}, lambda config: {"healthy": True})
    assert result["changed"] is False
    assert configure.POLICY.read_bytes() == original
    assert result["policySha256"] == hashlib.sha256(original).hexdigest()
    assert result["declaredPolicySha256"] == hashlib.sha256(configure.CONTENT).hexdigest()


def test_policy_appearing_at_atomic_publish_is_never_overwritten(host, monkeypatch):
    original = b'{"external":"preserve"}\n'
    def competing_write(source, destination):
        assert not configure.POLICY.exists()
        assert source.read_bytes() == configure.CONTENT
        destination.write_bytes(original)
        raise FileExistsError("External policy appeared")
    monkeypatch.setattr(configure.os, "link", competing_write)
    with pytest.raises(FileExistsError):
        configure.apply({"role": "plant"}, lambda config: pytest.fail("Must not proceed"))
    assert configure.POLICY.read_bytes() == original
    assert list(configure.POLICY.parent.iterdir()) == [configure.POLICY]


def test_first_host_failure_still_publishes_an_explicit_incomplete_receipt(monkeypatch):
    import environment
    import lifecycle
    import runner
    import site_activation
    writes = []
    monkeypatch.setattr(lifecycle, "gates", lambda manifest: None)
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(runner, "reference", lambda: "test-reference")
    monkeypatch.setattr(environment, "write_json",
                        lambda path, value: writes.append(json.loads(json.dumps(value))))
    def reject(manifest, role):
        raise RuntimeError("Owned VM validation failed")
    monkeypatch.setattr(site_activation, "intended_vm", reject)
    with pytest.raises(RuntimeError, match="Owned VM"):
        configure.inspect({"location": "westus3"})
    assert writes[-1]["plant"]["verificationCompleted"] is False
    assert "healthy" not in writes[-1]["plant"]
