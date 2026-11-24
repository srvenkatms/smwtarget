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
