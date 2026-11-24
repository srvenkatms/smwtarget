import json
from pathlib import Path

import pytest

import repair_collector as repair
from repair_logging import logging_source


@pytest.fixture
def guest(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    source = (root / "site" / "target" / "collector.py").read_bytes().replace(b"\r\n", b"\n")
    bootstrap = logging_source((root / "scripts" / "vm_bootstrap.py").read_bytes().replace(b"\r\n", b"\n"))
    (tmp_path / "bootstrap.py").write_bytes(bootstrap)
    (tmp_path / "config.json").write_text(json.dumps({"role": "gateway", "runtimeImage": repair.LEGACY_IMAGE}))
    monkeypatch.setattr(repair, "ROOT", tmp_path)
    monkeypatch.setattr(repair, "MODULE", tmp_path / "collector.py")
    monkeypatch.setattr(repair, "HELPER", tmp_path / "repair.py")
    monkeypatch.setattr(repair, "DROPIN", tmp_path / "service" / "collector.conf")
    calls = []
    current = [repair.ORIGINAL]
    def command(*args):
        if args[:2] == ("docker", "inspect"):
            return json.dumps({"image": repair.LEGACY_IMAGE, "user": "10001:10001",
                               "network": "host", "running": True})
        if args[:2] == ("docker", "exec"):
            return current[0] + "  /app/target/collector.py"
        assert args == ("systemctl", "daemon-reload")
        return ""
    def create(*args, **kwargs):
        calls.append((args, kwargs))
        current[0] = repair.CORRECTED
    monkeypatch.setattr(repair, "command", command)
    monkeypatch.setattr(repair.runpy, "run_path", lambda path: {"container": create})
    return source, calls, current


def test_exact_repair_is_collector_only_readonly_and_idempotent(guest):
    source, calls, _ = guest
    report = repair.repair(source, b"reviewed-helper")
    assert report["changed"] is True and report["cloudReplayVerified"] is False
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args[:3] == ("target-collector", repair.LEGACY_IMAGE, "target.collector")
    assert f"{repair.MODULE}:/app/target/collector.py:ro" in args
    assert kwargs["env"].name == "runtime.env"
    assert repair.DROPIN.read_bytes() == repair.DROPIN_CONTENT
    assert repair.repair(source, b"reviewed-helper")["changed"] is False
    assert len(calls) == 1


def test_unknown_source_is_rejected_without_recreating_container(guest):
    source, calls, _ = guest
    with pytest.raises(ValueError, match="exact reviewed collector"):
        repair.repair(source + b"\n", b"reviewed-helper")
    assert calls == [] and not repair.MODULE.exists()


def test_unexpected_existing_hook_is_preserved_before_any_runtime_change(guest):
    source, calls, _ = guest
    repair.DROPIN.parent.mkdir()
    repair.DROPIN.write_bytes(b"external-hook")
    with pytest.raises(ValueError, match="Unexpected repair artifact"):
        repair.repair(source, b"reviewed-helper")
    assert calls == [] and repair.DROPIN.read_bytes() == b"external-hook"


def test_failed_recreation_restores_canonical_original_collector(guest, monkeypatch):
    source, calls, _ = guest
    def create(*args, **kwargs):
        calls.append((args, kwargs))
        if len(calls) == 1:
            raise RuntimeError("Fixed container failed")
    monkeypatch.setattr(repair.runpy, "run_path", lambda path: {"container": create})
    with pytest.raises(RuntimeError, match="Fixed container failed"):
        repair.repair(source, b"reviewed-helper")
    assert len(calls) == 2 and len(calls[1][0]) == 7
    assert not repair.DROPIN.exists()
