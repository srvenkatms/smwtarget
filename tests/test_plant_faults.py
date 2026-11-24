import json

import pytest

import plant_faults as fault


def test_unexpected_healthy_snapshot_during_fault_always_restores_original_container(monkeypatch):
    calls = []
    def command(*args):
        calls.append(args)
        if args[:2] == ("docker", "inspect"):
            return json.dumps({"image": "plc" if args[-1] == "target-openplc" else "runtime", "running": True})
        return ""
    monkeypatch.setattr(fault, "command", command)
    monkeypatch.setattr(fault, "available", lambda: True)
    monkeypatch.setattr(fault.time, "sleep", lambda seconds: None)
    clock = iter((0, 8))
    monkeypatch.setattr(fault.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(fault.time, "time", lambda: 20)
    monkeypatch.setattr(fault, "Path", lambda *args: type("Sensor", (), {"stat": lambda self: type("Stat", (), {"st_mtime": 0})()})())
    restored = []
    monkeypatch.setattr(fault, "restore", lambda name, unit: restored.append(name))
    with pytest.raises(RuntimeError, match="healthy FC3"):
        fault.guest({"role": "plant", "runtimeImage": "runtime", "openplcImage": "plc"}, "123-1")
    assert restored == ["target-plant"]
    timer = next(i for i, call in enumerate(calls) if call[0] == "systemd-run")
    stop = next(i for i, call in enumerate(calls) if call[:2] == ("docker", "stop"))
    assert timer < stop
    assert not any(call[-1] == "target-openplc" and call[:2] == ("docker", "stop") for call in calls)


def test_failed_component_restore_keeps_independent_timer_armed(monkeypatch):
    calls = []
    def command(*args):
        calls.append(args)
        return "false" if args[:2] == ("docker", "inspect") else ""
    monkeypatch.setattr(fault, "command", command)
    with pytest.raises(RuntimeError, match="timer remains armed"):
        fault.restore("target-openplc", "target-restore-plc-123-1")
    assert all(call[0] != "systemctl" for call in calls)
