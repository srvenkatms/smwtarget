import json
import sqlite3

import pytest

import collection_diagnostics as diagnostics


def test_diagnostic_reports_real_local_failures_and_restoration_without_replay_claim(tmp_path, monkeypatch):
    original = sqlite3.connect
    with original(tmp_path / "outbox.db") as database:
        database.execute("CREATE TABLE events (id TEXT)")
        database.execute("INSERT INTO events VALUES ('retained')")
    monkeypatch.setattr(diagnostics.sqlite3, "connect", lambda *args, **kwargs: original(tmp_path / "outbox.db"))
    calls = []
    def command(*args):
        calls.append(args)
        if args[:2] == ("docker", "inspect"):
            return json.dumps({"image": "runtime", "user": "10001:10001", "running": True})
        if args[:2] == ("docker", "logs"):
            return "ERROR:Process collection failed\nTimeoutError: The read operation timed out sensitive-test-token\n"
        return "-P OUTPUT ACCEPT\n"
    monkeypatch.setattr(diagnostics, "command", command)
    result = diagnostics.inspect({"role": "gateway", "runtimeImage": "runtime"},
                                 "2026-11-24T01:36:35Z", "2026-11-24T01:52:36Z")
    assert result["plantErrors"] == 1 and result["hmiErrors"] == 0
    assert result["failureTypes"] == ["TimeoutError"] and result["errorCategories"] == ["timed out"]
    assert "sensitive-test-token" not in json.dumps(result)
    assert result["pendingNow"] == 1 and result["cloudFaultRuleAbsent"] is True
    assert result["cloudReplayVerified"] is False
    assert all(call[:2] not in (("docker", "stop"), ("docker", "start")) for call in calls)


def test_diagnostic_rejects_unbounded_window_before_any_guest_command(monkeypatch):
    monkeypatch.setattr(diagnostics, "command", lambda *args: pytest.fail("No command may run"))
    with pytest.raises(ValueError, match="at most one hour"):
        diagnostics.inspect({"role": "gateway"}, "2026-11-24T00:00:00Z", "2026-11-24T02:00:00Z")
