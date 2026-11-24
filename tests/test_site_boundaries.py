import json
from datetime import datetime, timedelta, timezone
import sqlite3
from types import SimpleNamespace
from urllib.error import HTTPError
from unittest.mock import MagicMock

import pytest

import site_boundaries as boundary


@pytest.mark.parametrize("codes,accepted", [([401, 403, 403], True), ([200, 403, 403], False), ([302, 403, 403], False)])
def test_hmi_requires_real_access_denials_not_redirects_or_success(monkeypatch, codes, accepted):
    opener = MagicMock()
    errors = [HTTPError("https://10.50.2.4/", code, "", {}, None) if code != 200 else MagicMock() for code in codes]
    opener.open.side_effect = errors
    monkeypatch.setattr(boundary.ssl, "create_default_context", lambda **kwargs: object())
    monkeypatch.setattr(boundary, "HTTPSHandler", lambda **kwargs: object())
    monkeypatch.setattr(boundary, "build_opener", lambda *args: opener)
    if accepted:
        report = boundary.guest({"role": "hmi"})
        assert report["unauthenticatedDenials"] == {"/values": 401, "/setpoint": 403, "/audit": 403}
        assert report["operatorCredentialsUsed"] is False
        assert report["humanControlVerified"] is False
        assert all(not call.args[0].has_header("Authorization") for call in opener.open.call_args_list)
    else:
        with pytest.raises(RuntimeError):
            boundary.guest({"role": "hmi"})


def test_edge_probes_as_relay_not_root_and_never_treats_network_failure_as_function_denial(monkeypatch):
    observed = []
    def run(args, **kwargs):
        observed.extend(args)
        return SimpleNamespace(returncode=1, stdout="sensitive raw output")
    monkeypatch.setattr(boundary.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="denial failed") as error:
        boundary.guest({"role": "gateway"})
    assert "sensitive raw output" not in str(error.value)
    assert observed[:5] == ["docker", "exec", "--user", "10002:10001", "target-relay"]


@pytest.mark.parametrize("minutes,blocked", [(2, True), (17, False)])
def test_real_recent_successful_operator_login_blocks_component_fault_gate(tmp_path, monkeypatch, minutes, blocked):
    path = tmp_path / "audit.db"
    original = sqlite3.connect
    with original(path) as database:
        database.execute("CREATE TABLE audit(body TEXT)")
        database.execute("INSERT INTO audit VALUES (?)", (json.dumps({
            "ObservedAt": (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(),
            "Payload": json.dumps({"result": 200, "action": {"operation": "sign-in"}})}),))
    monkeypatch.setattr(boundary.sqlite3, "connect", lambda *args, **kwargs: original(path))
    if blocked:
        with pytest.raises(RuntimeError, match="Recent successful operator login"):
            boundary.guest({"role": "hmi"}, ensure_idle=True)
    else:
        assert boundary.guest({"role": "hmi"}, ensure_idle=True)["noRecentOperatorLogin"] is True
