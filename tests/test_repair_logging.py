import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import repair_logging


@pytest.fixture
def failed_bootstrap(tmp_path, monkeypatch):
    corrected = repair_logging.logging_source(
        Path(repair_logging.__file__).with_name("vm_bootstrap.py").read_text().encode())
    legacy = repair_logging.checked_source(corrected)
    monkeypatch.setattr(repair_logging, "ROOT", tmp_path)
    (tmp_path / "bootstrap.py").write_bytes(legacy)
    (tmp_path / "config.json").write_text(json.dumps({"role": "plant", "runtimeImage": "runtime@sha256:pinned"}))
    calls = []
    def command(*args):
        calls.append(args)
        if args[0] == "journalctl":
            return "docker logging driver: dial unix /dev/log: connect: protocol wrong type for socket"
        if args == ("systemctl", "start", "target-bootstrap"):
            (tmp_path / "bootstrap-complete").write_text("runtime@sha256:pinned")
        return "active"
    monkeypatch.setattr(repair_logging, "command", command)
    return tmp_path, corrected, legacy, calls


def test_repair_changes_only_the_exact_known_bootstrap_and_preserves_backup(failed_bootstrap):
    root, corrected, legacy, calls = failed_bootstrap
    result = repair_logging.repair(corrected)
    assert result["changed"] is True and result["bootstrapCompleted"] is True
    assert result["legacySha256"] == hashlib.sha256(legacy).hexdigest()
    assert (root / "bootstrap.py").read_bytes() == corrected
    assert (root / "bootstrap.before-syslog-repair.py").read_bytes() == legacy
    assert calls[1:] == [("systemctl", "stop", "target-bootstrap"), ("systemctl", "start", "target-bootstrap"),
                         ("systemctl", "show", "--property=ActiveState", "--value", "target-bootstrap")]


@pytest.mark.parametrize("mutation", ["unknown-installed", "unknown-replacement", "wrong-failure", "foreign-backup"])
def test_repair_refuses_unknown_sources_or_speculative_failure_without_stopping_services(failed_bootstrap, monkeypatch, mutation):
    root, corrected, _, calls = failed_bootstrap
    if mutation == "unknown-installed":
        (root / "bootstrap.py").write_bytes(b"other operator source")
    elif mutation == "unknown-replacement":
        corrected += b"\nprint('unreviewed')\n"
    elif mutation == "wrong-failure":
        monkeypatch.setattr(repair_logging, "command", lambda *args: calls.append(args) or "HTTP Error 403")
    else:
        (root / "bootstrap.before-syslog-repair.py").write_bytes(b"preserve another file")
    before = (root / "bootstrap.py").read_bytes()
    with pytest.raises(ValueError):
        repair_logging.repair(corrected)
    assert (root / "bootstrap.py").read_bytes() == before
    assert not any(args[:2] == ("systemctl", "stop") for args in calls)


def test_already_repaired_healthy_bootstrap_is_not_restarted(failed_bootstrap):
    root, corrected, _, calls = failed_bootstrap
    (root / "bootstrap.py").write_bytes(corrected)
    (root / "bootstrap-complete").write_text("runtime@sha256:pinned")
    assert repair_logging.repair(corrected)["changed"] is False
    assert calls == [("systemctl", "show", "--property=ActiveState", "--value", "target-bootstrap")]


def test_corrected_file_without_successful_bootstrap_is_not_acceptance(failed_bootstrap):
    root, corrected, _, calls = failed_bootstrap
    (root / "bootstrap.py").write_bytes(corrected)
    with pytest.raises(RuntimeError, match="not complete"):
        repair_logging.repair(corrected)
    assert not any(args[:2] == ("systemctl", "start") for args in calls)


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_cli_normalizes_checkout_line_endings_before_exact_source_guard(failed_bootstrap, monkeypatch, capsys, newline):
    root, corrected, _, _ = failed_bootstrap
    encoded = base64.b64encode(corrected.replace(b"\n", newline)).decode()
    monkeypatch.setattr("sys.argv", ["repair_logging.py", "--guest-bootstrap", encoded])
    repair_logging.main()
    assert json.loads(capsys.readouterr().out)["bootstrapCompleted"] is True
    assert (root / "bootstrap.py").read_bytes() == corrected


@pytest.mark.parametrize("observed", [True, False])
def test_binding_repair_requires_exact_previous_source_and_observed_permission_fault(
        failed_bootstrap, monkeypatch, observed):
    root, previous, _, calls = failed_bootstrap
    corrected = Path(repair_logging.__file__).with_name("vm_bootstrap.py").read_text().encode()
    (root / "bootstrap.py").write_bytes(previous)
    def command(*args):
        calls.append(args)
        if args[:2] == ("docker", "inspect"):
            return "true"
        if args[0] == "sysctl":
            return "1024"
        if args == ("systemctl", "start", "target-bootstrap"):
            (root / "bootstrap-complete").write_text("runtime@sha256:pinned")
        return "active"
    monkeypatch.setattr(repair_logging, "command", command)
    monkeypatch.setattr(repair_logging.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(
                            returncode=0, stdout="", stderr="Permission denied" if observed else "Other failure"))
    if observed:
        result = repair_logging.repair_binding(corrected)
        assert result["operation"] == "repair-binding" and result["bootstrapCompleted"] is True
        assert (root / "bootstrap.py").read_bytes() == corrected
        assert (root / "bootstrap.before-binding-repair.py").read_bytes() == previous
    else:
        with pytest.raises(ValueError, match="nothing changed"):
            repair_logging.repair_binding(corrected)
        assert (root / "bootstrap.py").read_bytes() == previous
        assert not any(args[:2] == ("systemctl", "stop") for args in calls)
