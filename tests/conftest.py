import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "site"), str(ROOT / "scripts")]
os.environ.setdefault("HMI_SESSION_KEY", "unit-test-session-key-not-a-deployment-secret")
os.environ.setdefault("HMI_USERS", "{}")


@pytest.fixture(autouse=True)
def block_unmocked_azure_commands(monkeypatch, tmp_path):
    import lifecycle

    monkeypatch.setattr(lifecycle, "replacement_binding_path",
                        lambda: tmp_path / ".local" / "replacement-active.json")
    original = lifecycle.run
    def isolated_run(args, *positional, **kwargs):
        lifecycle.guard_azure_command(args)
        if Path(args[0]).stem.casefold() == "az":
            pytest.fail("Unit tests must stub Azure commands; live Azure access is prohibited")
        return original(args, *positional, **kwargs)
    monkeypatch.setattr(lifecycle, "run", isolated_run)
