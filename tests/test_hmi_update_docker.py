"""Validate the exact Docker API configuration-cloning path against the CI daemon."""
import copy
import os
import subprocess
import uuid

import pytest

from hmi_update_guest import Docker

pytestmark = pytest.mark.openplc


def test_actual_docker_api_clone_retains_environment_mount_policy_and_confinement():
    names = ["target-ui-fixture-" + uuid.uuid4().hex[:12] for _ in range(2)]
    image = os.environ.get("TARGET_RUNTIME_TEST_IMAGE", "target-runtime:test")
    engine = Docker()
    try:
        subprocess.run(["docker", "create", "--name", names[0], "--network", "none",
                        "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid", "--cap-drop", "ALL",
                        "--cap-add", "NET_BIND_SERVICE", "--cap-add", "SETUID",
                        "--cap-add", "SETGID", "--cap-add", "SETPCAP",
                        "--security-opt", "no-new-privileges", "-e", "FIXTURE_ONLY=not-a-secret",
                        "--entrypoint", "python", image, "-c", "print('isolated fixture')"], check=True,
                       capture_output=True)
        original = engine.inspect(names[0])
        body = {**copy.deepcopy(original["Config"]), "HostConfig": copy.deepcopy(original["HostConfig"])}
        engine.call("POST", "containers/create?name=" + names[1], body)
        current = engine.inspect(names[1])
        assert current["Config"] == original["Config"]
        assert current["HostConfig"] == original["HostConfig"]
        assert current["State"]["Running"] is False
    finally:
        for name in names:
            exists = subprocess.run(["docker", "container", "inspect", name], capture_output=True)
            if exists.returncode == 0:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=True)
            elif b"No such" not in exists.stderr:
                raise RuntimeError("Fixture cleanup could not establish named-container absence")
