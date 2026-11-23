"""Docker-enabled CI acceptance against actual pinned OpenPLC, not a PLC mock."""
import asyncio
import json
import os
import socket
import struct
import subprocess
import time
import uuid

import pytest
from pymodbus.client import ModbusTcpClient

from target.modbus_proxy import ModbusProxy, read_frame
from target.plant import inputs
from target.registers import READ_COUNT, from_block

pytestmark = pytest.mark.openplc


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


@pytest.fixture(scope="module")
def runtime(tmp_path_factory):
    directory = tmp_path_factory.mktemp("actual-plc")
    # Match the deployed sensor directory: root without DAC_OVERRIDE cannot
    # traverse pytest's owner-only temporary directory.
    directory.chmod(0o755)
    inputs(directory / "inputs.bin", (65, 1.08, 3.6))
    profile = directory / "profile.json"
    profile.write_text(json.dumps({"plant": {"pumpLowSetpoint": 40, "pumpHighSetpoint": 90, "clDoseSetpoint": 1.2}}))
    image = os.environ.get("TARGET_OPENPLC_TEST_IMAGE", "target-openplc:test")
    name = "target-test-" + uuid.uuid4().hex[:12]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    try:
        docker("run", "-d", "--name", name, "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "-p", f"127.0.0.1:{port}:1502",
               "-v", f"{directory}:/sensors:ro", "-v", f"{profile}:/config/profile.json:ro", image)
        deadline = time.monotonic() + 120
        while docker("inspect", "-f", "{{.State.Health.Status}}", name) != "healthy":
            if time.monotonic() > deadline:
                pytest.fail(docker("logs", name))
            time.sleep(1)
        yield port, directory
    finally:
        docker("rm", "-f", name)


def test_real_plc_control_and_readonly_boundary(runtime):
    port, directory = runtime
    with ModbusTcpClient("127.0.0.1", port=port, retries=0) as client:
        values = from_block(client.read_holding_registers(0, count=READ_COUNT).registers)
        assert values["TankLevelPct"] == 65 and values["ClResidual"] == 1.08
        inputs(directory / "inputs.bin", (35, 1.08, 3.6))
        deadline = time.monotonic() + 10
        while True:
            values = from_block(client.read_holding_registers(0, count=READ_COUNT).registers)
            if values["TankLevelPct"] == 35 and values["PumpState"] == 1:
                break
            assert time.monotonic() < deadline
            time.sleep(0.1)

    async def exercise():
        proxy = ModbusProxy("127.0.0.1", port, set())
        server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
            for function in (6, 16, 0x42):
                writer.write(struct.pack(">HHHBBHH", 1, 0, 6, 1, function, 10, 4500))
                await writer.drain()
                assert (await read_frame(reader))[7] == function | 0x80
            writer.write(struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 0, READ_COUNT))
            await writer.drain()
            response = await read_frame(reader)
            assert response[7] == 3 and response[8] == 44
            writer.close()
            await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()
            await proxy.close()
    asyncio.run(exercise())


def test_actual_plc_concurrent_clients_thread_isolation(runtime):
    port, _ = runtime

    async def exercise():
        async def client(number):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                for sequence in range(50):
                    tx = number * 100 + sequence
                    writer.write(struct.pack(">HHHBBHH", tx, 0, 6, 1, 3, 0, READ_COUNT))
                    await writer.drain()
                    response = await read_frame(reader)
                    assert struct.unpack(">H", response[:2])[0] == tx
                    assert response[7:9] == b"\x03\x2c"
                    assert len(response) == 53
            finally:
                writer.close()
                await writer.wait_closed()
        await asyncio.wait_for(asyncio.gather(*(client(i) for i in range(8))), timeout=60)
    asyncio.run(exercise())


def test_collector_relay_different_uids_share_durable_outbox(tmp_path):
    tmp_path.chmod(0o777)
    image = os.environ.get("TARGET_RUNTIME_TEST_IMAGE", "target-runtime:test")
    docker("run", "--rm", "--user", "10001:10001", "-v", f"{tmp_path}:/data",
           "--entrypoint", "python", image, "-c",
           "from target.outbox import Outbox; b=Outbox('/data/outbox.db'); b.append('s',{'EventId':'shared'}); b.db.close()")
    docker("run", "--rm", "--user", "10002:10001", "-v", f"{tmp_path}:/data",
           "--entrypoint", "python", image, "-c",
           "from target.outbox import Outbox; b=Outbox('/data/outbox.db'); assert b.batch()[0][0]=='shared'; b.ack(['shared']); b.db.close()")


def test_actual_bootstrap_logging_uses_native_unix_datagram_socket():
    from unittest.mock import patch
    import vm_bootstrap
    image = os.environ.get("TARGET_RUNTIME_TEST_IMAGE", "target-runtime:test")
    name = "target-logging-test-" + uuid.uuid4().hex[:12]
    with patch.object(vm_bootstrap.subprocess, "run") as existing, patch.object(vm_bootstrap, "run") as launch:
        existing.return_value.returncode = 1
        vm_bootstrap.container(name, image, "target.plant")
    deployed = list(launch.call_args.args)
    address = deployed[deployed.index("--log-opt") + 1]
    docker("create", "--name", name, "--log-driver", "syslog", "--log-opt",
           "syslog-address=unix:///dev/log", "--entrypoint", "python", image, "-c", "print('probe')")
    try:
        broken = subprocess.run(["docker", "start", "-a", name], capture_output=True, text=True, timeout=30)
        assert broken.returncode != 0 and "protocol wrong type for socket" in broken.stderr.lower()
        assert "target-bootstrap-logging-probe" in docker(
            "run", "--rm", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", "10001:10001",
            "--log-driver", "syslog", "--log-opt", address, "--entrypoint", "python", image,
            "-c", "print('target-bootstrap-logging-probe')")
    finally:
        docker("rm", "-f", name)


def test_deployed_low_port_listeners_remain_nonroot_with_only_binding_capability():
    from unittest.mock import patch
    import vm_bootstrap
    image = os.environ.get("TARGET_RUNTIME_TEST_IMAGE", "target-runtime:test")
    broken = subprocess.run(
        ["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
         "--security-opt", "no-new-privileges", "--user", "10001:10001",
         "--sysctl", "net.ipv4.ip_unprivileged_port_start=1024", "--entrypoint", "python", image,
         "-c", "import socket; socket.socket().bind(('127.0.0.1',443))"],
        capture_output=True, text=True, timeout=30)
    assert broken.returncode != 0 and "[Errno 13]" in broken.stderr
    code = (
        "import os,socket; from pathlib import Path; "
        "assert os.getuid()==10001 and os.getgid()==10001; "
        "s=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line); "
        "assert all(int(s[k].strip(),16)==1024 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')); "
        "assert s['NoNewPrivs'].strip()=='1'; "
        "a=socket.socket();a.bind(('127.0.0.1',443));b=socket.socket();b.bind(('127.0.0.1',502)); "
        "print('nonroot-listener-probe')"
    )
    with patch.object(vm_bootstrap.subprocess, "run") as existing, patch.object(vm_bootstrap, "run") as launch:
        existing.return_value.returncode = 1
        vm_bootstrap.container("unused", image, "probe", "--cap-add", "NET_BIND_SERVICE")
    deployed = list(launch.call_args.args)
    deployed[deployed.index("--network") + 1] = "bridge"
    deployed.remove("-d")
    del deployed[deployed.index("--name"):deployed.index("--name") + 2]
    del deployed[deployed.index("--restart"):deployed.index("--restart") + 2]
    deployed.insert(2, "--rm")
    index = deployed.index(image)
    deployed[index:index] = ["--sysctl", "net.ipv4.ip_unprivileged_port_start=1024"]
    deployed[-3:] = ["python", "-c", code]
    assert "nonroot-listener-probe" in docker(*deployed[1:])
