import asyncio
import importlib
import json
import struct
import sys
import os
import time
from unittest.mock import Mock

import pytest
from azure.core.exceptions import ServiceRequestError
from werkzeug.security import generate_password_hash

from target.modbus_proxy import ModbusProxy, permitted, read_frame
from target.outbox import Outbox
from target.plant import step
from target.relay import deliver
from target.collector import event


def test_collector_does_not_reuse_connection_past_boundary_idle_deadline(monkeypatch, tmp_path):
    from unittest.mock import MagicMock
    import target.collector as collector
    monkeypatch.setenv("PLC_HOST", "127.0.0.1")
    monkeypatch.setenv("HMI_AUDIT_URL", "https://hmi.local/audit")
    monkeypatch.setattr(collector, "Outbox", lambda path: Outbox(tmp_path / "collector.db"))
    monkeypatch.setattr(collector.ssl, "create_default_context", lambda **kwargs: Mock())
    clients = []
    def connect(*args, **kwargs):
        client = MagicMock()
        client.__enter__.return_value = client
        client.connect.return_value = True
        client.read_holding_registers.return_value.isError.return_value = False
        client.read_holding_registers.return_value.registers = [0] * 22
        clients.append(client)
        return client
    monkeypatch.setattr(collector, "ModbusTcpClient", connect)
    audit = MagicMock()
    audit.__enter__.return_value.read.return_value = b'{"events":[],"cursor":0}'
    monkeypatch.setattr(collector.urllib.request, "urlopen", lambda *args, **kwargs: audit)
    sleeps = []
    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 2:
            raise StopIteration("Two real collector cycles complete")
    monkeypatch.setattr(collector.time, "sleep", sleep)
    with pytest.raises(StopIteration):
        collector.main()
    assert len(clients) == 2
    assert all(client.read_holding_registers.call_count == 1 and client.__exit__.call_count == 1 for client in clients)


def frame(function, address=10, value=4000):
    return struct.pack(">HHHBBHH", 7, 0, 6, 1, function, address, value)


def test_boundary_rejects_gateway_writes_and_debug_functions():
    assert permitted(frame(3, 0, 22), False)
    for function in (5, 6, 15, 16, 0x42):
        assert not permitted(frame(function), False)
    assert permitted(frame(6), True)
    assert not permitted(frame(6, 20), True)
    assert not permitted(frame(3, 0, 23), False)


def test_network_write_is_rejected_without_upstream_contact():
    async def check():
        proxy = ModbusProxy("127.0.0.1", 1, set())
        server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
            writer.write(frame(6))
            await writer.drain()
            assert (await read_frame(reader))[7:] == b"\x86\x01"
            assert proxy.upstream_writer is None
            writer.close()
            await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(check())


def test_stale_sensor_frame_is_not_relabelled_as_fresh_collection(tmp_path, monkeypatch):
    sensors = tmp_path / "inputs.bin"
    sensors.write_bytes(b"\x00" * 6)
    os.utime(sensors, (time.time() - 30, time.time() - 30))
    monkeypatch.setenv("SWU_SENSOR_FILE", str(sensors))
    proxy = ModbusProxy("127.0.0.1", 1, set())
    with pytest.raises(ConnectionError, match="stale"):
        asyncio.run(proxy.forward(frame(3, 0, 22)))
    assert proxy.upstream_writer is None


def test_outage_restart_replay_retains_event_ids(tmp_path):
    path = tmp_path / "outbox.db"
    outbox = Outbox(path)
    outbox.append("Custom-TargetEvidence", {"EventId": "stable-id"})
    client = Mock()
    client.upload.side_effect = ServiceRequestError("offline")
    with pytest.raises(ServiceRequestError):
        deliver(outbox, client, "rule")
    outbox.db.close()
    reopened = Outbox(path)
    assert reopened.batch()[0][2]["EventId"] == "stable-id"
    client.upload.side_effect = None
    deliver(reopened, client, "rule")
    assert reopened.batch() == []
    assert client.upload.call_args.kwargs["logs"] == [{"EventId": "stable-id"}]
    reopened.db.close()


def test_full_outbox_never_advances_audit_checkpoint(tmp_path):
    box = Outbox(tmp_path / "box.db", limit=1)
    box.append("stream", {"EventId": "first"})
    with pytest.raises(RuntimeError, match="checkpoint"):
        box.append_audits([{"EventId": "second"}], 123)
    assert box.cursor("hmi") == 0
    assert len(box.batch()) == 1
    box.db.close()


def test_local_physics_does_not_depend_on_cloud():
    running = step(65, 1, {"PumpState": 1, "DoseRate": 1.2})
    stopped = step(65, 1, {"PumpState": 0, "DoseRate": 1.2})
    assert running[0] > 65 > stopped[0]


def test_observation_time_survives_queue_and_replay(tmp_path):
    observed = event("plant", "process", {"TankLevelPct": 65})
    box = Outbox(tmp_path / "outbox.db")
    box.append("Custom-TargetEvidence", observed)
    assert box.batch()[0][2]["ObservedAt"] == observed["TimeGenerated"]
    box.db.close()


@pytest.fixture
def hmi(tmp_path, monkeypatch):
    monkeypatch.setenv("HMI_USERS", json.dumps({"operator-test": generate_password_hash("test-only-password")}))
    monkeypatch.setenv("HMI_AUDIT_DB", str(tmp_path / "audit.db"))
    monkeypatch.setenv("PLC_HOST", "127.0.0.1")
    sys.modules.pop("target.hmi", None)
    module = importlib.import_module("target.hmi")
    module.app.config["TESTING"] = True
    return module


def test_graphical_hmi_is_packaged_without_weakening_private_api_access(hmi, monkeypatch):
    unavailable = Mock(side_effect=AssertionError("Rendering must not contact the PLC"))
    monkeypatch.setattr(hmi, "plc", unavailable)
    client = hmi.app.test_client()
    assert client.get("/", base_url="http://hmi.local").status_code == 403
    page = client.get("/", base_url="https://hmi.local")
    assert page.status_code == 200 and page.headers["Cache-Control"] == "no-store"
    html = page.get_data(as_text=True)
    assert "<title>WaterGuard local HMI</title>" in html
    assert 'id="plant-diagram"' in html and 'data-preview="false"' in html
    assert 'id="v"' in html and "prefers-reduced-motion" in html
    assert "https://" not in html and "<script src=" not in html
    assert client.get("/values", base_url="https://hmi.local").status_code == 401
    unavailable.assert_not_called()


def test_tank_level_signal_connects_the_tank_to_sensors_and_then_plc(hmi):
    import re
    from xml.etree import ElementTree

    html = hmi.app.test_client().get("/", base_url="https://hmi.local").get_data(as_text=True)
    start = html.index('<svg id="plant-diagram"')
    diagram = ElementTree.fromstring(html[start:html.index("</svg>", start) + len("</svg>")])
    nodes = {node.get("id"): node for node in diagram.iter() if node.get("id")}
    tank, sensors, plc = (nodes[name] for name in ("storage-tank", "level-sensors", "local-plc"))
    x, tank_y, sensor_y = map(float, re.fullmatch(
        r"M(\d+) (\d+)V(\d+)", nodes["tank-level-signal"].get("d")).groups())
    assert float(tank.get("x")) <= x <= float(tank.get("x")) + float(tank.get("width"))
    assert tank_y == float(tank.get("y"))
    assert float(sensors.get("x")) <= x <= float(sensors.get("x")) + float(sensors.get("width"))
    assert sensor_y == float(sensors.get("y")) + float(sensors.get("height"))
    sensor_x, y, plc_x = map(float, re.fullmatch(
        r"M(\d+) (\d+)H(\d+)", nodes["sensor-plc-signal"].get("d")).groups())
    assert sensor_x == float(sensors.get("x"))
    assert plc_x == float(plc.get("x")) + float(plc.get("width"))
    assert all(float(box.get("y")) <= y <= float(box.get("y")) + float(box.get("height"))
               for box in (sensors, plc))


def test_hmi_auth_csrf_audit_and_no_gateway_control_api(hmi):
    client = hmi.app.test_client()
    assert client.get("/values", base_url="https://hmi.local").status_code == 401
    assert client.get("/audit", base_url="https://hmi.local").status_code == 403
    csrf = client.get("/session", base_url="https://hmi.local").json["csrf"]
    headers = {"Origin": "https://hmi.local", "X-CSRF": csrf}
    response = client.post("/login", base_url="https://hmi.local", headers=headers,
                           json={"user": "operator-test", "password": "test-only-password"})
    assert response.status_code == 200 and response.json["mfa"] is False
    csrf = response.json["csrf"]
    assert client.post("/setpoint", base_url="https://hmi.local",
                       json={"tag": "PumpOverride", "value": 1}).status_code == 403
    assert client.post("/setpoint", base_url="https://hmi.local",
                       headers={"Origin": "https://hmi.local", "X-CSRF": csrf},
                       json={"tag": "PumpOverride", "value": 0.5}).status_code == 400
    response = client.get("/audit?after=0", base_url="https://hmi.local",
                          environ_overrides={"SSL_CLIENT_VERIFY": "SUCCESS"})
    events = response.json["events"]
    assert any(json.loads(e["Payload"])["actor"] == "operator-test" for e in events)
    assert all("test-only-password" not in e["Payload"] for e in events)


def test_concurrent_hmi_audits_cannot_overrun_capacity(hmi, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import sqlite3
    from threading import Barrier
    from types import SimpleNamespace
    from uuid import uuid4

    connect = sqlite3.connect
    path = os.environ["HMI_AUDIT_DB"]
    with connect(path) as db:
        db.execute("CREATE TABLE audit (id INTEGER PRIMARY KEY, body TEXT)")
        db.execute("""WITH RECURSIVE rows(n) AS
                   (SELECT 1 UNION ALL SELECT n+1 FROM rows WHERE n<99999)
                   INSERT INTO audit(body) SELECT '{}' FROM rows""")
    simultaneous_counts = Barrier(2)

    class ConcurrentCount(sqlite3.Connection):
        def execute(self, statement, *args, **kwargs):
            cursor = super().execute(statement, *args, **kwargs)
            if statement == "SELECT COUNT(*) FROM audit":
                row = cursor.fetchone()
                if not self.in_transaction:
                    simultaneous_counts.wait(timeout=2)
                return SimpleNamespace(fetchone=lambda: row)
            return cursor

    monkeypatch.setattr(hmi.sqlite3, "connect",
                        lambda *args, **kwargs: connect(*args, factory=ConcurrentCount, **kwargs))

    def attempt(_):
        with hmi.app.test_request_context("/session", base_url="https://hmi.local"):
            hmi.g.request_id = str(uuid4())
            try:
                hmi.audit(200)
            except RuntimeError as error:
                assert str(error) == "HMI audit store full; export/archive required before more actions"
                return "full"
            return "recorded"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert sorted(results) == ["full", "recorded"]
    with connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 100000


def test_named_hmi_write_has_durable_intent_before_command(hmi, monkeypatch):
    import sqlite3
    from unittest.mock import MagicMock

    client = hmi.app.test_client()
    csrf = client.get("/session", base_url="https://hmi.local").json["csrf"]
    logged = client.post("/login", base_url="https://hmi.local",
                         headers={"Origin": "https://hmi.local", "X-CSRF": csrf},
                         json={"user": "operator-test", "password": "test-only-password"})
    assert logged.status_code == 200
    plc = MagicMock()
    plc.__enter__.return_value = plc

    def write(address, value):
        with sqlite3.connect(os.environ["HMI_AUDIT_DB"]) as db:
            records = [json.loads(row[0]) for row in db.execute("SELECT body FROM audit")]
        assert any(json.loads(row["Payload"])["result"] == "intent" for row in records)
        assert address == 13 and value == 100
        response = Mock()
        response.isError.return_value = False
        return response

    plc.write_register.side_effect = write
    monkeypatch.setattr(hmi, "plc", lambda: plc)
    result = client.post("/setpoint", base_url="https://hmi.local",
                         headers={"Origin": "https://hmi.local", "X-CSRF": logged.json["csrf"]},
                         json={"tag": "PumpOverride", "value": 1})
    assert result.status_code == 200 and result.json["written"]
    plc.write_register.assert_called_once()
