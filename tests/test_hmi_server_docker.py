"""Exercise the actual private HMI server with isolated, unauthenticated TLS clients."""
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import time
from urllib.error import URLError
from urllib.request import build_opener, HTTPSHandler, ProxyHandler
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

pytestmark = pytest.mark.openplc


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True,
                          text=True, timeout=30).stdout


@pytest.fixture
def private_hmi(tmp_path):
    secrets = tmp_path / "fixture-tls"
    secrets.mkdir()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(now + timedelta(minutes=30))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .add_extension(x509.SubjectAlternativeName([
                       x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
                   ]), critical=False).sign(key, hashes.SHA256()))
    (secrets / "server.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (secrets / "server.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    name = "target-hmi-tls-fixture-" + uuid.uuid4().hex[:12]
    image = os.environ.get("TARGET_RUNTIME_TEST_IMAGE", "target-runtime:test")
    try:
        docker("run", "-d", "--name", name, "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid",
               "--publish", "127.0.0.1::443",
               "--mount", f"type=bind,source={secrets},target=/secrets,readonly",
               "--env", "HMI_SESSION_KEY=isolated-fixture-session-key-not-a-deployment-secret",
               "--env", 'HMI_USERS={"fixture-only":"disabled-hash"}',
               "--env", "HMI_AUDIT_DB=/tmp/audit.db", "--env", "PLC_HOST=127.0.0.1",
               image, "target.hmi_server")
        endpoint = docker("port", name, "443/tcp").strip()
        assert endpoint.startswith("127.0.0.1:") and "\n" not in endpoint
        context = ssl.create_default_context(cafile=str(secrets / "server.pem"))
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        url = f"https://{endpoint}/session"
        until = time.monotonic() + 20
        while time.monotonic() < until:
            observation = session_observation(opener, url)
            if observation["status"] == 200:
                break
            time.sleep(0.1)
        else:
            pytest.fail("Isolated HMI did not become ready: " + docker("logs", "--tail", "12", name))
        yield context, opener, url, int(endpoint.rsplit(":", 1)[1])
    finally:
        try:
            exists = subprocess.run(["docker", "container", "inspect", name], capture_output=True, timeout=30)
            if exists.returncode == 0:
                docker("rm", "-f", name)
            elif b"No such" not in exists.stderr:
                raise RuntimeError("Cannot establish absence of the named HMI fixture")
        finally:
            (secrets / "server.key").unlink()
            (secrets / "server.pem").unlink()


def session_observation(opener, url, timeout=2):
    started = time.monotonic()
    try:
        with opener.open(url, timeout=timeout) as response:
            status, failure = response.status, None
    except (TimeoutError, URLError) as error:
        status, failure = "unavailable", type(error).__name__
    return {"status": status, "failureType": failure,
            "elapsedSeconds": round(time.monotonic() - started, 3)}


@pytest.mark.parametrize("phase", ["idle-tls", "partial-tls-record"])
def test_idle_tls_connection_does_not_block_normal_session_get(
        private_hmi, record_testsuite_property, phase):
    context, opener, url, port = private_hmi
    baseline = session_observation(opener, url)
    with ExitStack() as connections:
        raw = connections.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
        if phase == "idle-tls":
            connections.enter_context(context.wrap_socket(raw, server_hostname="localhost"))
        else:
            raw.sendall(b"\x16")
        concurrent = session_observation(opener, url)
    recovered = session_observation(opener, url)
    observations = {"baseline": baseline, "whileIdleTlsOpen": concurrent,
                    "afterIdleTlsClosed": recovered}
    record_testsuite_property(f"{phase}_session_observations", json.dumps(observations))
    assert baseline["status"] == recovered["status"] == 200, observations
    assert concurrent["status"] == 200, observations


def test_idle_tls_connections_release_the_thread_pool(private_hmi, record_testsuite_property):
    context, opener, url, port = private_hmi
    with ExitStack() as connections:
        for _ in range(4):
            raw = connections.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
            connections.enter_context(context.wrap_socket(raw, server_hostname="localhost"))
        observation = session_observation(opener, url, timeout=5)
    record_testsuite_property("saturated_pool_session_observation", json.dumps(observation))
    assert observation["status"] == 200 and observation["elapsedSeconds"] < 4.5, observation
