import socket
import ssl
from unittest.mock import MagicMock

import pytest

import verify


@pytest.fixture
def private_endpoint(monkeypatch):
    monkeypatch.setattr(verify.socket, "getaddrinfo", lambda *args, **kwargs: [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.60.2.4", 443))])
    connection = MagicMock()
    connect = MagicMock(return_value=connection)
    context = MagicMock()
    monkeypatch.setattr(verify.socket, "create_connection", connect)
    monkeypatch.setattr(verify.ssl, "create_default_context", lambda: context)
    return connect, connection, context


@pytest.mark.parametrize("endpoint", [
    "owned.azurecr.io", "https://owned.documents.azure.com:443/", "https://owned.vault.azure.net"])
def test_private_endpoint_requires_hostname_verified_tls(private_endpoint, endpoint):
    connect, connection, context = private_endpoint
    verify.private_endpoint(endpoint)
    host = endpoint.removeprefix("https://").split(":")[0].rstrip("/")
    connect.assert_called_once_with((host, 443), timeout=5)
    context.wrap_socket.assert_called_once_with(connection.__enter__.return_value, server_hostname=host)


@pytest.mark.parametrize("addresses", [[], ["20.1.2.3"], ["10.60.2.4", "20.1.2.3"], ["10.50.2.4"]])
def test_missing_mixed_or_wrong_subnet_dns_cannot_pass(private_endpoint, monkeypatch, addresses):
    connect, _, _ = private_endpoint
    monkeypatch.setattr(verify.socket, "getaddrinfo", lambda *args, **kwargs: [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, 443)) for address in addresses])
    with pytest.raises(RuntimeError, match="managed endpoint subnet"):
        verify.private_endpoint("https://owned.blob.core.windows.net")
    connect.assert_not_called()


def test_reachable_private_tcp_with_invalid_tls_does_not_pass(private_endpoint):
    _, _, context = private_endpoint
    context.wrap_socket.side_effect = ssl.SSLCertVerificationError("invalid hostname")
    with pytest.raises(ssl.SSLCertVerificationError):
        verify.private_endpoint("https://owned.blob.core.windows.net")


@pytest.mark.parametrize("endpoint", [
    "http://owned.blob.core.windows.net", "https://owned.blob.core.windows.net:8443",
    "https://user:password@owned.blob.core.windows.net",
])
def test_endpoint_validation_rejects_insecure_or_credentialed_urls_before_dns(monkeypatch, endpoint):
    monkeypatch.setattr(verify.socket, "getaddrinfo", lambda *args, **kwargs: pytest.fail("No DNS before URL validation"))
    with pytest.raises(RuntimeError, match="HTTPS hostname"):
        verify.private_endpoint(endpoint)
