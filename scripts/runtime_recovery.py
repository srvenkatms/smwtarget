"""Lab-only runtime credentials; callers must protect all returned plaintext."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from werkzeug.security import check_password_hash, generate_password_hash
from target_profile import load_target

PROFILE = load_target(Path(__file__).resolve().parents[1] / "config" / "environment.json")
TENANT = PROFILE["tenantId"]
SUBSCRIPTION = PROFILE["subscriptionId"]
GROUP = "rg-swutgt-retained-secrets"
# Existing v1 records stay bound to their original target; never inherit these in another tenant.
LEGACY_SCOPE = ("bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf", "cdc3a3af-3639-47eb-89d6-31497f8b169f")
VAULT = "kv-swutgt-uaerrb5wyiv5m"
VAULT_ID = f"/subscriptions/{LEGACY_SCOPE[1]}/resourceGroups/{GROUP}/providers/Microsoft.KeyVault/vaults/{VAULT}"
USERNAME = "srvenkat@MngEnvMCAP933483.onmicrosoft.com"


def target_binding():
    legacy = (TENANT, SUBSCRIPTION) == LEGACY_SCOPE
    values = {
        "vault": os.environ.get("TARGET_RUNTIME_VAULT_RESOURCE_ID") or (VAULT_ID if legacy else ""),
        "username": os.environ.get("TARGET_RUNTIME_OPERATOR_USERNAME") or (USERNAME if legacy else ""),
        "client": os.environ.get("TARGET_RUNTIME_AUTOMATION_CLIENT_ID") or
                  ("23eecca4-83c9-4227-ba62-09ac3ad339ce" if legacy else ""),
    }
    prefix = re.escape(f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}/providers/Microsoft.KeyVault/vaults/")
    if (not re.fullmatch(prefix + r"[a-z0-9][a-z0-9-]{1,22}[a-z0-9]", values["vault"])
            or not values["username"] or len(values["username"]) > 256
            or any(ord(char) < 32 or char in '"\\' for char in values["username"])
            or not values["client"] or str(uuid.UUID(values["client"])) != values["client"]):
        raise ValueError("Explicit target-scoped vault, operator and dedicated automation bindings are required")
    return values


def operator_username():
    return target_binding()["username"]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def private_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def generate():
    binding = target_binding()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=365)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "smwtarget lab runtime CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(expires)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False),
                         critical=True).sign(ca_key, hashes.SHA256()))

    def issue(common_name, usage, server=False):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
                   .issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=5)).not_valid_after(expires)
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
                   .add_extension(x509.KeyUsage(True, False, server, False, False, False, False,
                                                False, False), critical=True))
        if server:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("10.50.2.4"))]),
                critical=False)
        return (builder.sign(ca_key, hashes.SHA256())
                .public_bytes(serialization.Encoding.PEM).decode(), private_pem(key))

    server, server_key = issue("smwtarget-hmi", ExtendedKeyUsageOID.SERVER_AUTH, server=True)
    client, client_key = issue("smwtarget-edge", ExtendedKeyUsageOID.CLIENT_AUTH)
    ca_pem = ca.public_bytes(serialization.Encoding.PEM).decode()
    password = secrets.token_urlsafe(32)
    record = {
        "schemaVersion": 1, "tenantId": TENANT, "subscriptionId": SUBSCRIPTION,
        "vaultResourceId": binding["vault"], "operatorUsername": binding["username"],
        "operatorPassword": password, "caPrivateKey": private_pem(ca_key),
        "hmi": {"ca.pem": ca_pem, "server.pem": server, "server.key": server_key,
                "HMI_SESSION_KEY": secrets.token_urlsafe(48),
                "HMI_USERS": canonical({binding["username"]: generate_password_hash(password)})},
        "edge": {"ca.pem": ca_pem, "client.pem": client, "client.key": client_key},
    }
    validate(record)
    return record


def validate(record):
    binding = target_binding()
    expected = {"schemaVersion", "tenantId", "subscriptionId", "vaultResourceId",
                "operatorUsername", "operatorPassword", "caPrivateKey", "hmi", "edge"}
    if not isinstance(record, dict) or set(record) != expected:
        raise ValueError("Unexpected runtime recovery schema")
    if (record["schemaVersion"] != 1 or record["tenantId"] != TENANT
            or record["subscriptionId"] != SUBSCRIPTION or record["vaultResourceId"] != binding["vault"]
            or record["operatorUsername"] != binding["username"]):
        raise ValueError("Runtime recovery belongs to a different tenant, vault or operator")
    if len(canonical(record).encode()) > 48 * 1024:
        raise ValueError("Runtime recovery exceeds GitHub's per-secret size limit")
    hmi, edge = record["hmi"], record["edge"]
    if (not isinstance(hmi, dict) or not isinstance(edge, dict)
            or set(hmi) != {"ca.pem", "server.pem", "server.key", "HMI_SESSION_KEY", "HMI_USERS"}
            or set(edge) != {"ca.pem", "client.pem", "client.key"}
            or any(not isinstance(v, str) for payload in (hmi, edge) for v in payload.values())
            or hmi["ca.pem"] != edge["ca.pem"]):
        raise ValueError("Invalid runtime secret payload or inconsistent certificate trust")
    password = record["operatorPassword"]
    users = json.loads(hmi["HMI_USERS"])
    if (not isinstance(password, str) or len(password) < 32
            or len(hmi["HMI_SESSION_KEY"]) < 32
            or any(c in hmi["HMI_SESSION_KEY"] for c in "\r\n")
            or not isinstance(users, dict) or set(users) != {binding["username"]}
            or not check_password_hash(users[binding["username"]], password)):
        raise ValueError("Runtime operator password/hash or session key is invalid")
    ca = x509.load_pem_x509_certificate(hmi["ca.pem"].encode())
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Recovery trust certificate is not a CA")
    now = datetime.now(timezone.utc)

    def pair(certificate, key_text, issuer, usage=None):
        key = serialization.load_pem_private_key(key_text.encode(), password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("Unsupported or undersized runtime private key")
        if key.public_key().public_numbers() != certificate.public_key().public_numbers():
            raise ValueError("Runtime certificate and private key do not match")
        if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
            raise ValueError("Runtime certificate is not currently valid")
        if certificate.issuer != issuer.subject:
            raise ValueError("Runtime certificate issuer does not match retained trust")
        issuer.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes,
                                   padding.PKCS1v15(), certificate.signature_hash_algorithm)
        if usage and usage not in certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError("Runtime certificate has the wrong TLS usage")

    pair(ca, record["caPrivateKey"], ca)
    server = x509.load_pem_x509_certificate(hmi["server.pem"].encode())
    client = x509.load_pem_x509_certificate(edge["client.pem"].encode())
    pair(server, hmi["server.key"], ca, ExtendedKeyUsageOID.SERVER_AUTH)
    pair(client, edge["client.key"], ca, ExtendedKeyUsageOID.CLIENT_AUTH)
    if ipaddress.ip_address("10.50.2.4") not in server.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress):
        raise ValueError("HMI certificate lacks the actual private IP SAN")
    return {"hmi": digest(hmi), "edge": digest(edge),
            "expiresOn": int(min(ca.not_valid_after_utc, server.not_valid_after_utc,
                                 client.not_valid_after_utc).timestamp())}
