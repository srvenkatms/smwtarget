"""Dedicated, non-indexed, expiring sessions over the existing private Cosmos boundary."""
from datetime import datetime, timezone
from email.utils import format_datetime
import http.client
import json
import math
import re
import ssl
from urllib.parse import quote

from azure.core.exceptions import AzureError

from .configuration_cosmos import PrivateConfigurationContainer
from .case_handoff import unique_fields
from .evidence import invalid_constant
from .evidence_query import PrivateConnection, SourceUnavailable
from .workspace_session import SessionConflict, SessionUnavailable

COLLECTION = "/dbs/target/colls/workspace-sessions/docs"


class PrivateSessionStore:
    def __init__(self, endpoint, credential):
        self.host = PrivateConfigurationContainer(endpoint, credential).host
        self.credential = credential

    def operation(self, method, key, body=None, etag=None):
        if not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key):
            raise SessionUnavailable("Invalid session identity")
        if method not in ("GET", "POST", "PUT", "PATCH") or method in ("POST", "PUT") and (
                not isinstance(body, dict) or body.get("id") != key or body.get("partition") != "waterguard"):
            raise SessionUnavailable("Only scoped session point operations are allowed")
        if method == "PUT" and (not isinstance(etag, str) or not re.fullmatch(r'"[a-zA-Z0-9-]{1,128}"', etag)):
            raise SessionUnavailable("An exact session revision is required")
        connection = PrivateConnection(self.host, timeout=20, context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://cosmos.azure.com/.default").token
            headers = {
                "Authorization": quote(f"type=aad&ver=1.0&sig={token}", safe=""),
                "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
                "x-ms-version": "2020-07-15", "x-ms-documentdb-partitionkey": '["waterguard"]',
                "Content-Type": "application/json_patch+json" if method == "PATCH" else "application/json",
            }
            if etag is not None:
                headers["If-Match"] = etag
            payload = json.dumps(body, allow_nan=False).encode() if body is not None else None
            if payload is not None and len(payload) > 64000:
                raise SessionUnavailable("Session record exceeds capacity")
            connection.request(method, COLLECTION if method == "POST" else COLLECTION + "/" + key,
                               body=payload, headers=headers)
            response = connection.getresponse()
            if method in ("GET", "PATCH") and response.status == 404:
                return None
            if response.status in (409, 412):
                raise SessionConflict("Private session revision conflict; OAuth/business actions are not replayed")
            if response.status != (201 if method == "POST" else 200):
                raise SessionUnavailable("Private session operation failed; no automatic replay")
            raw = response.read(64001)
            if len(raw) > 64000:
                raise SessionUnavailable("Session response exceeds capacity")
            result = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            if not isinstance(result, dict) or result.get("id") != key or result.get("partition") != "waterguard":
                raise SessionUnavailable("Private session scope differs")
            return result
        except (OSError, http.client.HTTPException, SourceUnavailable, AzureError, ValueError) as error:
            raise SessionUnavailable("Private session service unavailable; no public fallback") from error
        finally:
            connection.close()

    def read(self, key):
        return self.operation("GET", key)

    def create(self, record):
        self.operation("POST", record["id"], record)

    def replace(self, record, value):
        etag = record.get("_etag")
        if not isinstance(etag, str) or not re.fullmatch(r'"[a-zA-Z0-9-]{1,128}"', etag):
            raise SessionUnavailable("An exact session revision is required")
        return self.operation("PUT", record["id"], value, etag)

    def confirm(self, record, now):
        if not isinstance(record.get("csrf"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", record["csrf"]):
            raise SessionUnavailable("Invalid persisted session correlation")
        condition = (f"from c where c.kind = 'session' and c.csrf = '{record['csrf']}' "
                     f"and c.expiresAt > {json.dumps(now, allow_nan=False)}")
        try:
            result = self.operation("PATCH", record["id"], {"condition": condition, "operations": [
                {"op": "set", "path": "/ttl", "value": max(1, math.ceil(record["expiresAt"] - now))},
            ]})
        except SessionConflict:
            return None
        if result is not None and any(result.get(field) != record.get(field)
                                      for field in ("kind", "expiresAt", "csrf", "accessToken")):
            raise SessionUnavailable("Private session identity changed")
        return result

    def revoke(self, key, csrf, *, login=False):
        candidate = csrf if isinstance(csrf, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", csrf) else ""
        body = {"operations": [{"op": "set", "path": "/" + field, "value": value}
                               for field, value in (("kind", "revoked"), ("expiresAt", 0), ("ttl", 1),
                                                    ("accessToken", None), ("flow", None), ("csrf", None))]}
        if not login:
            body["condition"] = f"from c where c.kind != 'session' or c.csrf = '{candidate}'"
        result = self.operation("PATCH", key, body)
        if result is not None and result.get("kind") != "revoked":
            raise SessionUnavailable("Session revocation was not confirmed")
