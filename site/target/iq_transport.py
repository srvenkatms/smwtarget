"""Version-pinned Cosmos point reads over private, address-pinned TLS only."""
from datetime import datetime, timezone
from email.utils import format_datetime
import http.client
import json
import re
import ssl
from urllib.parse import quote, urlsplit

from .case_handoff import unique_fields
from .evidence import UTILITY, invalid_constant
from .evidence_query import PrivateConnection, SourceUnavailable
from .iq import ContextUnavailable, context_version

SCOPE = "https://cosmos.azure.com/.default"


class PrivateContextContainer:
    def __init__(self, endpoint, version, credential):
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"cosmos-target-[a-z0-9]{3,31}\.documents\.azure\.com", parsed.hostname)
                or parsed.port not in (None, 443) or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError("An owned Cosmos HTTPS account endpoint is required")
        self.host = parsed.hostname
        self.version = context_version(version)
        self.credential = credential

    def read_item(self, item, partition_key):
        if item != f"context-{self.version}" or partition_key != UTILITY:
            raise ContextUnavailable("Context read differs from the admitted utility/version")
        connection = PrivateConnection(self.host, timeout=20, context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token(SCOPE).token
            connection.request(
                "GET", f"/dbs/target/colls/context/docs/{item}",
                headers={
                    "Authorization": quote(f"type=aad&ver=1.0&sig={token}", safe=""),
                    "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
                    "x-ms-version": "2020-07-15",
                    "x-ms-documentdb-partitionkey": json.dumps([UTILITY]),
                    "Accept": "application/json",
                },
            )
            result = connection.getresponse()
            if result.status != 200:
                raise ContextUnavailable(f"Cosmos context read failed with HTTP {result.status}")
            raw = result.read(128_001)
            if len(raw) > 128_000:
                raise ContextUnavailable("Cosmos context exceeds bounded response size")
            return json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        except (OSError, http.client.HTTPException, SourceUnavailable) as error:
            raise ContextUnavailable("Private Cosmos transport failed; no public or SDK fallback") from error
        finally:
            connection.close()
