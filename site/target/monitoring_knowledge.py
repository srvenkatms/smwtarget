"""Exact-version approved knowledge reads; no search, uploads or approval by document text."""
from datetime import datetime, timezone
from email.utils import format_datetime
import hashlib
import http.client
import json
import re
import ssl
from urllib.parse import quote, urlsplit

from azure.core.exceptions import AzureError

from .case_handoff import canonical_guid, unique_fields
from .evidence import invalid_constant
from .evidence_query import PrivateConnection, SourceUnavailable
from .utility_config import fields, identifier, text, version


class KnowledgeUnavailable(RuntimeError):
    pass


class KnowledgeNotApproved(ValueError):
    pass


def knowledge_host(endpoint):
    parsed = urlsplit(endpoint)
    if (parsed.scheme != "https" or not parsed.hostname
            or not re.fullmatch(r"sttgt[a-z0-9]{3,19}\.blob\.core\.windows\.net", parsed.hostname)
            or parsed.port not in (None, 443) or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("An owned private Target Blob endpoint is required")
    return parsed.hostname


class PrivateMonitoringKnowledge:
    """Server-managed hash/reviewer/blob-version pins, not caller-supplied grants."""

    def __init__(self, endpoint, credential, grants):
        self.host, self.credential = knowledge_host(endpoint), credential
        if not isinstance(grants, dict) or not grants:
            raise ValueError("Explicit utility-scoped approved document pins required")
        self.grants = {}
        for utility, documents in grants.items():
            identifier(utility)
            if not isinstance(documents, list) or not 1 <= len(documents) <= 32:
                raise ValueError("Bounded approved knowledge references required")
            for entry in documents:
                fields(entry, "documentId version blobVersion contentSha256 reviewer approvalReference")
                key = utility, identifier(entry["documentId"]), version(entry["version"])
                if key in self.grants:
                    raise ValueError("Duplicate approved knowledge reference")
                if not isinstance(entry["contentSha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", entry["contentSha256"]):
                    raise ValueError("Pinned approved document SHA-256 required")
                canonical_guid(entry["reviewer"])
                text(entry["approvalReference"], 256)
                # Azure Blob version IDs are UTC timestamps, not arbitrary URLs or paths.
                if not isinstance(entry["blobVersion"], str) or not re.fullmatch(
                        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z", entry["blobVersion"]):
                    raise ValueError("An exact Azure Blob version ID is required")
                self.grants[key] = dict(entry)

    def read(self, utility, document_id, edition):
        key = identifier(utility), identifier(document_id), version(edition)
        if key not in self.grants:
            raise KnowledgeNotApproved("Document edition is not approved for this utility")
        pin = self.grants[key]
        blob = f"approved-knowledge/{utility}/{document_id}/{edition}.json"
        path = "/" + blob + "?versionid=" + quote(pin["blobVersion"], safe="")
        connection = PrivateConnection(self.host, timeout=20, context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://storage.azure.com/.default").token
            connection.request("GET", path, headers={
                "Authorization": "Bearer " + token, "Accept": "application/json",
                "x-ms-version": "2023-11-03",
                "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
            })
            response = connection.getresponse()
            if response.status != 200:
                raise KnowledgeUnavailable(f"Approved knowledge read returned HTTP {response.status}")
            raw = response.read(64_001)
            if len(raw) > 64_000 or hashlib.sha256(raw).hexdigest() != pin["contentSha256"]:
                raise KnowledgeUnavailable("Approved knowledge content differs from its pinned hash or bound")
            document = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            fields(document, "schemaVersion utilityId documentId version content")
            if (document["schemaVersion"] != "1" or document["utilityId"] != utility
                    or document["documentId"] != document_id or document["version"] != edition
                    or not isinstance(document["content"], str) or not 0 < len(document["content"]) <= 8000):
                raise ValueError("Approved document identity or bounded text differs")
            return {**document, "approvalVerified": True, "reviewer": pin["reviewer"],
                    "approvalReference": pin["approvalReference"], "contentSha256": pin["contentSha256"],
                    "source": {"service": "AzureBlob", "host": self.host, "blob": blob,
                               "versionId": pin["blobVersion"]}}
        except (OSError, http.client.HTTPException, SourceUnavailable, AzureError, ValueError, TypeError) as error:
            raise KnowledgeUnavailable("Private approved knowledge unavailable or invalid; no fallback") from error
        finally:
            connection.close()
