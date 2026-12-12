"""Private, atomic utility configuration persistence; publishing never activates runtime."""
from copy import deepcopy
from datetime import datetime, timezone
from email.utils import format_datetime
import http.client
import json
import re
import ssl
from urllib.parse import quote, urlsplit
import uuid

from azure.core.exceptions import AzureError
from .case_handoff import unique_fields
from .evidence import invalid_constant
from .evidence_query import PrivateConnection, SourceUnavailable
from .utility_config import (
    ConfigurationConflict, ConfigurationDenied, configuration_digest as digest,
    configuration_approval_mode, encoded, identifier, integer, POC_SELF_APPROVAL, validate_configuration,
)
from .authorization import SELF_APPROVAL

SCOPE = "https://cosmos.azure.com/.default"
COLLECTION = "/dbs/target/colls/utility-configuration/docs"
METADATA = {"_rid", "_self", "_etag", "_attachments", "_ts"}
MAX_VERSIONS = 16
MAX_VERSIONED_BYTES = 1_200_000


def checked_actor(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("A canonical actor identity is required")


class ConfigurationUnavailable(RuntimeError):
    pass


class PrivateConfigurationContainer:
    def __init__(self, endpoint, credential, *, publication_enabled=False):
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"cosmos-target-[a-z0-9]{3,31}\.documents\.azure\.com", parsed.hostname)
                or parsed.port not in (None, 443) or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError("An owned Cosmos HTTPS account endpoint is required")
        self.host, self.credential = parsed.hostname, credential
        self.response_limit = MAX_VERSIONED_BYTES if publication_enabled else 180000

    def operation(self, method, utility, body=None, etag=None):
        identifier(utility)
        if method not in ("GET", "POST", "PUT"):
            raise ValueError("Only configuration point reads, creates and conditional replacements are supported")
        if method != "GET" and (not isinstance(body, dict) or body.get("id") != "configuration"
                                or body.get("utilityId") != utility):
            raise ValueError("Configuration document must match the admitted partition")
        if method == "PUT" and (not isinstance(etag, str) or not re.fullmatch(r'"[a-zA-Z0-9-]{1,128}"', etag)):
            raise ValueError("Exact server ETag required for replacement")
        payload = encoded(body).encode("utf-8") if body is not None else None
        if payload is not None and len(payload) > self.response_limit:
            raise ValueError("Configuration history capacity reached; no versions were removed")
        connection = PrivateConnection(self.host, timeout=20, context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token(SCOPE).token
            headers = {
                "Authorization": quote(f"type=aad&ver=1.0&sig={token}", safe=""),
                "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
                "x-ms-version": "2020-07-15",
                "x-ms-documentdb-partitionkey": encoded([utility]), "Accept": "application/json",
            }
            if etag is not None:
                headers["If-Match"] = etag
            if body is not None:
                headers["Content-Type"] = "application/json"
            path = COLLECTION if method == "POST" else COLLECTION + "/configuration"
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            if response.status == 404 and method == "GET":
                raise KeyError("Utility configuration is not registered")
            if response.status in (409, 412):
                raise ConfigurationConflict("Configuration changed; reload before writing")
            expected = 201 if method == "POST" else 200
            if response.status != expected:
                raise ConfigurationUnavailable(
                    f"Configuration {method} returned HTTP {response.status}; verify state before retrying")
            raw = response.read(self.response_limit + 1)
            if len(raw) > self.response_limit:
                raise ConfigurationUnavailable("Configuration response exceeds its bounded contract")
            return json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        except (OSError, http.client.HTTPException, SourceUnavailable, ValueError, AzureError) as error:
            raise ConfigurationUnavailable(
                "Private configuration transport/response unavailable; no public fallback or automatic retry") from error
        finally:
            connection.close()


class CosmosConfigurationStore:
    """Single-document ETag transactions retain bounded, append-only published versions."""

    def __init__(self, container, utilities, *, publication_enabled=False, monitoring_supported=False):
        self.container = container
        self.publication_enabled = publication_enabled
        if monitoring_supported and not publication_enabled:
            raise ValueError("Monitoring policies require reviewed cloud publication")
        self.monitoring_supported = monitoring_supported
        self.utilities = frozenset(identifier(utility) for utility in utilities)
        if not self.utilities:
            raise ValueError("Explicit configuration utility scope required")

    def _checked(self, document, utility):
        if not isinstance(document, dict):
            raise ConfigurationUnavailable("Invalid configuration document")
        content = {key: value for key, value in document.items() if key not in METADATA}
        expected = {"id", "schemaVersion", "recordType", "utilityId", "revision",
                    "draft", "draftAuthor", "updatedAt", "audit"}
        try:
            versioned = content.get("schemaVersion") == "2"
            if versioned:
                if not self.publication_enabled:
                    raise ValueError("Versioned settings require cloud publication support")
                expected |= {"approval", "versions"}
            if (set(content) != expected or content["id"] != "configuration"
                    or content["recordType"] != ("versioned-utility-configuration" if versioned else "inactive-utility-draft")
                    or content["schemaVersion"] not in ("1", "2") or content["utilityId"] != utility):
                raise ValueError("Configuration envelope differs from scope")
            integer(content["revision"], 1, 2_147_483_647)
            validate_configuration(content["draft"], utility)
            checked_actor(content["draftAuthor"])
            datetime.fromisoformat(content["updatedAt"])
            if content["draft"]["monitoring"]["enabled"] and not self.monitoring_supported:
                raise ValueError("Cloud monitoring must remain disabled")
            audit = content["audit"]
            if not isinstance(audit, list) or not 1 <= len(audit) <= 100:
                raise ValueError("Invalid bounded audit")
            for entry in audit:
                if (not isinstance(entry, dict)
                        or set(entry) != {"actor", "action", "revision", "recorded_at"}
                        or entry["action"] not in (("create", "save", "restore", "approve", "approve-own-poc", "approve-own", "publish")
                                                   if versioned else ("create", "save"))):
                    raise ValueError("Invalid audit entry")
                checked_actor(entry["actor"])
                integer(entry["revision"], 1, content["revision"])
                datetime.fromisoformat(entry["recorded_at"])
            if versioned:
                versions = content["versions"]
                if not isinstance(versions, list) or len(versions) > MAX_VERSIONS:
                    raise ValueError("Invalid published history")
                previous_revision = 0
                for number, item in enumerate(versions, 1):
                    combined = isinstance(item, dict) and "plantContext" in item.get("configuration", {})
                    if (not isinstance(item, dict) or set(item) != {
                            "version", "configuration", "author", "approver", "published_by",
                            "recorded_at", "approved_at", "digest", "revision"} | ({"contextReviewed"} if combined else set())
                            | ({"approvalMode"} if "approvalMode" in item else set())
                            or type(item["version"]) is not int or item["version"] != number):
                        raise ValueError("Invalid published version")
                    integer(item["revision"], previous_revision + 1, content["revision"])
                    previous_revision = item["revision"]
                    validate_configuration(item["configuration"], utility)
                    if (item["digest"] != digest(item["configuration"])
                            or item["configuration"]["monitoring"]["enabled"] and not self.monitoring_supported
                            or combined and item["contextReviewed"] is not True):
                        raise ValueError("Published content or approval differs")
                    configuration_approval_mode(item["author"], item["approver"], item)
                    for actor in ("author", "approver", "published_by"):
                        checked_actor(item[actor])
                    for field in ("recorded_at", "approved_at"):
                        if datetime.fromisoformat(item[field]).utcoffset() is None:
                            raise ValueError("Explicit publication time zone required")
                approval = content["approval"]
                if approval is not None:
                    combined = "plantContext" in content["draft"]
                    if (not isinstance(approval, dict) or set(approval) != {
                            "actor", "revision", "recorded_at", "digest"} | ({"contextReviewed"} if combined else set())
                            | ({"approvalMode"} if "approvalMode" in approval else set())
                            or type(approval["revision"]) is not int
                            or approval["revision"] != content["revision"]
                            or approval["digest"] != digest(content["draft"])
                            or combined and approval["contextReviewed"] is not True):
                        raise ValueError("Approval differs from the current draft")
                    checked_actor(approval["actor"])
                    configuration_approval_mode(content["draftAuthor"], approval["actor"], approval)
                    if datetime.fromisoformat(approval["recorded_at"]).utcoffset() is None:
                        raise ValueError("Explicit approval time zone required")
            if not isinstance(document.get("_etag"), str):
                raise ValueError("Missing server revision ETag")
        except (TypeError, ValueError, KeyError) as error:
            raise ConfigurationUnavailable("Stored configuration is invalid; no default substituted") from error
        if self.publication_enabled and not versioned:
            content.update(schemaVersion="2", recordType="versioned-utility-configuration",
                           approval=None, versions=[])
        return content

    def _admit(self, utility):
        if utility not in self.utilities:
            raise ValueError("Utility is outside the configured storage scope")

    def read(self, utility):
        self._admit(utility)
        document = self._checked(self.container.operation("GET", utility), utility)
        return self._response(document)

    def _response(self, document):
        approval = document.get("approval")
        versions = document.get("versions", [])
        latest = versions[-1] if versions else None
        return {
            "utilityId": document["utilityId"], "revision": document["revision"],
            "draft": deepcopy(document["draft"]), "draftAuthor": document["draftAuthor"],
            "approved": approval is not None, "approvedBy": approval["actor"] if approval else None,
            **({"approvalMode": approval["approvalMode"]} if approval and "approvalMode" in approval else {}),
            "publishedVersion": latest["version"] if latest else None,
            "published": deepcopy(latest["configuration"]) if latest else None,
            "draftMatchesPublished": latest is not None and digest(document["draft"]) == latest["digest"],
            "history": [{key: value for key, value in deepcopy(item).items() if key != "configuration"}
                        for item in reversed(versions)],
            "audit": list(reversed(deepcopy(document["audit"]))),
            "publicationScope": "cloud-configuration" if self.publication_enabled else "cloud-draft",
            "runtimeActivation": "not-connected",
            "storage": "CosmosDB/target/utility-configuration",
        }

    def read_version(self, utility, selected_version):
        return self.read_published(utility, selected_version)["configuration"]

    def read_published(self, utility, selected_version):
        """One checked point read; never substitute the draft or another version."""
        self._admit(utility)
        integer(selected_version, 1, 2_147_483_647)
        if not self.publication_enabled:
            raise ValueError("Cloud publication is disabled")
        document = self._checked(self.container.operation("GET", utility), utility)
        for item in document["versions"]:
            if item["version"] == selected_version:
                return {
                    "utilityId": utility, "version": selected_version,
                    "configuration": deepcopy(item["configuration"]), "contentSha256": item["digest"],
                    "author": item["author"], "approver": item["approver"],
                    "publishedBy": item["published_by"], "publishedAt": item["recorded_at"],
                    **{key: item[key] for key in ("contextReviewed", "approvalMode") if key in item},
                }
        raise KeyError("Published configuration version does not exist")

    def change(self, utility, actor, action, expected_revision, value=None, *, context_reviewed=False,
               allow_poc_self_approval=False, allow_self_approval=False):
        self._admit(utility)
        actor = str(uuid.UUID(actor))
        integer(expected_revision, 0, 2_147_483_647)
        if action not in ("create", "save", "restore", "approve", "publish"):
            raise ValueError("Unsupported configuration action")
        if type(allow_poc_self_approval) is not bool or allow_poc_self_approval and action != "approve":
            raise ValueError("POC self-approval authorization applies only to approval")
        if (type(allow_self_approval) is not bool or allow_self_approval and action != "approve"
                or allow_self_approval and allow_poc_self_approval):
            raise ValueError("Unambiguous self-approval authorization applies only to approval")
        if not self.publication_enabled and action not in ("create", "save"):
            raise ValueError("Cloud validation slice supports inactive drafts only; publication is disabled")
        if action in ("create", "save", "restore"):
            value = validate_configuration(value, utility)
            if value["monitoring"]["enabled"] and not self.monitoring_supported:
                raise ValueError("Cloud validation slice requires monitoring disabled; no runtime activation")
        if expected_revision >= 2_147_483_647:
            raise ValueError("Configuration revision limit reached")
        previous, etag, approval, versions = [], None, None, []
        if action == "create":
            if expected_revision != 0:
                raise ConfigurationConflict("Initial revision must be zero")
        else:
            existing = self.container.operation("GET", utility)
            content = self._checked(existing, utility)
            if content["revision"] != expected_revision:
                raise ConfigurationConflict("Configuration changed; reload before writing")
            previous, etag = content["audit"], existing["_etag"]
            versions = deepcopy(content.get("versions", []))
            if action in ("approve", "publish"):
                value = content["draft"]
        now = datetime.now(timezone.utc).isoformat()
        author = actor if action in ("create", "save", "restore") else content["draftAuthor"]
        if action == "approve":
            if actor == author and not (allow_poc_self_approval or allow_self_approval):
                raise ConfigurationDenied("A different assigned reviewer must approve changes you saved")
            if content["approval"] is not None:
                raise ConfigurationConflict("The current draft has already been approved")
            if "plantContext" in value and context_reviewed is not True:
                raise ConfigurationDenied("Explicit review of both saved plant context and settings is required")
            approval = {"actor": actor, "revision": expected_revision + 1,
                        "recorded_at": now, "digest": digest(value),
                        **({"approvalMode": SELF_APPROVAL if allow_self_approval else POC_SELF_APPROVAL}
                           if actor == author else {}),
                        **({"contextReviewed": True} if "plantContext" in value else {})}
        elif action == "publish":
            approved = content["approval"]
            if approved is None:
                raise ConfigurationConflict("The current draft must be approved before publishing")
            if len(versions) >= MAX_VERSIONS:
                raise ConfigurationConflict("Published history capacity reached; no versions were removed")
            versions.append({
                "version": len(versions) + 1, "configuration": deepcopy(value),
                "author": author, "approver": approved["actor"], "published_by": actor,
                "recorded_at": now, "approved_at": approved["recorded_at"],
                "digest": digest(value), "revision": expected_revision + 1,
                **({"approvalMode": approved["approvalMode"]} if "approvalMode" in approved else {}),
                **({"contextReviewed": approved["contextReviewed"]} if "plantContext" in value else {}),
            })
        document = {
            "id": "configuration", "schemaVersion": "1", "recordType": "inactive-utility-draft",
            "utilityId": utility, "revision": expected_revision + 1,
            "draft": value, "draftAuthor": author, "updatedAt": now,
            "audit": (previous + [{"actor": actor, "action": ("approve-own" if allow_self_approval else "approve-own-poc")
                                   if action == "approve" and actor == author else action,
                                   "revision": expected_revision + 1, "recorded_at": now}])[-100:],
        }
        if self.publication_enabled:
            document.update(schemaVersion="2", recordType="versioned-utility-configuration",
                            approval=approval, versions=versions)
        returned = self.container.operation("POST" if action == "create" else "PUT",
                                            utility, document, etag)
        checked = self._checked(returned, utility)
        if encoded(checked) != encoded(document):
            raise ConfigurationUnavailable("Write response differs; inspect saved state before retrying")
        return self._response(checked)
