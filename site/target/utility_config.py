"""Utility-scoped configuration contracts and local-development persistence.

Publishing here records a reviewed development version, never cloud activation.
"""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import math
import re
import sqlite3
import uuid

from .evidence import METRICS
from .authorization import SELF_APPROVAL


class ConfigurationConflict(RuntimeError):
    pass


class ConfigurationDenied(RuntimeError):
    pass


POC_SELF_APPROVAL = "poc-self-approval"


def configuration_approval_mode(author, approver, record):
    if author == approver:
        if record.get("approvalMode") not in (POC_SELF_APPROVAL, SELF_APPROVAL):
            raise ValueError("Self-approval requires an explicit authorized approval record")
        return record["approvalMode"]
    if "approvalMode" in record:
        raise ValueError("Self-approval cannot claim a different reviewer")
    return "independent"


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", value):
        raise ValueError("A lowercase identifier of 2-64 characters is required")
    return value


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", value):
        raise ValueError("An explicit semantic version is required")
    return value


def fields(value, expected):
    if not isinstance(value, dict) or set(value) != set(expected.split()):
        raise ValueError("Unexpected configuration fields")


def text(value, maximum=200):
    if (not isinstance(value, str) or not value.strip() or len(value) > maximum
            or any(ord(char) < 32 for char in value)):
        raise ValueError("A bounded nonempty single-line value is required")
    return value


def items(value, maximum):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError("Configuration list exceeds its supported bound")
    return value


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"An integer from {low} to {high} is required")
    return value


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("A finite measurement limit is required")
    return value


def validate_configuration(value, utility):
    identifier(utility)
    expected = "schemaVersion utilityId displayName simulation contextVersion assets relationships playbooks monitoring notifications"
    fields(value, expected + (" plantContext" if isinstance(value, dict) and "plantContext" in value else ""))
    if value["schemaVersion"] != "1" or value["utilityId"] != utility or value["simulation"] is not True:
        raise ValueError("Configuration must match the selected utility and simulated lab scope")
    text(value["displayName"])
    version(value["contextVersion"])
    assets = set()
    for asset in items(value["assets"], 64):
        fields(asset, "id label type limits")
        key = identifier(asset["id"])
        if key in assets or asset["type"] not in ("Tank", "Pump", "Controller", "HMI", "Gateway"):
            raise ValueError("Unique assets with supported types are required")
        assets.add(key)
        text(asset["label"])
        tags = set()
        for limit in items(asset["limits"], 16):
            fields(limit, "tag unit minimum maximum")
            tag = limit["tag"]
            if not isinstance(tag, str) or tag not in METRICS or tag in tags:
                raise ValueError("A unique supported measurement tag is required")
            tags.add(tag)
            unit, low, high = METRICS[tag]
            minimum, maximum = number(limit["minimum"]), number(limit["maximum"])
            if limit["unit"] != unit or not low <= minimum < maximum <= high:
                raise ValueError("Limit units/range must match the measurement contract")
    relations = set()
    for relation in items(value["relationships"], 128):
        fields(relation, "source type target")
        if (relation["source"] not in assets or relation["target"] not in assets
                or relation["type"] not in ("controls", "fills", "operates", "observes")):
            raise ValueError("Relationships must reference this utility's configured assets")
        key = (relation["source"], relation["type"], relation["target"])
        if key in relations:
            raise ValueError("Duplicate relationship")
        relations.add(key)
    documents = set()
    for document in items(value["playbooks"], 32):
        fields(document, "documentId version")
        key = (identifier(document["documentId"]), version(document["version"]))
        if key in documents:
            raise ValueError("Duplicate playbook reference")
        documents.add(key)
    policy = value["monitoring"]
    fields(policy, "enabled intervalSeconds trendMinutes freshnessSeconds maintenanceNote")
    if type(policy["enabled"]) is not bool:
        raise ValueError("An explicit monitoring enabled flag is required")
    integer(policy["intervalSeconds"], 60, 3600)
    integer(policy["trendMinutes"], 1, 60)
    integer(policy["freshnessSeconds"], 30, 3600)
    if policy["maintenanceNote"] != "":
        text(policy["maintenanceNote"], 500)
    notifications = value["notifications"]
    fields(notifications, "channel recipients acknowledgementMinutes")
    if notifications["channel"] != "email":
        raise ValueError("Only email policy is modeled; no delivery adapter is activated")
    recipients = items(notifications["recipients"], 10)
    if len(set(recipients)) != len(recipients):
        raise ValueError("Duplicate recipients")
    for recipient in recipients:
        if not isinstance(recipient, str) or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", recipient) or len(recipient) > 254:
            raise ValueError("An explicit email recipient is required")
    integer(notifications["acknowledgementMinutes"], 1, 1440)
    if policy["enabled"] and (not assets or not recipients):
        raise ValueError("Enabled policy requires assets and explicit notification recipients")
    if "plantContext" in value:
        configuration_context(value)
    if len(encoded(value).encode("utf-8")) > 60000:
        raise ValueError("Configuration exceeds the 60,000-byte compact JSON limit")
    return deepcopy(value)


def configuration_context(configuration, *, approver=None, approval_reference=None):
    """Derive the simulator context from the same immutable settings being reviewed."""
    from .registers import MAP, SCALE
    from .utility_impact import checked_context

    metadata = configuration["plantContext"]
    fields(metadata, "validFrom provenance")
    text(metadata["validFrom"], 80)
    text(metadata["provenance"], 1000)
    if not configuration["assets"]:
        raise ValueError("Combined plant context requires configured equipment")
    tags = []
    for asset in configuration["assets"]:
        for limit in asset["limits"]:
            if limit["tag"] not in MAP:
                raise ValueError("Plant measurement has no simulator register mapping")
            tags.append({"name": limit["tag"], "entity": asset["id"],
                         "register": MAP[limit["tag"]], "scale": SCALE, "unit": limit["unit"]})
    context = {
        "utilityId": configuration["utilityId"], "version": configuration["contextVersion"],
        "status": "approved" if approver is not None else "review-required",
        "approvedBy": approver, "approvalReference": approval_reference,
        "validFrom": metadata["validFrom"], "provenance": metadata["provenance"], "simulation": True,
        "entities": [{key: asset[key] for key in ("id", "type", "label")}
                     for asset in configuration["assets"]],
        "relationships": deepcopy(configuration["relationships"]), "tags": tags,
    }
    checked_context(context, utility=configuration["utilityId"])
    return context


def empty_configuration(utility, name):
    return {
        "schemaVersion": "1", "utilityId": identifier(utility), "displayName": text(name), "simulation": True,
        "contextVersion": "1.0.0", "assets": [], "relationships": [], "playbooks": [],
        "monitoring": {"enabled": False, "intervalSeconds": 60, "trendMinutes": 15,
                       "freshnessSeconds": 300, "maintenanceNote": ""},
        "notifications": {"channel": "email", "recipients": [], "acknowledgementMinutes": 15},
    }


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def configuration_digest(configuration):
    return hashlib.sha256(encoded(configuration).encode("utf-8")).hexdigest()


class LocalConfigurationStore:
    """Transactional SQLite development store; not a Cosmos production adapter."""

    def __init__(self, path):
        self.path = str(path)
        if self.path == ":memory:":
            raise ValueError("A persistent local development database path is required")
        with self.connection() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS utility_configuration (
                    utility TEXT PRIMARY KEY, revision INTEGER NOT NULL,
                    draft TEXT NOT NULL, draft_author TEXT NOT NULL,
                    approved_revision INTEGER, approved_by TEXT,
                    published_version INTEGER
                );
                CREATE TABLE IF NOT EXISTS utility_configuration_versions (
                    utility TEXT NOT NULL, version INTEGER NOT NULL, content TEXT NOT NULL,
                    author TEXT NOT NULL, approver TEXT NOT NULL, published_by TEXT NOT NULL,
                    recorded_at TEXT NOT NULL, PRIMARY KEY (utility, version)
                );
                CREATE TABLE IF NOT EXISTS utility_configuration_audit (
                    sequence INTEGER PRIMARY KEY, utility TEXT NOT NULL, actor TEXT NOT NULL,
                    action TEXT NOT NULL, revision INTEGER NOT NULL, recorded_at TEXT NOT NULL
                );
            """)

    @contextmanager
    def connection(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _row(self, connection, utility):
        row = connection.execute(
            "SELECT * FROM utility_configuration WHERE utility = ?", (identifier(utility),)).fetchone()
        if row is None:
            raise KeyError("Utility configuration is not registered")
        return row

    def _audit(self, connection, utility, actor, action, revision):
        connection.execute(
            "INSERT INTO utility_configuration_audit (utility,actor,action,revision,recorded_at) VALUES (?,?,?,?,?)",
            (utility, actor, action, revision, datetime.now(timezone.utc).isoformat()))

    def read(self, utility):
        with self.connection() as connection:
            connection.execute("BEGIN")
            row = self._row(connection, utility)
            history = [dict(item) for item in connection.execute(
                "SELECT version,author,approver,published_by,recorded_at FROM utility_configuration_versions "
                "WHERE utility = ? ORDER BY version DESC LIMIT 50", (utility,))]
            audit = [dict(item) for item in connection.execute(
                "SELECT sequence,actor,action,revision,recorded_at FROM utility_configuration_audit "
                "WHERE utility = ? ORDER BY sequence DESC LIMIT 100", (utility,))]
            published = None
            if row["published_version"] is not None:
                published = json.loads(connection.execute(
                    "SELECT content FROM utility_configuration_versions WHERE utility = ? AND version = ?",
                    (utility, row["published_version"])).fetchone()["content"])
            return {
                "utilityId": utility, "revision": row["revision"], "draft": json.loads(row["draft"]),
                "draftAuthor": row["draft_author"], "approvedBy": row["approved_by"],
                "approved": row["approved_revision"] == row["revision"],
                "publishedVersion": row["published_version"], "published": published,
                "history": history, "audit": audit, "publicationScope": "local-development",
                "runtimeActivation": "not-connected",
            }

    def read_version(self, utility, selected_version):
        identifier(utility)
        integer(selected_version, 1, 2_147_483_647)
        with self.connection() as connection:
            row = connection.execute(
                "SELECT content FROM utility_configuration_versions WHERE utility = ? AND version = ?",
                (utility, selected_version)).fetchone()
            if row is None:
                raise KeyError("Published development version does not exist")
            return json.loads(row["content"])

    def change(self, utility, actor, action, expected_revision, value=None):
        identifier(utility)
        actor = str(uuid.UUID(actor))
        integer(expected_revision, 0, 2_147_483_647)
        if action not in ("create", "save", "approve", "publish", "restore"):
            raise ValueError("Unsupported configuration action")
        if action in ("create", "save", "restore"):
            value = validate_configuration(value, utility)
        with self.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT 1 FROM utility_configuration WHERE utility = ?", (utility,)).fetchone()
            if action == "create":
                if existing or expected_revision != 0:
                    raise ConfigurationConflict("Utility already exists or initial revision differs")
                connection.execute(
                    "INSERT INTO utility_configuration (utility,revision,draft,draft_author) VALUES (?,1,?,?)",
                    (utility, encoded(value), actor))
                revision = 1
            else:
                row = self._row(connection, utility)
                if row["revision"] != expected_revision:
                    raise ConfigurationConflict("Configuration changed; reload before writing")
                revision = expected_revision + 1
                if action in ("save", "restore"):
                    connection.execute(
                        "UPDATE utility_configuration SET revision=?,draft=?,draft_author=?,"
                        "approved_revision=NULL,approved_by=NULL WHERE utility=?",
                        (revision, encoded(value), actor, utility))
                elif action == "approve":
                    if actor == row["draft_author"]:
                        raise ConfigurationDenied("A different assigned approver must review the draft")
                    connection.execute(
                        "UPDATE utility_configuration SET revision=?,approved_revision=?,approved_by=? WHERE utility=?",
                        (revision, revision, actor, utility))
                else:
                    if row["approved_revision"] != expected_revision or not row["approved_by"]:
                        raise ConfigurationConflict("The current draft must be approved before publishing")
                    published_version = (row["published_version"] or 0) + 1
                    connection.execute(
                        "INSERT INTO utility_configuration_versions VALUES (?,?,?,?,?,?,?)",
                        (utility, published_version, row["draft"], row["draft_author"],
                         row["approved_by"], actor, datetime.now(timezone.utc).isoformat()))
                    connection.execute(
                        "UPDATE utility_configuration SET revision=?,published_version=?,"
                        "approved_revision=NULL,approved_by=NULL WHERE utility=?",
                        (revision, published_version, utility))
            self._audit(connection, utility, actor, action, revision)
        return self.read(utility)
