"""Utility-scoped, bounded Cosmos point transactions for monitoring workflow state."""
from copy import deepcopy
from datetime import datetime, timezone
from email.utils import format_datetime
import http.client
import json
import re
import ssl
from urllib.parse import quote, urlsplit

from azure.core.exceptions import AzureError

from .case_handoff import unique_fields
from .evidence import invalid_constant, utc
from .evidence_query import PrivateConnection, SourceUnavailable
from .utility_config import encoded, identifier

MAX_BYTES = 1_500_000
MAX_BACKLOG = 32
MAX_TASKS = 256
MAX_CASES = 128
MAX_OUTBOX = 256
DAILY_ASSESSMENT_LIMIT = 128
MAX_ASSESSMENT_DAYS = 366
MAX_STATUS_CHECKS = 3
MAX_PROCESSED_OBSERVATIONS = 4096
CAS_ATTEMPTS = 5
COLLECTION = "/dbs/target/colls/monitoring-workflow/docs"
METADATA = {"_rid", "_self", "_etag", "_attachments", "_ts"}


class WorkflowConflict(RuntimeError):
    """A bounded CAS attempt did not commit; callers must not report success."""


class WorkflowUnavailable(RuntimeError):
    pass


class WorkflowCapacity(RuntimeError):
    """State is retained unchanged; operator archival/intervention is required."""


def valid_service_status(value):
    return isinstance(value, str) and (
        value in ("NotStarted", "Running", "Succeeded", "Failed", "Canceled", "unknown")
        or re.fullmatch(r"HTTP-[1-5][0-9]{2}", value) is not None)


def _bounded(document):
    if len(encoded(document).encode("utf-8")) > MAX_BYTES:
        raise WorkflowCapacity("Workflow document capacity reached; nothing was evicted")
    for key, maximum in (("tasks", MAX_TASKS), ("cases", MAX_CASES),
                         ("notifications", MAX_OUTBOX), ("followUps", MAX_OUTBOX),
                         ("assessmentDays", MAX_ASSESSMENT_DAYS)):
        if not isinstance(document.get(key), dict) or len(document[key]) > maximum:
            raise WorkflowCapacity(f"Workflow {key} capacity reached; nothing was evicted")
    if sum(task["status"] in ("pending", "running") for task in document["tasks"].values()) > MAX_BACKLOG:
        raise WorkflowCapacity("Workflow backlog capacity reached; admission checkpoint was not advanced")
    for entry in document["notifications"].values():
        if not isinstance(entry, dict) or entry.get("severity") not in ("low", "medium", "high", "critical"):
            raise ValueError("A preliminary concern notification requires explicit severity")
        if ("serviceStatus" in entry and not valid_service_status(entry["serviceStatus"])
                or "pollAttempts" in entry and (
                    type(entry["pollAttempts"]) is not int or not 0 <= entry["pollAttempts"] <= MAX_STATUS_CHECKS)
                or "pollExhausted" in entry and type(entry["pollExhausted"]) is not bool
                or "held" in entry and type(entry["held"]) is not bool):
            raise ValueError("Invalid bounded notification receipt metadata")
    for day, attempts in document["assessmentDays"].items():
        if (not isinstance(day, str) or datetime.strptime(day, "%Y-%m-%d").strftime("%Y-%m-%d") != day
                or type(attempts) is not int or not 0 <= attempts <= DAILY_ASSESSMENT_LIMIT):
            raise ValueError("Invalid daily assessment reservation counter")
    processed_count = 0
    for scheduler in document["scheduler"].values():
        if not isinstance(scheduler, dict) or "evidenceProgress" not in scheduler:
            continue
        progress = scheduler["evidenceProgress"]
        if (not isinstance(progress, dict)
                or set(progress) != {"snapshotSha256", "windowEnd", "taskId", "processed", "coverageGap"}
                or not isinstance(progress["processed"], dict)):
            raise ValueError("Invalid monitoring evidence progress")
        for value in (progress["snapshotSha256"], *progress["processed"]):
            if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
                raise ValueError("Invalid monitoring evidence fingerprint")
        window_end = utc(progress["windowEnd"])
        if not isinstance(progress["taskId"], str) or not re.fullmatch(r"[a-f0-9-]{36}", progress["taskId"]):
            raise ValueError("Invalid monitoring evidence task reference")
        for entry in progress["processed"].values():
            if (not isinstance(entry, dict) or set(entry) != {"sha256", "observedAt"}
                    or not isinstance(entry["sha256"], str)
                    or not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"])
                    or utc(entry["observedAt"]) > window_end):
                raise ValueError("Invalid processed monitoring evidence")
        gap = progress["coverageGap"]
        if gap is not None and (
                not isinstance(gap, dict) or set(gap) != {"windowStart", "windowEnd"}
                or not utc(gap["windowStart"]) < utc(gap["windowEnd"]) <= window_end):
            raise ValueError("Invalid monitoring catch-up gap")
        processed_count += len(progress["processed"])
    if processed_count > MAX_PROCESSED_OBSERVATIONS:
        raise WorkflowCapacity("Monitoring evidence ledger full; no evidence was acknowledged or evicted")
    if "agenticFollowupDays" in document["scheduler"]:
        ledger = document["scheduler"]["agenticFollowupDays"]
        if not isinstance(ledger, dict) or len(ledger) > MAX_ASSESSMENT_DAYS:
            raise WorkflowCapacity("Automatic advisory ledger full or invalid; nothing evicted")
        for day, attempts in ledger.items():
            if (not isinstance(day, str) or datetime.strptime(day, "%Y-%m-%d").strftime("%Y-%m-%d") != day
                    or type(attempts) is not int or not 1 <= attempts <= DAILY_ASSESSMENT_LIMIT):
                raise ValueError("Invalid automatic advisory reservation counter")


class PrivateWorkflowContainer:
    def __init__(self, endpoint, credential, *, document_id="workflow"):
        if document_id not in ("workflow", "cyber-review", "cyber-impact", "procedure-library", "response-coordinator",
                               "synthetic-tests"):
            raise ValueError("An admitted workflow document identity is required")
        self.document_id = document_id
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"cosmos-target-[a-z0-9]{3,31}\.documents\.azure\.com", parsed.hostname)
                or parsed.port not in (None, 443) or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError("An owned Cosmos HTTPS account endpoint is required")
        self.host, self.credential = parsed.hostname, credential

    def operation(self, method, utility, body=None, etag=None):
        identifier(utility)
        if method not in ("GET", "POST", "PUT"):
            raise ValueError("Only workflow point reads, creates and conditional replacements are supported")
        if method == "GET" and (body is not None or etag is not None):
            raise ValueError("Point reads do not accept a body or ETag")
        if method != "GET" and (not isinstance(body, dict) or body.get("id") != self.document_id
                                or body.get("utilityId") != utility):
            raise ValueError("Workflow document must match the admitted partition")
        if method == "POST" and etag is not None:
            raise ValueError("Creates do not accept a replacement ETag")
        if method == "PUT" and (not isinstance(etag, str) or not re.fullmatch(r'"[a-zA-Z0-9-]{1,128}"', etag)):
            raise ValueError("Exact server ETag required for replacement")
        payload = encoded(body).encode("utf-8") if body is not None else None
        if payload is not None and len(payload) > MAX_BYTES:
            raise WorkflowCapacity("Workflow document capacity reached; nothing was evicted")
        connection = PrivateConnection(self.host, timeout=20, context=ssl.create_default_context())
        try:
            connection.connect()  # Private address and verified TLS before acquiring a token.
            token = self.credential.get_token("https://cosmos.azure.com/.default").token
            headers = {
                "Authorization": quote(f"type=aad&ver=1.0&sig={token}", safe=""),
                "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
                "x-ms-version": "2020-07-15",
                "x-ms-documentdb-partitionkey": encoded([utility]), "Accept": "application/json",
            }
            if etag is not None:
                headers["If-Match"] = etag
            if payload is not None:
                headers["Content-Type"] = "application/json"
            connection.request(method, COLLECTION if method == "POST" else COLLECTION + "/" + self.document_id,
                               body=payload, headers=headers)
            response = connection.getresponse()
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise WorkflowUnavailable("Workflow response exceeds its bounded contract")
            if method == "GET" and response.status == 404:
                raise KeyError("Workflow is not initialized")
            if response.status in (409, 412):
                raise WorkflowConflict("Workflow changed during the transaction")
            if response.status != (201 if method == "POST" else 200):
                raise WorkflowUnavailable(f"Workflow {method} returned HTTP {response.status}")
            return json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        except (OSError, http.client.HTTPException, SourceUnavailable, ValueError, AzureError) as error:
            raise WorkflowUnavailable("Private workflow transport/response unavailable; no public fallback") from error
        finally:
            connection.close()


def _initial(utility, document_id="workflow"):
    return {
        "id": document_id, "schemaVersion": "1", "utilityId": utility, "revision": 0,
        "scheduler": {}, "tasks": {}, "lease": None, "cases": {},
        "notifications": {}, "followUps": {}, "visibility": None, "lastEvaluation": None,
        "assessmentDays": {},
    }


class CosmosWorkflowStore:
    """Callbacks mutate a private copy and may run again on conflict; no external effects."""

    def __init__(self, container, utilities, *, document_id="workflow"):
        if (document_id not in ("workflow", "cyber-review", "cyber-impact")
                or getattr(container, "document_id", document_id) != document_id):
            raise ValueError("Store and private transport must use the same admitted document identity")
        self.document_id = document_id
        if isinstance(utilities, str):
            raise ValueError("An explicit collection of allowed utilities is required")
        self.container = container
        self.utilities = frozenset(identifier(utility) for utility in utilities)
        if not self.utilities:
            raise ValueError("Explicit workflow utility scope required")

    def _admit(self, utility):
        if utility not in self.utilities:
            raise ValueError("Utility is outside the configured workflow scope")

    def _checked(self, document, utility):
        if not isinstance(document, dict):
            raise WorkflowUnavailable("Invalid workflow document")
        content = {key: deepcopy(value) for key, value in document.items() if key not in METADATA}
        if (set(content) != set(_initial(utility, self.document_id)) or content.get("id") != self.document_id
                or content.get("schemaVersion") != "1" or content.get("utilityId") != utility
                or type(content.get("revision")) is not int or content["revision"] < 0
                or not isinstance(document.get("_etag"), str)
                or not re.fullmatch(r'"[a-zA-Z0-9-]{1,128}"', document["_etag"])
                or not isinstance(content.get("scheduler"), dict)):
            raise WorkflowUnavailable("Workflow envelope differs from the admitted partition")
        try:
            _bounded(content)
        except (KeyError, TypeError, ValueError) as error:
            raise WorkflowUnavailable("Stored workflow collections are invalid") from error
        return content

    def _load(self, utility):
        try:
            document = self.container.operation("GET", utility)
        except KeyError:
            document = self.container.operation("POST", utility, _initial(utility, self.document_id))
        return self._checked(document, utility), document["_etag"]

    def read(self, utility):
        self._admit(utility)
        for _ in range(CAS_ATTEMPTS):
            try:
                return self._load(utility)[0]
            except WorkflowConflict:
                continue
        raise WorkflowConflict("Workflow initialization conflict budget exhausted")

    def read_existing(self, utility):
        """A missing document is empty history, never an instruction to create it."""
        self._admit(utility)
        try:
            document = self.container.operation("GET", utility)
        except KeyError:
            return _initial(utility, self.document_id)
        return self._checked(document, utility)

    def mutate(self, utility, callback):
        self._admit(utility)
        for _ in range(CAS_ATTEMPTS):
            try:
                current, etag = self._load(utility)
                changed = deepcopy(current)
                callback(changed)
                if changed == current:
                    return current
                if any(changed.get(key) != current[key] for key in ("id", "utilityId", "schemaVersion", "revision")):
                    raise ValueError("A workflow transaction cannot change its envelope")
                changed["revision"] += 1
                _bounded(changed)
                saved = self._checked(self.container.operation("PUT", utility, changed, etag), utility)
                if saved != changed:
                    raise WorkflowUnavailable("Workflow write response differs; inspect durable state")
                return saved
            except WorkflowConflict:
                continue
        raise WorkflowConflict("Workflow CAS conflict budget exhausted; transaction did not commit")
