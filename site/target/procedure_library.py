"""Human-reviewed immutable procedures; uploads never grant retrieval authority."""
from copy import deepcopy
from datetime import datetime, timezone
from email.utils import format_datetime
import hashlib
import http.client
import re
import ssl
import uuid
from urllib.parse import quote

from azure.core.exceptions import AzureError

from .case_handoff import canonical_guid
from .authorization import SELF_APPROVAL
from .evidence import UTILITY, utc
from .evidence_query import PrivateConnection, SourceUnavailable
from .knowledge import document_text
from .monitoring_knowledge import KnowledgeNotApproved, KnowledgeUnavailable, PrivateMonitoringKnowledge, knowledge_host
from .monitoring_state import CAS_ATTEMPTS, METADATA, WorkflowCapacity, WorkflowConflict, WorkflowUnavailable
from .utility_config import ConfigurationConflict, ConfigurationDenied, encoded, fields, identifier, integer, text, version

MAX_BYTES = 1_300_000
VERSION_ID = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def content_bytes(document):
    fields(document, "schemaVersion utilityId documentId version content")
    identifier(document["documentId"])
    version(document["version"])
    if (document["schemaVersion"] != "1" or document["utilityId"] != UTILITY
            or len(document["version"]) > 32
            or not isinstance(document["content"], str) or not document["content"].strip()
            or len(document["content"]) > 8000
            or any(ord(char) < 32 and char not in "\r\n\t" for char in document["content"])):
        raise ValueError("A complete single-utility procedure of at most 8000 characters is required")
    raw = encoded(document).encode()
    if len(raw) > 64_000:
        raise ValueError("Procedure JSON exceeds the existing knowledge byte budget; no truncation")
    return raw


def approval_reference(entry):
    document = entry["document"]
    return f"procedure:{UTILITY}:{document['documentId']}/{document['version']}:{entry['publication']['operationId']}"


class PrivateProcedureBlobs:
    def __init__(self, endpoint, credential):
        self.host, self.credential, self.endpoint = knowledge_host(endpoint), credential, endpoint

    def _request(self, method, path, *, payload=None, metadata=None):
        connection = PrivateConnection(self.host, timeout=20, context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://storage.azure.com/.default").token
            headers = {"Authorization": "Bearer " + token, "x-ms-version": "2023-11-03",
                       "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True)}
            if payload is not None:
                headers.update({"Content-Type": "application/json", "x-ms-blob-type": "BlockBlob",
                                "If-None-Match": "*", **metadata})
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            if response.status != (201 if method == "PUT" else 200):
                raise KnowledgeUnavailable(f"Private procedure {method} returned HTTP {response.status}; inspect before retrying")
            values = {name: response.getheader(name) for name in (
                "x-ms-version-id", "x-ms-meta-operation-id", "x-ms-meta-content-sha256")}
            raw = response.read(64_001)
            if len(raw) > 64_000:
                raise KnowledgeUnavailable("Procedure response exceeds the knowledge byte budget")
            return values, raw
        except (OSError, http.client.HTTPException, AzureError, SourceUnavailable) as error:
            raise KnowledgeUnavailable("Private procedure storage unavailable; publication outcome is not assumed") from error
        finally:
            connection.close()

    @staticmethod
    def _path(entry):
        document = entry["document"]
        return f"/approved-knowledge/{UTILITY}/{document['documentId']}/{document['version']}.json"

    def _confirm(self, entry, edition):
        if not isinstance(edition, str) or not VERSION_ID.fullmatch(edition):
            raise KnowledgeUnavailable("Version-enabled Blob storage and an exact version receipt are required")
        headers, raw = self._request("GET", self._path(entry) + "?versionid=" + quote(edition, safe=""))
        if (headers["x-ms-version-id"] != edition
                or headers["x-ms-meta-operation-id"] != entry["publication"]["operationId"]
                or headers["x-ms-meta-content-sha256"] != entry["contentSha256"]
                or raw != content_bytes(entry["document"])):
            raise KnowledgeUnavailable("Published procedure, operation metadata or immutable version differs")
        pin = {"documentId": entry["document"]["documentId"], "version": entry["document"]["version"],
               "blobVersion": edition, "contentSha256": entry["contentSha256"],
               "reviewer": entry["review"]["reviewer"], "approvalReference": approval_reference(entry)}
        PrivateMonitoringKnowledge(self.endpoint, self.credential, {UTILITY: [pin]})
        return pin

    def publish(self, entry):
        headers, _ = self._request("PUT", self._path(entry), payload=content_bytes(entry["document"]),
            metadata={"x-ms-meta-operation-id": entry["publication"]["operationId"],
                      "x-ms-meta-content-sha256": entry["contentSha256"]})
        return self._confirm(entry, headers["x-ms-version-id"])

    def reconcile(self, entry):
        headers, _ = self._request("HEAD", self._path(entry))
        if (headers["x-ms-meta-operation-id"] != entry["publication"]["operationId"]
                or headers["x-ms-meta-content-sha256"] != entry["contentSha256"]):
            raise KnowledgeUnavailable("Existing Blob does not belong to this publication attempt; no adoption")
        return self._confirm(entry, headers["x-ms-version-id"])

    def read(self, pin):
        source = PrivateMonitoringKnowledge(self.endpoint, self.credential, {UTILITY: [pin]})
        return source.read(UTILITY, pin["documentId"], pin["version"])


class ProcedureLibrary:
    def __init__(self, container, blobs, *, legacy=None, clock=None):
        if container.document_id != "procedure-library":
            raise ValueError("Procedure library requires its isolated workflow document")
        self.container, self.blobs, self.legacy = container, blobs, legacy
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def _checked(self, document):
        try:
            if not isinstance(document, dict):
                raise ValueError("Procedure library must be an object")
            value = {key: deepcopy(item) for key, item in document.items() if key not in METADATA}
            fields(value, "id schemaVersion utilityId revision documents")
            if value["id"] != "procedure-library" or value["schemaVersion"] != "1" or value["utilityId"] != UTILITY:
                raise ValueError("Procedure library identity differs")
            integer(value["revision"], 0, 2_147_483_647)
            if not isinstance(value["documents"], dict) or len(value["documents"]) > 32:
                raise WorkflowCapacity("Procedure document capacity reached; nothing was evicted")
            for name, editions in value["documents"].items():
                identifier(name)
                if not isinstance(editions, dict) or not 1 <= len(editions) <= 8:
                    raise WorkflowCapacity("Procedure version capacity reached; nothing was evicted")
                for edition, entry in editions.items():
                    version(edition)
                    fields(entry, "document sourceSha256 sourceFormat contentSha256 author uploadedAt review publication")
                    document = entry["document"]
                    raw = content_bytes(document)
                    if (document["documentId"] != name or document["version"] != edition
                            or entry["contentSha256"] != digest(raw)
                            or entry["sourceFormat"] not in ("text", "markdown")
                            or not isinstance(entry["sourceSha256"], str)
                            or not re.fullmatch(r"[a-f0-9]{64}", entry["sourceSha256"])):
                        raise ValueError("Procedure identity or content hash differs")
                    canonical_guid(entry["author"])
                    utc(entry["uploadedAt"])
                    review, publication = entry["review"], entry["publication"]
                    if review is not None:
                        fields(review, "reviewer at decision note" + (
                            " approvalMode" if "approvalMode" in review else ""))
                        canonical_guid(review["reviewer"])
                        utc(review["at"])
                        text(review["note"], 1000)
                        self_review = review["reviewer"] == entry["author"]
                        if (review["decision"] not in ("approve", "reject")
                                or self_review and review.get("approvalMode") != SELF_APPROVAL
                                or not self_review and "approvalMode" in review):
                            raise ValueError("Self-review requires its explicit role-authorized audit marker")
                    if publication is not None:
                        fields(publication, "status operationId publisher startedAt completedAt pin error reconciledBy reconciledAt")
                        canonical_guid(publication["operationId"])
                        canonical_guid(publication["publisher"])
                        utc(publication["startedAt"])
                        if (review is None or review["decision"] != "approve"
                                or publication["status"] not in ("publishing", "unknown", "published")):
                            raise ValueError("Only approved procedures may enter publication")
                        if publication["error"] is not None:
                            text(publication["error"], 128)
                        if publication["reconciledBy"] is not None:
                            canonical_guid(publication["reconciledBy"])
                            utc(publication["reconciledAt"])
                            if publication["status"] != "published":
                                raise ValueError("Only confirmed publication can have a reconciliation receipt")
                        elif publication["reconciledAt"] is not None:
                            raise ValueError("Reconciliation time requires its authenticated actor")
                        if publication["status"] == "published":
                            pin = publication["pin"]
                            PrivateMonitoringKnowledge(self.blobs.endpoint, None, {UTILITY: [pin]})
                            utc(publication["completedAt"])
                            if any(pin[key] != expected for key, expected in {
                                    "documentId": name, "version": edition, "contentSha256": entry["contentSha256"],
                                    "reviewer": review["reviewer"], "approvalReference": approval_reference(entry)}.items()):
                                raise ValueError("Published procedure pin differs from its human approval")
                        elif publication["pin"] is not None or publication["completedAt"] is not None:
                            raise ValueError("Unconfirmed publication cannot have an approved pin")
        except (ValueError, KeyError, TypeError) as error:
            raise WorkflowUnavailable("Stored procedure library is invalid; no approval substituted") from error
        if len(encoded(value).encode()) > MAX_BYTES:
            raise WorkflowCapacity("Procedure history byte capacity reached; nothing was evicted")
        return value

    def _load(self):
        try:
            document = self.container.operation("GET", UTILITY)
        except KeyError:
            return {"id": "procedure-library", "schemaVersion": "1", "utilityId": UTILITY,
                    "revision": 0, "documents": {}}, None
        if not isinstance(document, dict) or not isinstance(document.get("_etag"), str) or not document["_etag"]:
            raise WorkflowUnavailable("Procedure library requires a server ETag")
        return self._checked(document), document["_etag"]

    def snapshot(self):
        return self._load()[0]

    def _mutate(self, expected, callback):
        for _ in range(CAS_ATTEMPTS):
            current, etag = self._load()
            if expected is not None and current["revision"] != expected:
                raise ConfigurationConflict("Procedure library changed; reload before writing")
            changed = deepcopy(current)
            callback(changed)
            changed["revision"] += 1
            self._checked(changed)
            try:
                saved = self.container.operation("PUT" if etag else "POST", UTILITY, changed, etag)
            except WorkflowConflict:
                continue
            if self._checked(saved) != changed:
                raise WorkflowUnavailable("Procedure write receipt differs; reload before another action")
            return changed
        raise WorkflowConflict("Procedure CAS budget exhausted; reload before another action")

    @staticmethod
    def _entry(state, document_id, edition):
        identifier(document_id)
        version(edition)
        try:
            return state["documents"][document_id][edition]
        except KeyError as error:
            raise KnowledgeNotApproved("The exact procedure edition is not registered") from error

    def upload(self, actor, expected, document_id, edition, source, kind):
        canonical_guid(actor)
        integer(expected, 0, 2_147_483_647)
        if kind not in ("text", "markdown") or not isinstance(source, bytes) or not 0 < len(source) <= 32_768:
            raise ValueError("One UTF-8 text or Markdown source up to 32 KiB is required")
        content = document_text(source, kind)
        document = {"schemaVersion": "1", "utilityId": UTILITY, "documentId": document_id,
                    "version": edition, "content": content}
        raw = content_bytes(document)
        if self.legacy and (UTILITY, document_id, edition) in self.legacy.grants:
            raise ConfigurationConflict("This edition is externally pinned; it cannot be replaced by an upload")
        def save(state):
            editions = state["documents"].setdefault(document_id, {})
            if edition in editions:
                raise ConfigurationConflict("Procedure editions are immutable; upload a new version")
            editions[edition] = {"document": document, "sourceSha256": digest(source), "sourceFormat": kind,
                "contentSha256": digest(raw), "author": actor, "uploadedAt": self.clock().isoformat(),
                "review": None, "publication": None}
        return self._mutate(expected, save)

    def review(self, actor, expected, document_id, edition, sha256, decision, note, content_reviewed,
               *, allow_self_approval=False):
        canonical_guid(actor)
        integer(expected, 0, 2_147_483_647)
        if not isinstance(sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", sha256):
            raise ValueError("An exact SHA-256 content hash is required")
        text(note, 1000)
        if decision not in ("approve", "reject") or type(content_reviewed) is not bool:
            raise ValueError("An explicit decision and complete-content attestation are required")
        if type(allow_self_approval) is not bool:
            raise ValueError("Explicit server-side self-review authorization required")
        def save(state):
            entry = self._entry(state, document_id, edition)
            if entry["contentSha256"] != sha256 or entry["review"] is not None:
                raise ConfigurationConflict("Procedure content or decision changed; reload")
            if actor == entry["author"] and not allow_self_approval:
                raise ConfigurationDenied("Self-review requires an explicitly assigned approver")
            if decision == "approve" and not content_reviewed:
                raise ConfigurationDenied("Verify the complete saved procedure before approval")
            entry["review"] = {"reviewer": actor, "at": self.clock().isoformat(), "decision": decision, "note": note,
                              **({"approvalMode": SELF_APPROVAL} if actor == entry["author"] else {})}
        return self._mutate(expected, save)

    def publish(self, actor, expected, document_id, edition, sha256, *, reconcile=False):
        canonical_guid(actor)
        integer(expected, 0, 2_147_483_647)
        if not isinstance(sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", sha256):
            raise ValueError("An exact SHA-256 content hash is required")
        if type(reconcile) is not bool:
            raise ValueError("Explicit publication or reconciliation required")
        def reserve(state):
            entry = self._entry(state, document_id, edition)
            if entry["contentSha256"] != sha256:
                raise ConfigurationConflict("Procedure content changed; reload")
            if not entry["review"] or entry["review"]["decision"] != "approve":
                raise ConfigurationDenied("Authorized human approval is required before publication")
            if reconcile:
                if not entry["publication"] or entry["publication"]["status"] not in ("publishing", "unknown"):
                    raise ConfigurationConflict("Only an existing unconfirmed attempt can be reconciled")
            elif entry["publication"] is not None:
                raise ConfigurationConflict("Publication was already attempted; inspect or reconcile without resubmitting")
            else:
                entry["publication"] = {"status": "publishing", "operationId": str(uuid.uuid4()),
                    "publisher": actor, "startedAt": self.clock().isoformat(), "completedAt": None,
                    "pin": None, "error": None, "reconciledBy": None, "reconciledAt": None}
        state = self._mutate(expected, reserve)
        entry = self._entry(state, document_id, edition)
        operation = entry["publication"]["operationId"]
        try:
            pin = self.blobs.reconcile(entry) if reconcile else self.blobs.publish(entry)
        except KnowledgeUnavailable as error:
            def hold(state):
                current = self._entry(state, document_id, edition)["publication"]
                if current["operationId"] != operation or current["status"] == "published":
                    raise ConfigurationConflict("Publication changed during storage I/O; reload")
                current.update(status="unknown", error=type(error).__name__)
            self._mutate(None, hold)
            raise
        def finish(state):
            current = self._entry(state, document_id, edition)["publication"]
            if current["operationId"] != operation or current["status"] == "published":
                raise ConfigurationConflict("Publication changed during confirmation; reload")
            current.update(status="published", completedAt=self.clock().isoformat(), pin=pin)
            if reconcile:
                current.update(reconciledBy=actor, reconciledAt=self.clock().isoformat())
        return self._mutate(None, finish)

    def read(self, utility, document_id, edition):
        if utility != UTILITY:
            raise KnowledgeNotApproved("Procedure is outside the configured utility")
        if self.legacy and (utility, document_id, edition) in self.legacy.grants:
            return self.legacy.read(utility, document_id, edition)
        try:
            entry = self._entry(self.snapshot(), document_id, edition)
        except (WorkflowUnavailable, WorkflowCapacity, WorkflowConflict) as error:
            raise KnowledgeUnavailable("Procedure library read unavailable; no approval substituted") from error
        publication = entry["publication"]
        if not publication or publication["status"] != "published":
            raise KnowledgeNotApproved("Procedure edition is not confirmed published")
        return self.blobs.read(publication["pin"])
