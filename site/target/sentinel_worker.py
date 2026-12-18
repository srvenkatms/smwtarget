"""Private, managed-identity Sentinel intake. Never authorizes an OT action or AI call."""
import base64
import binascii
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import hashlib
import http.client
import json
import logging
import os
from pathlib import Path
import re
import signal
import ssl
import threading
from urllib.parse import quote, urlsplit
from xml.etree.ElementTree import ParseError

from azure.core.exceptions import AzureError
from azure.identity import ManagedIdentityCredential
from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException

from .case_handoff import canonical_guid, unique_fields
from .cyber_incident import (
    SentinelIncidentSource, SentinelIncidentUnavailable, SENTINEL_RESOURCE_ID, TENANT,
)
from .evidence import UTILITY, invalid_constant, utc
from .evidence_query import PrivateConnection, SourceUnavailable
from .utility_config import configuration_digest, encoded, integer

LOG = logging.getLogger(__name__)
CONTAINER = "sentinel-iq"
QUEUE = "sentinel-dispatch"
MONITORING_QUEUE = "sentinel-monitoring"
MAX_BYTES = 1_200_000


class IntakeUnavailable(RuntimeError):
    pass


class Deferred(IntakeUnavailable):
    """Keep the queue message until the fixed after-window and ingestion allowance elapse."""


def decode_message(value):
    if not isinstance(value, str) or len(value) > 16000:
        raise ValueError("Bounded base64 work message required")
    try:
        body = json.loads(base64.b64decode(value, validate=True), parse_constant=invalid_constant,
                          object_pairs_hook=unique_fields)
    except (binascii.Error, UnicodeError) as error:
        raise ValueError("Invalid work message encoding") from error
    if (not isinstance(body, dict)
            or set(body) != {"schemaVersion", "utilityId", "incidentResourceId", "playbookRunId"}
            or body["schemaVersion"] != "1" or body["utilityId"] != UTILITY):
        raise ValueError("Exact Sentinel dispatch contract required")
    identifier = body["incidentResourceId"]
    prefix = SENTINEL_RESOURCE_ID + "/incidents/"
    if not isinstance(identifier, str) or not identifier.startswith(prefix):
        raise ValueError("Incident must belong to the exact Target Sentinel workspace")
    canonical_guid(identifier[len(prefix):])
    if (not isinstance(body["playbookRunId"], str)
            or not re.fullmatch(r"[a-zA-Z0-9-]{1,128}", body["playbookRunId"])):
        raise ValueError("Bounded native playbook run identifier required")
    return body


class FullSentinelSource:
    def __init__(self, credential, *, clock=None):
        self.credential = credential
        self.metadata = SentinelIncidentSource(credential, clock=clock)

    def _request(self, case_id, family):
        if family not in ("alerts", "entities"):
            raise ValueError("Only exact incident alerts and entities may be requested")
        connection = http.client.HTTPSConnection("management.azure.com", timeout=20,
                                                 context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://management.azure.com/.default", tenant_id=TENANT).token
            connection.request("POST", SENTINEL_RESOURCE_ID + f"/incidents/{case_id}/{family}?api-version=2024-03-01",
                               body=b"{}", headers={"Authorization": "Bearer " + token,
                                                     "Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(400_001)
            if response.status != 200 or len(raw) > 400_000:
                raise IntakeUnavailable("Native incident enrichment failed or exceeds capacity")
            return json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        finally:
            connection.close()

    def read(self, case_id):
        canonical_guid(case_id)
        incident = self.metadata.read(case_id)
        if not isinstance(incident.get("sourceVersion"), str) or not incident["sourceVersion"]:
            raise ValueError("A versioned authoritative Sentinel incident is required")
        alerts, entities = self._request(case_id, "alerts"), self._request(case_id, "entities")
        if (not isinstance(alerts, dict) or set(alerts) != {"value"}
                or not isinstance(entities, dict) or set(entities) - {"entities", "metaData"}
                or not isinstance(alerts["value"], list) or not 1 <= len(alerts["value"]) <= 64
                or not isinstance(entities.get("entities"), list) or len(entities["entities"]) > 256):
            raise ValueError("Complete bounded native alerts/entities required; no truncated fallback")
        starts, ends = [], []
        for collection in (alerts["value"], entities["entities"]):
            seen = set()
            for item in collection:
                if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                        or not item["id"].lower().startswith((SENTINEL_RESOURCE_ID + "/entities/").lower())
                        or item.get("type", "").lower() != "microsoft.securityinsights/entities"
                        or item["id"].lower() in seen):
                    raise ValueError("Unique native workspace entity references required")
                seen.add(item["id"].lower())
        for alert in alerts["value"]:
            properties = alert["properties"]
            if alert.get("kind") != "SecurityAlert":
                raise ValueError("An authoritative SecurityAlert is required")
            canonical_guid(properties["systemAlertId"])
            first, last = utc(properties["startTimeUtc"]), utc(properties["endTimeUtc"])
            if first > last:
                raise ValueError("Native alert activity is reversed")
            starts.append(first)
            ends.append(last)
        first, last = min(starts), max(ends)
        if last - first > timedelta(minutes=50):
            raise ValueError("Incident exceeds the bounded plant join; operator selection required")
        if self.metadata.read(case_id) != incident:
            raise IntakeUnavailable("Incident changed during enrichment; no mixed-version packet saved")
        return {
            "incident": incident, "alerts": alerts["value"], "entities": entities["entities"],
            "activityStart": first.isoformat(), "activityEnd": last.isoformat(),
            "limitations": ["Native detection is not confirmed compromise, root cause or proof of plant impact.",
                            "An empty entity list means no native entities were returned, not complete investigation."],
        }


class PrivateStorage:
    """Fixed queue and Blob paths, address-pinned private TLS, no SDK retry or public fallback."""

    def __init__(self, account, credential, *, queue=QUEUE):
        if not isinstance(account, str) or not re.fullmatch(r"sttgt[a-z0-9]{3,19}", account):
            raise ValueError("Owned Target storage account required")
        if queue not in (QUEUE, MONITORING_QUEUE):
            raise ValueError("Dedicated Sentinel transport queue required")
        self.account, self.credential = account, credential
        self.queue = queue

    def request(self, service, method, path, *, value=None, headers=None):
        sending = service == "queue" and method == "POST"
        if (service not in ("blob", "queue") or method not in ("GET", "PUT", "DELETE", "POST")
                or service == "blob" and method == "POST"
                or (sending and path != f"/{MONITORING_QUEUE}/messages?messagettl=-1")
                or not sending and not path.startswith("/" + (CONTAINER if service == "blob" else self.queue) + "/")):
            raise ValueError("Only the dedicated private Sentinel transport is admitted")
        payload = value if isinstance(value, bytes) else encoded(value).encode() if value is not None else None
        if payload is not None and len(payload) > MAX_BYTES:
            raise ValueError("IQ packet exceeds capacity; no truncation")
        connection = PrivateConnection(f"{self.account}.{service}.core.windows.net", timeout=20,
                                       context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://storage.azure.com/.default").token
            connection.request(method, path, body=payload, headers={
                "Authorization": "Bearer " + token, "x-ms-version": "2023-11-03",
                "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
                **({"Content-Type": "application/xml"} if sending else
                   {"Content-Type": "application/json", "x-ms-blob-type": "BlockBlob"} if payload else {}),
                **(headers or {}),
            })
            response = connection.getresponse()
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise IntakeUnavailable("Storage response exceeds capacity")
            return response.status, raw
        finally:
            connection.close()

    def create(self, name, value):
        if not re.fullmatch(r"[a-zA-Z0-9/-]{1,200}\.json", name):
            raise ValueError("Server-owned bounded Blob name required")
        path = f"/{CONTAINER}/{name}"
        status, _ = self.request("blob", "PUT", path, value=value, headers={"If-None-Match": "*"})
        if status == 201:
            return value
        if status not in (409, 412):
            raise IntakeUnavailable(f"Immutable IQ write returned HTTP {status}; verify before retry")
        status, raw = self.request("blob", "GET", path)
        if status != 200:
            raise IntakeUnavailable("Existing immutable IQ packet cannot be verified")
        return json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)

    def receive(self):
        status, raw = self.request("queue", "GET", f"/{self.queue}/messages?numofmessages=1&visibilitytimeout=180")
        if status != 200:
            raise IntakeUnavailable(f"Private dispatch receive returned HTTP {status}")
        root = fromstring(raw)
        if root.tag != "QueueMessagesList" or len(root) > 1:
            raise ValueError("One bounded queue message required")
        if not len(root):
            return None
        item = root[0]
        result = {key: item.findtext(key) for key in ("MessageId", "PopReceipt", "MessageText", "DequeueCount")}
        canonical_guid(result["MessageId"])
        if not result["PopReceipt"] or len(result["PopReceipt"]) > 1024:
            raise ValueError("Bounded opaque queue receipt required")
        count = result["DequeueCount"]
        if not isinstance(count, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", count):
            raise ValueError("Native dequeue count required")
        return result

    def acknowledge(self, message):
        path = (f"/{self.queue}/messages/{canonical_guid(message['MessageId'])}"
                "?popreceipt=" + quote(message["PopReceipt"], safe=""))
        status, _ = self.request("queue", "DELETE", path)
        if status != 204:
            raise IntakeUnavailable("Queue acknowledgement failed; saved IQ packet remains authoritative")

    def send_monitoring(self, reference):
        from .sentinel_monitoring import checked_reference

        checked_reference(reference)
        raw = base64.b64encode(encoded(reference).encode()).decode("ascii")
        status, response = self.request(
            "queue", "POST", f"/{MONITORING_QUEUE}/messages?messagettl=-1",
            value=f"<QueueMessage><MessageText>{raw}</MessageText></QueueMessage>".encode())
        if status != 201:
            raise IntakeUnavailable(f"Monitoring handoff returned HTTP {status}; intake acknowledgement held")
        root = fromstring(response)
        messages = root.findall("QueueMessage")
        if root.tag != "QueueMessagesList" or len(messages) != 1:
            raise IntakeUnavailable("Monitoring queue outcome uncertain; duplicate-safe redelivery required")
        return canonical_guid(messages[0].findtext("MessageId"))

    def failed_attempts(self, message):
        identifier = canonical_guid(message["MessageId"])
        count = message["DequeueCount"]
        if not isinstance(count, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", count):
            raise ValueError("Native dequeue count required")
        prefix = f"failures/{identifier}/"
        self.create(prefix + count + ".json", {"messageId": identifier, "failedReceive": count})
        status, raw = self.request(
            "blob", "GET", f"/{CONTAINER}/?restype=container&comp=list&maxresults=100&prefix={prefix}")
        if status != 200:
            raise IntakeUnavailable("Failed intake attempts cannot be verified; quarantine held")
        root = fromstring(raw)
        if root.tag != "EnumerationResults" or root.findtext("NextMarker"):
            raise IntakeUnavailable("Complete bounded failure history required")
        blobs = root.find("Blobs")
        names = [item.findtext("Name") for item in blobs] if blobs is not None else []
        if (not names or len(set(names)) != len(names)
                or any(not isinstance(name, str) or not re.fullmatch(
                    re.escape(prefix) + r"[1-9][0-9]{0,8}\.json", name) for name in names)):
            raise ValueError("Native message-specific failure records required")
        return len(names)


class PrivateCaseIndex:
    def __init__(self, endpoint, credential):
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"cosmos-target-[a-z0-9]{3,31}\.documents\.azure\.com", parsed.hostname)
                or parsed.port not in (None, 443) or parsed.path not in ("", "/")
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("Owned private IQ Cosmos endpoint required")
        self.host, self.credential = parsed.hostname, credential

    def save(self, case_id, key, receipt):
        canonical_guid(case_id)
        if not re.fullmatch(r"[a-f0-9]{64}", key):
            raise ValueError("Exact packet key required")
        value = {**receipt, "id": f"sentinel-{case_id}-{key}", "recordType": "sentinel-iq-evidence"}
        path = "/dbs/target/colls/cases/docs"
        for method in ("POST", "GET"):
            connection = PrivateConnection(self.host, timeout=20, context=ssl.create_default_context())
            try:
                connection.connect()
                token = self.credential.get_token("https://cosmos.azure.com/.default").token
                headers = {
                    "Authorization": quote(f"type=aad&ver=1.0&sig={token}", safe=""),
                    "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
                    "x-ms-version": "2020-07-15", "Content-Type": "application/json",
                    "x-ms-documentdb-partitionkey": encoded([UTILITY]),
                }
                connection.request(method, path if method == "POST" else path + "/" + value["id"],
                                   body=encoded(value).encode() if method == "POST" else None, headers=headers)
                response = connection.getresponse()
                raw = response.read(32001)
                if method == "POST" and response.status == 409:
                    continue
                if response.status != (201 if method == "POST" else 200) or len(raw) > 32000:
                    raise IntakeUnavailable("IQ case index was not verified; queue acknowledgement held")
                actual = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
                if any(actual.get(field) != item for field, item in value.items()):
                    raise ValueError("Existing IQ case index differs; no overwrite")
                return
            finally:
                connection.close()


class SentinelWorker:
    def __init__(self, storage, native, iq, index, configuration, *, clock=None):
        if (set(configuration) != {"configurationVersion", "configurationSha256", "settleSeconds"}
                or not re.fullmatch(r"[a-f0-9]{64}", configuration["configurationSha256"])):
            raise ValueError("Exact reviewed policy version/hash and settlement allowance required")
        integer(configuration["configurationVersion"], 1, 2_147_483_647)
        integer(configuration["settleSeconds"], 0, 900)
        self.storage, self.native, self.iq, self.configuration = storage, native, iq, configuration
        self.index = index
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def process(self, message):
        request = decode_message(message["MessageText"])
        case_id = request["incidentResourceId"].rsplit("/", 1)[-1]
        native = self.native.read(case_id)
        start = utc(native["activityStart"]) - timedelta(minutes=10)
        end = utc(native["activityEnd"]) + timedelta(minutes=5)
        if self.clock() < end + timedelta(seconds=self.configuration["settleSeconds"]):
            raise Deferred("Waiting for after-window data and ingestion; no early complete-context claim")
        binding = self.iq.context.read_binding(UTILITY, self.configuration["configurationVersion"])
        policy = binding["configuration"]
        if policy["contentSha256"] != self.configuration["configurationSha256"]:
            raise ValueError("Published policy differs from the explicitly pinned intake configuration")
        assets = [asset["id"] for asset in policy["configuration"]["assets"]]
        iq = self.iq.read(UTILITY, self.configuration["configurationVersion"], assets,
                          ["process", "audit", "health"], start.isoformat(), end.isoformat())
        if iq["sourceErrors"] or iq["context"]["approvalVerified"] is not True:
            raise IntakeUnavailable("Plant/IQ sources are incomplete; no completed intake receipt")
        key = configuration_digest([case_id, native["incident"]["sourceVersion"],
                                    self.configuration, start.isoformat(), end.isoformat()])
        packet = {
            "schemaVersion": "1", "utilityId": UTILITY, "caseId": case_id, "source": "sentinel-automation",
            "dispatch": request, "retrievedAt": self.clock().isoformat(),
            "nativeFindings": native, "utilityIQ": iq,
            "status": "awaiting-native-review",
            "limitations": ["This packet is evidence and reviewed context, not an AI assessment or reviewed cyber report.",
                            "No model was invoked, no final impact notice sent and no equipment action taken."],
        }
        name = f"packets/{case_id}/{key}.json"
        saved = self.storage.create(name, packet)
        if (saved.get("caseId") != case_id or saved.get("utilityId") != UTILITY
                or saved.get("nativeFindings", {}).get("incident") != native["incident"]
                or saved.get("utilityIQ", {}).get("request") != iq["request"]):
            raise ValueError("Existing immutable packet differs from the native incident/IQ selection")
        receipt = {
            "schemaVersion": "1", "utilityId": UTILITY, "caseId": case_id,
            "status": "iq-evidence-saved", "packetBlob": f"{CONTAINER}/{name}",
            "packetSha256": hashlib.sha256(encoded(saved).encode()).hexdigest(),
            "nativeAlertCount": len(native["alerts"]), "nativeEntityCount": len(native["entities"]),
            "source": "sentinel-automation", "playbookRunId": saved["dispatch"]["playbookRunId"],
            "requiresHumanReview": True, "modelInvoked": False,
        }
        actual = self.storage.create(f"receipts/{case_id}/{key}.json", receipt)
        if actual != receipt:
            raise ValueError("Saved intake receipt differs; queue acknowledgement held")
        self.index.save(case_id, key, receipt)
        from .sentinel_monitoring import packet_reference

        reference = packet_reference(saved, receipt, self.configuration)
        outbox = self.storage.create(f"monitoring-outbox/{case_id}/{key}.json", reference)
        if outbox != reference:
            raise ValueError("Monitoring outbox differs; intake acknowledgement held")
        self.storage.send_monitoring(reference)
        self.storage.acknowledge(message)
        return receipt

    def tick(self):
        message = self.storage.receive()
        if message is None:
            return None
        try:
            return self.process(message)
        except Deferred:
            LOG.info("Sentinel intake deferred until after-window/ingestion allowance")
            return None
        except (RuntimeError, AzureError, OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            LOG.exception("Sentinel intake failed; no substituted findings or successful acknowledgement")
            if self.storage.failed_attempts(message) >= 5:
                self.storage.create(f"quarantine/{message['MessageId']}.json", {
                    "status": "held-for-operator", "message": message,
                    "failedAt": self.clock().isoformat(),
                    "reason": "intake-failed-no-complete-context-claim",
                })
                self.storage.acknowledge(message)
            raise


def publish_runtime_binding(storage, context, configuration):
    joined = context.read_binding(UTILITY, configuration["configurationVersion"])
    published = joined["configuration"]
    if (joined["context"]["approvalVerified"] is not True
            or published["version"] != configuration["configurationVersion"]
            or published["contentSha256"] != configuration["configurationSha256"]
            or configuration_digest(published["configuration"]) != published["contentSha256"]):
        raise ValueError("The live published/reviewed configuration must match the pinned Sentinel worker")
    source = hashlib.sha256(Path(__file__).read_text(encoding="utf-8").encode()).hexdigest()
    value = {
        "schemaVersion": "1", "utilityId": UTILITY, "configurationVersion": published["version"],
        "configurationSha256": published["contentSha256"], "policy": published["configuration"],
        "workerSourceSha256": source, "contextApprovalVerified": True,
    }
    if storage.create(f"runtime/{published['contentSha256']}-{source}.json", value) != value:
        raise ValueError("Retained runtime binding differs; no silent replacement or startup")
    return value


def from_environment():
    from .configuration_cosmos import CosmosConfigurationStore, PrivateConfigurationContainer
    from .evidence_query import MonitorEvidence
    from .iq import CosmosContext
    from .iq_read import UnifiedIQReader
    from .iq_transport import PrivateContextContainer
    from .monitoring_context import MonitoringContext
    from .monitoring_knowledge import PrivateMonitoringKnowledge
    from .monitoring_state import PrivateWorkflowContainer
    from .procedure_library import PrivateProcedureBlobs, ProcedureLibrary

    settings = json.loads(os.environ["SENTINEL_WORKER_SETTINGS"], parse_constant=invalid_constant,
                          object_pairs_hook=unique_fields)
    if set(settings) != {"storageAccount", "cosmosEndpoint", "workspaceId", "reviews", "knowledge", "worker"}:
        raise ValueError("Exact on-demand Sentinel worker bindings required")
    credential = ManagedIdentityCredential(client_id=os.environ["AZURE_CLIENT_ID"])
    storage = PrivateStorage(settings["storageAccount"], credential)
    evidence = MonitorEvidence(settings["workspaceId"], credential)
    configurations = CosmosConfigurationStore(
        PrivateConfigurationContainer(settings["cosmosEndpoint"], credential, publication_enabled=True),
        [UTILITY], publication_enabled=True, monitoring_supported=True)
    contexts = CosmosContext(PrivateContextContainer(settings["cosmosEndpoint"], "1.0.0", credential))
    legacy = settings["knowledge"]
    knowledge = ProcedureLibrary(
        PrivateWorkflowContainer(settings["cosmosEndpoint"], credential, document_id="procedure-library"),
        PrivateProcedureBlobs(f"https://{storage.account}.blob.core.windows.net", credential),
        legacy=PrivateMonitoringKnowledge(legacy["endpoint"], credential, legacy["grants"]) if legacy else None)
    context = MonitoringContext(UTILITY, settings["workspaceId"], configurations, contexts, evidence,
                                reviews=settings["reviews"], knowledge=knowledge)
    publish_runtime_binding(storage, context, settings["worker"])
    return SentinelWorker(storage, FullSentinelSource(credential), UnifiedIQReader(context, evidence),
                          PrivateCaseIndex(settings["cosmosEndpoint"], credential), settings["worker"])


def run():
    logging.basicConfig(level=logging.INFO)
    worker = from_environment()
    stopped = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopped.set())
    while not stopped.is_set():
        try:
            worker.tick()
        except (RuntimeError, AzureError, OSError, http.client.HTTPException, ValueError, KeyError,
                TypeError, DefusedXmlException, ParseError):
            LOG.exception("Private Sentinel worker iteration failed; retained work is not reported successful")
        stopped.wait(15)


if __name__ == "__main__":
    run()
