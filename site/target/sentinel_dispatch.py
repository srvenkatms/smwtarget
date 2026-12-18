"""Keyless private delivery job; no IQ write, AI invocation or equipment authority."""
import base64
from datetime import datetime, timezone
from email.utils import format_datetime
import http.client
import json
import logging
import os
import re
import ssl

from azure.core.exceptions import AzureError
from azure.identity import ManagedIdentityCredential
from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException
from xml.etree.ElementTree import ParseError

from .case_handoff import canonical_guid, unique_fields
from .cyber_incident import SentinelIncidentSource
from .evidence import UTILITY, invalid_constant
from .evidence_query import PrivateConnection
from .monitoring_email import AcsEmailSender, RECIPIENT
from .sentinel_worker import decode_message, IntakeUnavailable
from .utility_config import encoded

LOG = logging.getLogger(__name__)


class DeliveryStorage:
    def __init__(self, account, credential):
        if not isinstance(account, str) or not re.fullmatch(r"sttgt[a-z0-9]{3,19}", account):
            raise ValueError("Owned Target delivery storage required")
        self.account, self.credential = account, credential

    def request(self, service, path, body, content_type, *, immutable=False):
        if ((service == "queue" and path != "/sentinel-dispatch/messages?messagettl=-1")
                or (service == "blob" and not re.fullmatch(
                    r"/sentinel-notifications/[a-f0-9-]{36}/(reservation|submission|dispatch)\.json", path))
                or service not in ("blob", "queue") or len(body) > 16000):
            raise ValueError("Only bounded private notification and queue delivery is allowed")
        connection = PrivateConnection(f"{self.account}.{service}.core.windows.net", timeout=20,
                                       context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://storage.azure.com/.default").token
            connection.request("POST" if service == "queue" else "PUT", path, body=body, headers={
                "Authorization": "Bearer " + token, "x-ms-version": "2023-11-03",
                "x-ms-date": format_datetime(datetime.now(timezone.utc), usegmt=True),
                "Content-Type": content_type,
                **({"x-ms-blob-type": "BlockBlob", "If-None-Match": "*"} if immutable else {}),
            })
            response = connection.getresponse()
            raw = response.read(16001)
            if len(raw) > 16000:
                raise IntakeUnavailable("Delivery response exceeded its bound; inspect before retry")
            return response.status, raw
        finally:
            connection.close()

    def create(self, case_id, name, value):
        canonical_guid(case_id)
        code, _ = self.request("blob", f"/sentinel-notifications/{case_id}/{name}.json",
                               encoded(value).encode(), "application/json", immutable=True)
        if code != 201:
            raise IntakeUnavailable(
                f"Notification/dispatch record returned HTTP {code}; no automatic replacement or resend")

    def send(self, message):
        raw = base64.b64encode(encoded(message).encode()).decode("ascii")
        code, response = self.request(
            "queue", "/sentinel-dispatch/messages?messagettl=-1",
            f"<QueueMessage><MessageText>{raw}</MessageText></QueueMessage>".encode(), "application/xml")
        if code != 201:
            raise IntakeUnavailable(f"Queue delivery returned HTTP {code}; inspect before retry")
        root = fromstring(response)
        messages = root.findall("QueueMessage")
        if root.tag != "QueueMessagesList" or len(messages) != 1:
            raise IntakeUnavailable("Queue accepted delivery but its message identity could not be verified")
        identifier = canonical_guid(messages[0].findtext("MessageId"))
        return {"status": "queue-accepted", "messageId": identifier}


class SentinelDispatcher:
    def __init__(self, storage, source, sender, *, execution_name, clock=None):
        if not isinstance(execution_name, str) or not re.fullmatch(
                r"job-swutgt-sentinel-dispatch-[a-z0-9-]{1,34}", execution_name):
            raise ValueError("Native execution identity of the private delivery job required")
        self.storage, self.source, self.sender = storage, source, sender
        self.execution_name = execution_name
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def dispatch(self, raw):
        message = decode_message(raw)
        case_id = canonical_guid(message["incidentResourceId"].rsplit("/", 1)[-1])
        incident = self.source.read(case_id)
        if (incident["resourceId"] != message["incidentResourceId"]
                or not isinstance(incident["sourceVersion"], str) or not incident["sourceVersion"]):
            raise ValueError("Authoritative native incident differs from the dispatch")
        failures = []
        # A failed notification must not prevent independent private IQ collection.
        for name, action in (
                ("queue", lambda: self.queue(case_id, message)),
                ("notification", lambda: self.notify(case_id, message, incident))):
            try:
                action()
            except (IntakeUnavailable, AzureError, OSError, http.client.HTTPException, ValueError,
                    KeyError, TypeError, DefusedXmlException, ParseError):
                LOG.exception("Sentinel %s delivery failed or is uncertain; no automatic retry", name)
                failures.append(name)
        if failures:
            raise IntakeUnavailable("Delivery requires inspection: " + ", ".join(failures))
        return {"status": "delivered", "incidentResourceId": message["incidentResourceId"],
                "playbookRunId": message["playbookRunId"], "recipientReceiptVerified": False}

    def queue(self, case_id, message):
        receipt = self.storage.send(message)
        self.storage.create(case_id, "dispatch", {
            **receipt, "incidentResourceId": message["incidentResourceId"],
            "playbookRunId": message["playbookRunId"], "acceptedAt": self.clock().isoformat(),
            "dispatchExecutionName": self.execution_name,
        })

    def notify(self, case_id, message, incident):
        self.storage.create(case_id, "reservation", {
            "status": "reserved-no-automatic-resend", "incidentResourceId": message["incidentResourceId"],
            "playbookRunId": message["playbookRunId"], "reservedAt": self.clock().isoformat(),
            "sourceVersion": incident["sourceVersion"],
            "dispatchExecutionName": self.execution_name,
        })
        result = self.sender.send_cyber({
            "kind": "cybersecurity-initial", "messageId": "sentinel-initial-" + case_id,
            "utilityId": UTILITY, "caseId": case_id, "recipient": RECIPIENT,
            "status": "sending", "severity": incident["severity"],
            "summary": ("SYNTHETIC UTILITY LAB - native Sentinel detection.\n"
                        f"{incident['title']}\nIncident: {message['incidentResourceId']}\n"
                        f"Playbook run: {message['playbookRunId']}\n"
                        "Private IQ evidence collection is dispatched independently. "
                        "No compromise, plant impact, human approval or equipment action is asserted."),
        })
        operation = canonical_guid(result["operationId"])
        self.storage.create(case_id, "submission", {
            "status": "submitted-not-recipient-delivery" if result["status"] == "submitted" else result["status"],
            "incidentResourceId": message["incidentResourceId"], "playbookRunId": message["playbookRunId"],
            "dispatchExecutionName": self.execution_name,
            "operationId": operation, "serviceStatus": result.get("serviceStatus"),
            "operationLocation": f"https://{self.sender.host}/emails/operations/{operation}?api-version=2023-03-31",
            "submittedAt": self.clock().isoformat(),
        })
        if result["status"] != "submitted":
            raise IntakeUnavailable("Initial notification failed or is uncertain; reservation prevents resend")


def run():
    logging.basicConfig(level=logging.INFO)
    settings = json.loads(os.environ["SENTINEL_DELIVERY_SETTINGS"], parse_constant=invalid_constant,
                          object_pairs_hook=unique_fields)
    if set(settings) != {"storageAccount", "emailEndpoint", "senderAddress"}:
        raise ValueError("Exact keyless Sentinel delivery settings required")
    credential = ManagedIdentityCredential(client_id=os.environ["AZURE_CLIENT_ID"], retry_total=0)
    try:
        dispatcher = SentinelDispatcher(
            DeliveryStorage(settings["storageAccount"], credential), SentinelIncidentSource(credential),
            AcsEmailSender(settings["emailEndpoint"], credential,
                           sender_address=settings["senderAddress"], recipient=RECIPIENT),
            execution_name=os.environ["CONTAINER_APP_JOB_EXECUTION_NAME"])
        result = dispatcher.dispatch(os.environ["SENTINEL_DISPATCH_MESSAGE"])
        LOG.info("Sentinel native delivery completed; recipient delivery and IQ completion remain independently verified")
        return result
    finally:
        credential.close()


if __name__ == "__main__":
    run()
