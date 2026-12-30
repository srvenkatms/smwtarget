"""Single-recipient ACS email; submission is never evidence of recipient delivery."""
import http.client
import json
import logging
import re
import ssl
from urllib.parse import urlsplit
import uuid

from azure.core.exceptions import AzureError

from .case_handoff import canonical_guid, selection_key, unique_fields
from .evidence import UTILITY, invalid_constant
from .utility_config import text
from .utility_scope import UTILITY_SYNC, admitted_utility

LOG = logging.getLogger(__name__)
RECIPIENT = "srvenkat@microsoft.com"


class AcsEmailSender:
    def __init__(self, endpoint, credential, *, sender_address, recipient, utility=UTILITY):
        self.utility = admitted_utility(utility)
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"acs-swutgt-[a-z0-9]+(?:\.unitedstates)?\.communication\.azure\.com", parsed.hostname)
                or parsed.path not in ("", "/") or parsed.port not in (None, 443)
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or not re.fullmatch(r"DoNotReply@[a-z0-9-]+\.azurecomm\.net", sender_address)
                or recipient != RECIPIENT):
            raise ValueError("Exact owned ACS endpoint, provisioned managed-domain sender and approved test recipient required")
        self.host, self.credential = parsed.hostname, credential
        self.sender_address, self.recipient = sender_address, recipient

    def send(self, entry):
        if entry["status"] != "sending":
            raise ValueError("A durably leased notification is required")
        findings = None
        if entry.get("kind") == "utility-sync-assessment-ready":
            from .monitoring_workflow import _identity
            findings = entry.get("findingsSha256")
            if (self.utility != UTILITY_SYNC or entry.get("utilityId") != self.utility
                    or entry.get("reviewRequired") is not True
                    or entry.get("messageId") != _identity("utility-sync-assessment-ready", self.utility, entry["concernId"])
                    or not isinstance(findings, str) or not re.fullmatch(r"[a-f0-9]{64}", findings)):
                raise ValueError("Exact saved Utility-Sync assessment-ready notice and findings hash required")
            if "recoveryId" in entry or "maximumSendAttempts" in entry:
                from .sync_recovery import CASE_ID
                if (entry["concernId"] != CASE_ID or type(entry.get("attempts")) is not int or entry["attempts"] != 1
                        or type(entry.get("maximumSendAttempts")) is not int or entry["maximumSendAttempts"] != 1
                        or not isinstance(entry.get("lease"), dict)):
                    raise ValueError("Only one durably claimed exact-case recovery notice submission is authorized")
                canonical_guid(entry.get("recoveryId"))
                canonical_guid(entry["lease"].get("token"))
        result = self.submit(notification_id=entry["messageId"], utility=entry["utilityId"],
                             recipient=entry["recipient"], concern_id=entry["concernId"],
                             summary=entry["summary"], severity=entry["severity"], references=entry["references"],
                             findings_sha256=findings)
        return {key: result[key] for key in ("status", "operationId")}

    def submit(self, *, notification_id, utility, recipient, concern_id, summary, severity, references=(),
               findings_sha256=None):
        if any(not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,127}", value)
               for value in (notification_id, concern_id)):
            raise ValueError("Bounded server-owned notification and concern identifiers required")
        text(summary, 2000)
        if utility != self.utility or recipient != self.recipient or severity not in ("low", "medium", "high", "critical"):
            raise ValueError("Only an admitted preliminary concern and approved recipient may be notified")
        if findings_sha256 is not None and (self.utility != UTILITY_SYNC
                or not isinstance(findings_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", findings_sha256)):
            raise ValueError("Only exact Utility-Sync findings can produce its assessment-ready notice")
        if not isinstance(references, (list, tuple)) or len(references) > 512:
            raise ValueError("Bounded admitted concern references required")
        citations = []
        for reference in references[:16]:
            provenance = reference["provenance"]
            if provenance["table"] != "TargetEvidence_CL":
                raise ValueError("Only admitted process citations may be included")
            citations.append(f"{reference['assetId']} / {reference['tag']} at {reference['observedAt']}; "
                             f"record {provenance['recordId']}")
        citation_text = "\n".join(citations)
        if len(references) > 16:
            citation_text += f"\n{len(references) - 16} additional citations are available in the private Signals view."
        operation = str(uuid.uuid5(uuid.NAMESPACE_URL, f"smwtarget/{utility}/{notification_id}"))
        label = "SYNTHETIC Utility-Sync " if utility == UTILITY_SYNC else ""
        assessment_status = ("eligible advisory findings saved; human review required."
                             if findings_sha256 else "preliminary; further assessment pending.")
        body = {"senderAddress": self.sender_address, "recipients": {"to": [{"address": self.recipient}]},
                "userEngagementTrackingDisabled": True,
                "content": {"subject": ("Target POC: SYNTHETIC Utility-Sync assessment ready - human review required"
                                        if findings_sha256 else
                                        f"Target POC: {label}{severity} potential concern - human review required"),
                            "plainText": f"{label}Simulated water utility: {utility}\nConcern: {concern_id}\n"
                            f"Severity: {severity}\nInvestigation: {assessment_status}\n\n{summary}\n\n"
                            f"Supporting observations:\n{citation_text or 'Transport test only; no live concern evidence.'}\n\n"
                            "Preliminary monitoring concern, not a confirmed incident or water-safety conclusion. "
                            "No equipment action has been taken. Review cited evidence in the private Signals view."}}
        return self._request("POST", "/emails:send?api-version=2023-03-31", operation, body)

    def send_cyber(self, entry):
        if self.utility != UTILITY:
            raise ValueError("Utility-Sync has no admitted native cyber-notification source")
        required = {"kind", "messageId", "utilityId", "caseId", "recipient", "status", "severity", "summary"}
        if not isinstance(entry, dict) or not required <= entry.keys() or entry["status"] != "sending":
            raise ValueError("A durably leased security incident notification is required")
        kind = entry["kind"]
        if kind not in ("cybersecurity-initial", "utility-impact-final"):
            raise ValueError("An exact security incident notification kind is required")
        message_id, utility = entry["messageId"], entry["utilityId"]
        if (not isinstance(message_id, str)
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,127}", message_id)):
            raise ValueError("A bounded server-owned notification identifier is required")
        if (utility != UTILITY or entry["recipient"] != RECIPIENT or entry["recipient"] != self.recipient
                or entry["severity"] not in ("low", "medium", "high", "critical")):
            raise ValueError("Exact utility, approved recipient and admitted severity required")
        case_id = canonical_guid(entry["caseId"])
        summary = text(entry["summary"], 2000)
        audit_derived = entry.get("sourceKind") == "hmi-failed-signins"
        if kind == "utility-impact-final":
            digest = entry.get("packetSha256")
            if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise ValueError("The reviewed report's canonical SHA256 is required")
            assessment = (
                f"{'Audit-derived assessment packet' if audit_derived else 'Reviewed report'} SHA256: {digest}\n"
                "Any operational association is not evidence of cyber causation. "
                "No plant action has been taken. This notification provides no water-safety guarantee."
            )
        elif audit_derived:
            assessment = (
                "Existing Target HMI audit evidence indicates repeated local failed logins, not established compromise "
                "or plant impact. This is not a native Sentinel incident read or Perception report. "
                "Perception is optional later enrichment. No plant action has been taken."
            )
        else:
            assessment = (
                "The Sentinel alert/incident indicates suspicious access, not established compromise "
                "or operational impact. Native investigation, independent review and impact assessment "
                "are pending. No plant action has been taken."
            )
        operation = str(uuid.uuid5(uuid.NAMESPACE_URL, f"smwtarget/{utility}/{message_id}"))
        body = {
            "senderAddress": self.sender_address,
            "recipients": {"to": [{"address": self.recipient}]},
            "userEngagementTrackingDisabled": True,
            "content": {
                "subject": "Target POC: security incident notification - human review required",
                "plainText": (
                    f"Security incident notification\nSimulated water utility: {utility}\n"
                    f"Notification kind: {kind}\nMessage ID: {message_id}\n"
                    f"{'Audit-derived case GUID' if audit_derived else 'Sentinel incident GUID'}: {case_id}\n"
                    f"Severity: {entry['severity']}\n\n"
                    f"{assessment}\n\nSummary:\n{summary}\n\n"
                    "Private case review: "
                    "https://ca-swutgt-evidence.orangewave-0309e8b9.westus3.azurecontainerapps.io/"
                    "#investigations\n"
                    + ("Use the UC-01 failed-sign-in cases view; no Perception import or review is required. "
                       if audit_derived else
                       "Open the private case-review page and manually load the Sentinel incident GUID above. ")
                    +
                    "This is not a case-specific deep link."
                ),
            },
        }
        result = self._request("POST", "/emails:send?api-version=2023-03-31", operation, body)
        return {key: result[key] for key in ("status", "operationId", "serviceStatus") if key in result}

    def send_monitoring_followup(self, entry):
        if self.utility != UTILITY:
            raise ValueError("Legacy case-specific follow-up cannot use another utility's sender")
        from .monitoring_followup import CASE_ID, KIND
        from .monitoring_workflow import _identity
        if (not isinstance(entry, dict) or entry.get("kind") != KIND or entry.get("status") != "sending"
                or entry.get("caseId") != CASE_ID or entry.get("concernId") != CASE_ID
                or entry.get("utilityId") != UTILITY or entry.get("recipient") != self.recipient
                or self.recipient != RECIPIENT or entry.get("reviewRequired") is not True
                or entry.get("messageId") != _identity("monitoring-assessment-ready", CASE_ID)
                or entry.get("attempts") != 1 or not isinstance(entry.get("lease"), dict)):
            raise ValueError("An exact durably reserved assessment-ready notice for the selected case is required")
        for key in ("findingsSha256", "sourceSha256"):
            if not isinstance(entry.get(key), str) or not re.fullmatch(r"[a-f0-9]{64}", entry[key]):
                raise ValueError("Saved source and immutable findings hashes required")
        canonical_guid(entry["lease"]["token"])
        historical = text(entry["historicalSummary"], 2000)
        if (entry.get("historicalOutcome") not in ("insufficient-evidence", "observed-operational-anomaly",
                "no-impact-observed-in-available-evidence")
                or entry.get("operatorCoachOutcome") not in ("guidance", "not-applicable")):
            raise ValueError("Actual validated plant and Coach applicability outcomes required")
        gaps = entry["historicalGaps"]
        if (not isinstance(gaps, list) or len(gaps) > 64
                or any(not isinstance(item, str) or not 1 <= len(item) <= 200 for item in gaps)):
            raise ValueError("Bounded actual historical gaps required")
        summaries = entry["advisorySummaries"]
        if not isinstance(summaries, dict) or set(summaries) != {"responseCoordinator", "exposureAssessment"}:
            raise ValueError("Only eligible Coordinator/Exposure advisory summaries may be notified")
        for summary in summaries.values():
            text(summary, 1500)
        references = entry["references"]
        if not isinstance(references, list) or not 1 <= len(references) <= 64:
            raise ValueError("Original bounded process citations required")
        citations = []
        for item in references:
            reference = item["provenance"]
            canonical_guid(reference["recordId"])
            canonical_guid(reference["workspaceId"])
            selection_key(reference, reference["workspaceId"])
            if (item["assetId"] != "tank-01" or item["tag"] != "ClResidual"
                    or reference["table"] != "TargetEvidence_CL"):
                raise ValueError("Only original low-chlorine process citations may be notified")
            citations.append(f"tank-01 / ClResidual at {item['observedAt']}; record {reference['recordId']}")
        operation = str(uuid.uuid5(uuid.NAMESPACE_URL, f"smwtarget/{UTILITY}/{entry['messageId']}"))
        body = {
            "senderAddress": self.sender_address, "recipients": {"to": [{"address": self.recipient}]},
            "userEngagementTrackingDisabled": True,
            "content": {
                "subject": "Target POC: assessment ready - human review required",
                "plainText": (
                    f"Simulated water utility: {UTILITY}\nMonitoring concern: {CASE_ID}\n"
                    f"Findings SHA256: {entry['findingsSha256']}\nSource SHA256: {entry['sourceSha256']}\n\n"
                    "Observed low chlorine: tank-01 / ClResidual was below the configured minimum. "
                    "This assessment-ready notice follows saved step-10 findings, not human approval. "
                    "The initial potential-concern email is not being replayed.\n\n"
                    f"Plant Assessment outcome: {entry['historicalOutcome']}\n"
                    f"Coach procedure-applicability outcome: {entry['operatorCoachOutcome']}\n"
                    "All four continuation roles completed actual pinned agent assessments. "
                    "Insufficient evidence and not-applicable remain legitimate findings, not resolution.\n\n"
                    f"Historical assessment:\n{historical}\n"
                    f"Historical coverage gaps:\n{chr(10).join(gaps) if gaps else 'None reported in the bounded checked history.'}\n\n"
                    f"Coordinator advisory summary (not operating steps):\n{summaries['responseCoordinator']}\n\n"
                    f"Exposure coverage advisory summary (not a security verdict):\n{summaries['exposureAssessment']}\n\n"
                    f"Original observations:\n{chr(10).join(citations)}\n\n"
                    "The saved draft requires step-11 HUMAN REVIEW before adopting any recommendations, actions "
                    "or closure. Advisory text is not an authorized procedure or equipment instruction. "
                    "No equipment action has been taken; no resolution, approval, cyber-causation or water-safety "
                    "conclusion is claimed. Receipt of this email is not human review.\n"
                    "Open the Monitoring follow-up panel in the private administration portal and review "
                    "the full saved stages, evidence and draft hashes."
                ),
            },
        }
        return self._request("POST", "/emails:send?api-version=2023-03-31", operation, body)

    def status(self, operation_id):
        if str(uuid.UUID(operation_id)) != operation_id:
            raise ValueError("An exact service operation UUID is required")
        return self._request("GET", f"/emails/operations/{operation_id}?api-version=2023-03-31", operation_id)

    def _request(self, method, path, operation, body=None):
        connection = http.client.HTTPSConnection(self.host, timeout=30, context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://communication.azure.com/.default").token
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
                       "Operation-Id": operation, "x-ms-client-request-id": operation}
            connection.request(method, path, body=json.dumps(body).encode() if body else None, headers=headers)
            reply = connection.getresponse()
            raw = reply.read(16001)
            if len(raw) > 16000:
                raise ValueError("Email service response exceeded its bound")
            if reply.status not in (200, 202):
                LOG.error("ACS operation returned HTTP %s; recipient address and response are not logged", reply.status)
                return {"status": "failed" if 400 <= reply.status < 500 and reply.status != 409 else "unknown",
                        "operationId": operation, "serviceStatus": f"HTTP-{reply.status}"}
            response = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            if response["id"] != operation or response["status"] not in (
                    "NotStarted", "Running", "Succeeded", "Failed", "Canceled"):
                raise ValueError("ACS operation readback differs from the admitted send")
            return {"status": "failed" if response["status"] in ("Failed", "Canceled") else "submitted",
                    "operationId": operation, "serviceStatus": response["status"]}
        except (OSError, http.client.HTTPException, AzureError, ValueError, KeyError, TypeError):
            LOG.exception("ACS submission/status is unknown; hold for inspection rather than automatically resend")
            return {"status": "unknown", "operationId": operation, "serviceStatus": "unknown"}
        finally:
            connection.close()
