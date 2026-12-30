"""A separate pinned Coordinator prompt agent; proposed briefs, never actions."""
import json

from .case_handoff import canonical_evidence_id, canonical_guid, unique_fields
from .evidence import UTILITY, invalid_constant
from .monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from .reasoning_responses import request_options, response_text
from .utility_config import configuration_digest, encoded, fields, integer, text
from .utility_scope import UTILITY_SYNC, admitted_utility


def validate_packet(packet, *, utility=UTILITY):
    admitted_utility(utility)
    if not isinstance(packet, dict):
        raise ValueError("An exact Coordinator packet object is required")
    automatic = packet.get("admission") == "automatic-triage"
    fields(packet, "schemaVersion utilityId caseId sourceSha256 source coordination"
           + (" admission" if automatic else ""))
    canonical_guid(packet["caseId"])
    source, coordination = packet["source"], packet["coordination"]
    monitoring = source.get("sourceKind") == "monitoring-concern"
    if utility == UTILITY_SYNC and not monitoring:
        raise ValueError("Utility-Sync has no admitted native-report or failed-login intake")
    if monitoring:
        fields(source, "utilityId caseId sourceKind reviewStatus sourceSha256 case evidenceIds historical")
        concern = source["case"]
        if (not automatic or source["reviewStatus"] != "pending-human-review"
                or source["sourceSha256"] != configuration_digest(concern)
                or concern["id"] != packet["caseId"] or concern["utilityId"] != utility
                or concern["kind"] != "potential-concern" or concern["incidentStatus"] != "not-confirmed"
                or source["evidenceIds"] != list(dict.fromkeys(
                    item["provenance"]["recordId"] for item in concern["references"]))):
            raise ValueError("Monitoring briefs require the exact unreviewed process concern and original citations")
    fields(coordination, "owner stage acknowledged followUp draftSha256")
    if automatic:
        if coordination != {"owner": None, "stage": "triage", "acknowledged": False,
                            "followUp": None, "draftSha256": None}:
            raise ValueError("Automatic briefs cannot claim human ownership, acknowledgement or action")
    else:
        canonical_guid(coordination["owner"])
    if (packet["schemaVersion"] != "1" or packet["utilityId"] != utility
            or source["utilityId"] != utility or source["caseId"] != packet["caseId"]
            or configuration_digest(source) != packet["sourceSha256"]
            or not monitoring and source["sourceKind"] not in ("native-report", "hmi-failed-signins")
            or not monitoring and source["reviewStatus"] not in ("approve", "audit-derived-not-native")
            or not automatic and (coordination["stage"] != "investigating"
                                  or coordination["acknowledged"] is not True)):
        raise ValueError("Owned acknowledged investigation and current reviewed/native or audit source required")
    ids = source["evidenceIds"]
    if (not isinstance(ids, list) or not 1 <= len(ids) <= 64
            or any(not isinstance(item, str) for item in ids) or len(ids) != len(set(ids))):
        raise ValueError("Coordinator requires bounded actual source citations; no invented evidence")
    for item in ids:
        canonical_evidence_id(item)
    if len(encoded(packet).encode()) > 32_000:
        raise ValueError("Coordinator input exceeds its budget; no truncation")


def validate_result(candidate, packet):
    fields(candidate, "outcome summary evidenceIds followUpMinutes")
    if candidate["outcome"] not in ("coordination-brief", "needs-evidence"):
        raise ValueError("Coordinator may propose a brief or disclose missing evidence, not actions")
    text(candidate["summary"], 1500)
    integer(candidate["followUpMinutes"], 5, 1440)
    ids = candidate["evidenceIds"]
    if (not isinstance(ids, list) or len(ids) > 16
            or any(not isinstance(item, str) or item not in packet["source"]["evidenceIds"] for item in ids)
            or len(ids) != len(set(ids))
            or candidate["outcome"] == "coordination-brief" and not ids):
        raise ValueError("Coordinator citations must be actual unique input evidence")
    return candidate


class ResponseCoordinatorAssessor(FoundryAssessor):
    def prepare(self, packet):
        validate_packet(packet, utility=self.utility)
        body = {"agent_reference": {"type": "agent_reference", "name": "target-response-coordinator",
                                    "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(packet)}],
                "store": False, **request_options(agent_reference=True)}
        payload = encoded(body).encode()
        if len(payload) > 36_000:
            raise AssessmentUnavailable("Coordinator request exceeds its byte budget")
        return payload

    def evaluate(self, packet):
        payload = self.prepare(packet)
        response = self._invoke(payload)
        try:
            candidate = json.loads(response_text(response, expected_agent=json.loads(payload).get("agent_reference")),
                                   parse_constant=invalid_constant,
                                   object_pairs_hook=unique_fields)
            return validate_result(candidate, packet)
        except (ValueError, KeyError, TypeError) as error:
            raise AssessmentUnavailable("Coordinator output violates its citation/advisory contract") from error
