"""Narrow operational review agents; no changes to cyber/failed-login admission."""
from copy import deepcopy
import json
import re

from .case_handoff import canonical_guid, unique_fields
from .cyber_impact_contract import SECURITY_FAMILIES, validate_result
from .evidence import UTILITY, invalid_constant
from .monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from .monitoring_iq import MAX_TOOL_CALLS, MonitoringIQTool, TOOL_NAME
from .operator_coach import OperatorCoachAssessor
from .response_coordinator_foundry import ResponseCoordinatorAssessor
from .exposure_assessor import ExposureAssessor
from .utility_config import configuration_digest, encoded

PLANT_AGENT = "target-plant-assessment"
PLANT_SOURCE_FAMILIES = ("process", "audit", "health", *SECURITY_FAMILIES)
COACH_SCOPE = "operational-evidence-review-only"


class PlantIQTool(MonitoringIQTool):
    """Actual Unified IQ reads, fixed utility/version/asset and historical bounds."""

    def __init__(self, reader, joined, packet, guard, call_id):
        evaluation = {
            "utilityId": UTILITY, "configurationVersion": packet["binding"]["configurationVersion"],
            "configurationSha256": packet["binding"]["configurationSha256"],
            "context": joined["context"]["reference"], "evaluatedAt": packet["retrievedAt"],
            "windowStart": packet["windows"]["before"][0], "windowEnd": packet["windows"]["after"][1],
        }
        super().__init__(reader, joined, evaluation)
        self.assets = [packet["concern"]["assetId"]]
        self.trace, self.guard = [], guard
        self.call_id = call_id

    def read(self, arguments):
        if not isinstance(arguments, str) or len(arguments.encode()) > 4096:
            raise ValueError("Bounded literal plant IQ arguments required")
        value = json.loads(arguments, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        if (not isinstance(value, dict) or set(value) != {"sourceFamilies", "windowStart", "windowEnd"}
                or not isinstance(value["sourceFamilies"], list)
                or any(family not in PLANT_SOURCE_FAMILIES for family in value["sourceFamilies"])):
            raise ValueError("Plant IQ permits only the seven admitted historical source families and bounded subwindows")
        if self.calls >= MAX_TOOL_CALLS:
            raise ValueError("Plant IQ call budget exhausted")
        self.guard()
        record = {"toolName": TOOL_NAME, "callId": self.call_id(),
                  "arguments": value, "inputSha256": configuration_digest(value),
                  "status": "reserved-in-agent-attempt", "result": None}
        self.trace.append(record)
        try:
            output = super().read(arguments)
            result = json.loads(output)
            if any(item.get("status") in ("unavailable", "unauthorized", "invalid", "not-configured")
                   for item in result["coverage"]):
                raise ValueError("Unauthorized or unavailable IQ sources cannot be supplied as usable plant evidence")
            self.guard()
            record.update(status="completed", result=result, resultJson=output,
                          resultSha256=configuration_digest(result),
                          outputBytes=len(output.encode()))
            return output
        except (RuntimeError, ValueError, KeyError, TypeError, OSError) as error:
            record.update(status="held-unknown", error=str(error))
            raise


class FollowupInvocation:
    def _invoke(self, payload):
        guard = getattr(self, "current_guard", None)
        if not callable(guard) or len(self.model_trace) >= self.invocation_budget:
            raise AssessmentUnavailable("A current durable model reservation and unspent invocation budget are required")
        guard()
        record = {"inputSha256": configuration_digest(json.loads(payload)), "status": "reserved",
                  "responseId": None, "attempted": True}
        self.model_trace.append(record)
        try:
            result = super()._invoke(payload)
            response_id = result.get("id")
            if not isinstance(response_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,256}", response_id):
                raise AssessmentUnavailable("A bounded actual Foundry response ID is required; outcome held without retry")
            record.update(status="returned", responseSha256=configuration_digest(result), responseId=response_id)
            output = result.get("output")
            if isinstance(output, list) and len(output) == 1 and isinstance(output[0], dict):
                record["outputKind"] = output[0].get("type")
                if output[0].get("type") == "function_call":
                    self.current_call_id = output[0].get("call_id")
                    record["functionCall"] = {key: output[0].get(key) for key in ("name", "call_id", "arguments")}
            guard()
            return result
        except (RuntimeError, ValueError, KeyError, TypeError, OSError) as error:
            record.update(status="held-unknown", error=str(error))
            raise


class PlantAssessmentAssessor(FollowupInvocation, FoundryAssessor):
    def prepare(self, packet):
        if (packet.get("sourceKind") != "monitoring-concern" or packet["utilityId"] != UTILITY
                or packet["binding"]["workspaceId"] != self.workspace
                or packet["reviewStatus"] != "pending-human-review" or self.iq_reader is None
                or packet["concern"]["kind"] != "potential-concern"
                or packet["concern"]["id"] != packet["caseId"]
                or packet["concern"]["utilityId"] != UTILITY
                or packet.get("sourceConcern") != packet["concern"]
                or packet["utilityIQ"]["approvalVerified"] is not True
                or "nativeReport" in packet or "reportVersion" in packet):
            raise ValueError("An owned Monitoring concern, reviewed IQ and scoped actual IQ reader are required")
        canonical_guid(packet["caseId"])
        body = {"agent_reference": {"type": "agent_reference", "name": PLANT_AGENT, "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(packet)}],
                "store": False, "max_output_tokens": 2000}
        payload = encoded(body).encode()
        if len(payload) > 90_000:
            raise AssessmentUnavailable("Plant input exceeds its byte budget; no truncation")
        return payload

    def evaluate(self, packet):
        if not callable(getattr(self, "current_guard", None)):
            raise AssessmentUnavailable("A durable reserved plant attempt and current-source guard are required")
        self.model_trace, self.last_tool_trace, self.rejected_response = [], [], None
        self.iq_partial = None
        iq = packet["utilityIQ"]
        joined = {
            "utilityId": UTILITY,
            "configuration": {"utilityId": UTILITY, "version": iq["configurationVersion"],
                              "configuration": packet["publishedPolicy"],
                              "contentSha256": iq["configurationSha256"]},
            "context": {"approvalVerified": True, "reference": {
                "version": iq["context"]["version"], "contentSha256": iq["contentSha256"], "status": "reviewed"}},
        }
        tool = PlantIQTool(self.iq_reader, joined, packet, self.current_guard, lambda: self.current_call_id)
        self.last_tool_trace = tool.trace
        response = self._with_iq(json.loads(self.prepare(packet)), tool)
        self.iq_partial = tool.partial
        try:
            output = response["output"]
            if (response["status"] != "completed" or len(output) != 1
                    or output[0]["type"] != "message" or output[0]["role"] != "assistant"
                    or len(output[0]["content"]) != 1 or output[0]["content"][0]["type"] != "output_text"):
                raise ValueError("One literal plant response without action tools is required")
            raw = output[0]["content"][0]["text"]
            if not isinstance(raw, str) or len(raw.encode()) > 16_000:
                raise ValueError("Plant result exceeds byte budget")
            candidate = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            if tool.partial and candidate.get("outcome") != "insufficient-evidence":
                raise ValueError("Partial scoped IQ can support only insufficient-evidence")
            return validate_result(candidate, packet)
        except (ValueError, KeyError, TypeError) as error:
            retained = len(encoded(response).encode()) <= 64_000
            self.rejected_response = {
                "classification": "untrusted-rejected-agent-response",
                "responseSha256": configuration_digest(response),
                "retained": retained, "response": deepcopy(response) if retained else None,
                "retentionReason": None if retained else "response-exceeds-64000-byte-audit-bound",
                "validationError": str(error),
            }
            raise AssessmentUnavailable("Plant output violates historical coverage/citation gates") from error


class OperationalCoachAssessor(FollowupInvocation, OperatorCoachAssessor):
    def prepare(self, packet):
        case, assessment = packet["concern"], packet["assessment"]
        if (packet.get("guidanceScope") != COACH_SCOPE or case["id"] != packet["caseId"]
                or case["utilityId"] != UTILITY or case["kind"] != "potential-concern"
                or case["incidentStatus"] != "not-confirmed"
                or packet["assetIds"] != [case["assetId"]]
                or packet["concernSha256"] != configuration_digest(case)
                or assessment["assessmentMethod"] != "plant-assessment-agent"
                or not isinstance(assessment["gaps"], list)
                or assessment["outcome"] not in (
                    "insufficient-evidence", "observed-operational-anomaly",
                    "no-impact-observed-in-available-evidence")):
            raise ValueError("Coach operational review requires the exact process concern and actual plant assessment")
        canonical_guid(packet["caseId"])
        return self._prepare(packet, operational_review=True)


class FollowupCoordinatorAssessor(FollowupInvocation, ResponseCoordinatorAssessor):
    pass


class FollowupExposureAssessor(FollowupInvocation, ExposureAssessor):
    pass
