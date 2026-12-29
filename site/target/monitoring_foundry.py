"""Pinned Foundry prompt-agent assessment of a server-admitted Utility IQ snapshot."""
from copy import deepcopy
import http.client
import json
import logging
import re
import ssl
from urllib.parse import urlsplit

from azure.core.exceptions import AzureError

from .case_handoff import unique_fields
from .evidence import UTILITY, invalid_constant, normalize, utc
from .utility_scope import admitted_utility
from .monitoring_contract import assessment_permitted, evidence_gaps, validate_input, validate_result
from .monitoring_iq import (
    IQWindowRejected, MAX_TOOL_BYTES, MAX_TOOL_CALLS, MAX_TRANSCRIPT_BYTES, MonitoringIQTool, TOOL, TOOL_NAME,
)
from .utility_config import configuration_digest, encoded, identifier, validate_configuration

LOG = logging.getLogger(__name__)
ERROR_CODES = frozenset({
    "PermissionDenied", "Forbidden", "AccessDenied", "Unauthorized", "AuthorizationFailed",
    "InvalidAuthenticationToken", "BadRequest", "InvalidRequest", "InvalidRequestError",
    "NotFound", "DeploymentNotFound", "TooManyRequests", "InternalServerError", "ServiceUnavailable",
    "permission_denied", "unauthorized", "invalid_api_key", "invalid_request_error",
    "rate_limit_exceeded", "insufficient_quota", "model_not_found", "server_error", "service_unavailable",
    "invalid_payload", "invalid_value",
})
REQUEST_ID = re.compile(r"(?:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|req_[a-f0-9]{32})",
                        re.IGNORECASE)


class AssessmentUnavailable(RuntimeError):
    def __init__(self, message, *, http_status=None, error_code=None, request_id=None, diagnostic_status=None):
        super().__init__(message)
        self.http_status, self.error_code = http_status, error_code
        self.request_id, self.diagnostic_status = request_id, diagnostic_status


def _http_failure(reply):
    request_id = None
    for header in ("x-ms-request-id", "apim-request-id", "x-request-id"):
        candidate = reply.getheader(header)
        if isinstance(candidate, str) and REQUEST_ID.fullmatch(candidate):
            request_id = candidate
            break
    code, status = None, "no-recognized-service-code"
    try:
        raw = reply.read(4097)
        if len(raw) > 4096:
            status = "error-body-over-budget"
        else:
            body = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            error = body.get("error") if isinstance(body, dict) else None
            candidate = error.get("code") if isinstance(error, dict) else None
            if isinstance(candidate, str) and candidate in ERROR_CODES:
                code, status = candidate, "captured"
    except (OSError, http.client.HTTPException):
        status = "error-body-unreadable"
    except (ValueError, TypeError):
        status = "error-body-invalid"
    LOG.warning("Foundry assessment failed: HTTP %s; code=%s; requestId=%s; diagnostics=%s",
                reply.status, code, request_id, status)
    return AssessmentUnavailable(f"Foundry assessment returned HTTP {reply.status}",
                                 http_status=reply.status, error_code=code,
                                 request_id=request_id, diagnostic_status=status)


def _factored_evaluation(request):
    """Share repeated metadata without dropping observations, times or provenance."""
    sources, measurements, observations, provenance = [], [], [], []
    source_indices, measurement_indices, provenance_indices = {}, {}, {}
    for observation in request["observations"]:
        indices = []
        for fields, entries, positions in (
                (("observedAt", "ingestedAt", "provenance"), sources, source_indices),
                (("assetId", "tag", "unit", "quality"), measurements, measurement_indices)):
            metadata = {key: deepcopy(observation[key]) for key in fields}
            signature = encoded(metadata)
            if signature not in positions:
                positions[signature] = len(entries)
                entries.append(metadata)
            indices.append(positions[signature])
        observations.append([observation["id"], observation["value"], *indices])
    source_rows = []
    for source in sources:
        shared = {key: value for key, value in source["provenance"].items() if key != "recordId"}
        signature = encoded(shared)
        if signature not in provenance_indices:
            provenance_indices[signature] = len(provenance)
            provenance.append(shared)
        source_rows.append([source["observedAt"], source["ingestedAt"], source["provenance"]["recordId"],
                            provenance_indices[signature]])
    result = {key: deepcopy(value) for key, value in request.items() if key != "observations"}
    result["observations"] = observations
    result["observationEncoding"] = {
        "format": "shared-metadata-v2", "sources": source_rows, "measurements": measurements,
        "provenance": provenance,
        "observationFields": ["id", "value", "sourceIndex", "measurementIndex"],
        "sourceFields": ["observedAt", "ingestedAt", "recordId", "provenanceIndex"],
        "meaning": "Rows follow the declared field order. Sources use the indexed shared provenance "
                   "plus recordId. Measurements merge into each observation. All joins are zero-based. "
                   "Cite original observation IDs, never indices.",
    }
    return result


class FoundryAssessor:
    def __init__(self, endpoint, credential, *, agent_version, workspace, iq_reader=None,
                 citation_encoding="original-id", utility=UTILITY):
        self.utility = admitted_utility(utility)
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"ai-swutgt-[a-z0-9-]+\.services\.ai\.azure\.com", parsed.hostname)
                or parsed.path != "/api/projects/target-monitoring"
                or parsed.port not in (None, 443) or parsed.username or parsed.password
                or parsed.query or parsed.fragment
                or not isinstance(agent_version, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", agent_version)
                or citation_encoding not in ("original-id", "observation-index-v1")):
            raise ValueError("An exact owned Foundry project and immutable agent version are required")
        self.host, self.path, self.credential = parsed.hostname, parsed.path, credential
        self.agent_version, self.workspace = agent_version, workspace
        self.citation_encoding = citation_encoding
        if iq_reader is not None and (iq_reader.utility != self.utility or iq_reader.workspace != workspace):
            raise ValueError("Monitoring's Unified IQ reader must match its assigned utility/workspace")
        self.iq_reader = iq_reader

    def _citation_metadata(self, ids, source):
        if self.citation_encoding == "original-id":
            return {}
        return {"citationEncoding": {
            "format": self.citation_encoding, "source": source, "count": len(ids),
            "meaning": "evidenceIds contains r0 for the first source row, r1 for the second, etc. "
                       "Rows retain their original order. Never return raw or IQ IDs.",
        }}

    def _original_citations(self, candidate, ids):
        if self.citation_encoding == "original-id":
            return candidate
        allowed = {f"r{index}": reference for index, reference in enumerate(ids)}
        if (not isinstance(candidate, dict) or not isinstance(candidate.get("evidenceIds"), list)
                or any(not isinstance(reference, str) or reference not in allowed
                       for reference in candidate["evidenceIds"])):
            raise ValueError("Indexed citations must reference only admitted source rows")
        return {**candidate, "evidenceIds": [allowed[reference] for reference in candidate["evidenceIds"]]}

    def prepare_signal(self, finding, joined):
        """Interpret admitted login evidence, never substitute for plant assessment."""
        from .failed_signins import RECORD_FIELDS, finding_records
        if self.utility != UTILITY:
            raise AssessmentUnavailable("This utility has no admitted native HMI security-signal source")

        published = joined["configuration"]
        policy = validate_configuration(published["configuration"], UTILITY)
        if (joined["utilityId"] != UTILITY or published["utilityId"] != UTILITY
                or published["contentSha256"] != configuration_digest(policy)
                or joined["context"]["approvalVerified"] is not True
                or finding["utilityId"] != UTILITY or finding["workspaceId"] != self.workspace):
            raise AssessmentUnavailable("Owned signal and independently reviewed context required")
        start, end, retrieved = (utc(finding[key]) for key in ("activityStart", "activityEnd", "retrievedAt"))
        iq = joined["utilityIQ"]
        if (iq["utilityId"] != UTILITY or iq["workspaceId"] != self.workspace
                or iq["approvalVerified"] is not True
                or iq["configurationVersion"] != published["version"]
                or iq["configurationSha256"] != published["contentSha256"]
                or iq["contentSha256"] != configuration_digest(iq["context"])
                or iq["contentSha256"] != joined["context"]["reference"]["contentSha256"]
                or iq["context"]["version"] != policy["contextVersion"]
                or iq["context"]["utilityId"] != UTILITY
                or utc(iq["context"]["validFrom"]) > start):
            raise AssessmentUnavailable("Reviewed Utility IQ binding must match the signal's utility and effective time")
        records = []
        for record in finding["records"]:
            rebuilt = normalize([record["eventId"], record["observedAt"], record["ingestedAt"],
                                 "hmi", "hmi-audit", json.dumps(record["payload"]), ""],
                                self.workspace, retrieved)
            if record != {key: rebuilt[key] for key in RECORD_FIELDS}:
                raise AssessmentUnavailable("Signal citation differs from its original HMI source")
            records.append(rebuilt)
        source = {"utilityId": UTILITY, "workspaceId": self.workspace, "family": "audit",
                  "windowStart": start.isoformat(), "windowEnd": end.isoformat(),
                  "retrievedAt": retrieved.isoformat(), "truncated": False, "records": records}
        if finding_records(source, self.workspace, start, end, retrieved) != [finding]:
            raise AssessmentUnavailable("Exact bounded failed-login finding required")
        packet = {"kind": "security-signal", "sourceFinding": finding, "configuration": policy,
                  "context": joined["context"], "utilityIQ": iq,
                  "assessmentScope": "Local failed-login concern only; plant impact is assessed separately."}
        packet.update(self._citation_metadata([record["eventId"] for record in finding["records"]],
                                             "sourceFinding.records"))
        body = {"agent_reference": {"type": "agent_reference", "name": "target-monitoring",
                                    "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(packet)}], "store": False,
                "max_output_tokens": 1200, "tool_choice": "none"}
        payload = encoded(body).encode()
        if len(payload) > 32000:
            raise AssessmentUnavailable("Signal exceeds the model input budget; no truncation fallback")
        return payload

    def evaluate_signal(self, finding, joined):
        response = self._invoke(self.prepare_signal(finding, joined))
        try:
            if response["status"] != "completed" or len(response["output"]) != 1:
                raise ValueError("Incomplete Monitoring Agent signal response")
            output = response["output"][0]
            if (output["type"] != "message" or output["role"] != "assistant"
                    or len(output["content"]) != 1 or output["content"][0]["type"] != "output_text"):
                raise ValueError("Only a literal signal assessment without tools is admitted")
            candidate = json.loads(output["content"][0]["text"], parse_constant=invalid_constant,
                                   object_pairs_hook=unique_fields)
            candidate = self._original_citations(candidate, [record["eventId"] for record in finding["records"]])
            ids = {record["eventId"] for record in finding["records"]}
            if (not isinstance(candidate, dict)
                    or set(candidate) != {"outcome", "severity", "summary", "evidenceIds"}
                    or candidate["outcome"] not in ("potential-concern", "insufficient-evidence")
                    or not isinstance(candidate["summary"], str) or not candidate["summary"].strip()
                    or len(candidate["summary"]) > 2000
                    or any(ord(char) < 32 for char in candidate["summary"])
                    or not isinstance(candidate["evidenceIds"], list)
                    or not all(isinstance(item, str) and item in ids for item in candidate["evidenceIds"])
                    or len(candidate["evidenceIds"]) != len(set(candidate["evidenceIds"]))
                    or (candidate["outcome"] == "potential-concern"
                        and (candidate["severity"] not in ("low", "medium", "high", "critical")
                             or not candidate["evidenceIds"]))
                    or candidate["outcome"] == "insufficient-evidence" and candidate["severity"] != "none"):
                raise ValueError("Signal outcome/severity/citations differ")
            return candidate
        except (ValueError, KeyError, TypeError) as error:
            raise AssessmentUnavailable("Invalid Monitoring Agent signal result; no fallback interpretation") from error

    def evaluate(self, joined):
        policy, published = joined["configuration"]["configuration"], joined["configuration"]
        utility = identifier(joined["utilityId"])
        if utility != self.utility:
            raise AssessmentUnavailable("Monitoring evaluation belongs to another utility")
        request = validate_input(joined["evaluation"], utility, configuration=policy,
                                 configuration_version=published["version"], workspace=self.workspace)
        gaps = evidence_gaps(request, policy)
        from .sentinel_monitoring import checked_reference

        reference = None
        if "sentinelEvidence" in joined:
            reference = checked_reference(joined["sentinelEvidence"]["reference"])
            if (reference["utilityId"] != utility
                    or reference["configurationVersion"] != published["version"]
                    or reference["configurationSha256"] != published["contentSha256"]):
                raise AssessmentUnavailable("Sentinel context differs from the admitted Monitoring evaluation")
        result = {key: deepcopy(request[key]) for key in (
            "schemaVersion", "utilityId", "evaluationId", "configurationVersion", "configurationSha256")}
        result.update(outcome="insufficient-evidence", severity="none", evidenceIds=[], gaps=gaps,
                      summary="Reviewed, fresh and complete utility evidence is required before assessment.")
        if reference is not None:
            result["summary"] = ("Operational evidence is insufficient. The separately retained Sentinel "
                                 "concern is not dismissed; operational impact and cyber causation are unknown.")
        inspect_security = reference is not None and self.iq_reader is not None
        if ((not assessment_permitted(request, policy) and not inspect_security)
                or request["context"]["status"] != "reviewed"
                or joined["context"]["approvalVerified"] is not True):
            return validate_result(result, request, utility, configuration=policy,
                                   configuration_version=published["version"], workspace=self.workspace)
        packet = {"configuration": policy, "evaluation": request,
                  "relationships": joined["context"]["relationships"], "knowledge": joined["knowledge"],
                  "assessmentScope": {
                      "operational": "current-monitored-plant-window",
                      "security": "reported-concern" if reference else "not-assessed",
                      "cyberCausation": "not-established",
                  }}
        packet.update(self._citation_metadata([item["id"] for item in request["observations"]],
                                             "evaluation.observations"))
        if "sentinelEvidence" in joined:
            packet["sentinelEvidence"] = deepcopy(joined["sentinelEvidence"])
        body = {"agent_reference": {"type": "agent_reference", "name": "target-monitoring", "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(packet)}], "store": False,
                "max_output_tokens": 1200}
        iq_tool = MonitoringIQTool(self.iq_reader, joined, request) if self.iq_reader is not None else None
        if iq_tool is not None:
            packet["iqRead"] = {
                "function": TOOL_NAME, "sourceFamilies": list(TOOL["parameters"]["properties"]["sourceFamilies"]["items"]["enum"]),
                "maximumCalls": MAX_TOOL_CALLS, "maximumOutputBytesPerCall": MAX_TOOL_BYTES,
                "windowStart": request["windowStart"], "windowEnd": request["windowEnd"],
                "instruction": "Read Unified IQ before assessing. Request narrow source/time selections. "
                    "Only evaluation.observations IDs are admitted final outcome citations; IQ raw/security "
                    "records are context, not independently mapped process measurements or confirmed cyber causes.",
            }
            if iq_tool.incident_window is not None:
                packet["iqRead"]["incidentWindow"] = deepcopy(iq_tool.incident_window)
                packet["iqRead"]["instruction"] += (
                    " Also read incidentWindow process data; compare timing and reviewed mappings, "
                    "never infer cause.")
            body["input"][0]["content"] = encoded(packet)
        else:
            body["tool_choice"] = "none"
        payload = encoded(body).encode()
        if len(payload) > 32000 and "sentinelEvidence" in packet:
            packet["evaluation"] = _factored_evaluation(request)
            body["input"][0]["content"] = encoded(packet)
            payload = encoded(body).encode()
        if len(payload) > 32000:
            raise AssessmentUnavailable("Approved IQ snapshot exceeds the model input budget; no truncation fallback")
        def validated(response):
            try:
                if response["status"] != "completed":
                    raise ValueError("Agent response was not completed")
                output = response["output"]
                if (not isinstance(output, list) or len(output) != 1
                        or output[0]["type"] != "message" or output[0]["role"] != "assistant"
                        or len(output[0]["content"]) != 1 or output[0]["content"][0]["type"] != "output_text"):
                    raise ValueError("Only one bounded assistant result is permitted; no tool execution")
                candidate = json.loads(output[0]["content"][0]["text"],
                                       parse_constant=invalid_constant, object_pairs_hook=unique_fields)
                if not isinstance(candidate, dict) or set(candidate) != {"outcome", "severity", "summary", "evidenceIds"}:
                    raise ValueError("Agent result shape differs")
                candidate = self._original_citations(candidate, [item["id"] for item in request["observations"]])
                if iq_tool is not None and not iq_tool.incident_checked:
                    raise ValueError("The admitted Sentinel incident process window must also be read")
                if iq_tool is not None and candidate["outcome"] == "no-concern" and iq_tool.partial:
                    raise ValueError("Partial Unified IQ evidence cannot support no-concern")
                result.update(candidate)
                return validate_result(result, request, utility, configuration=policy,
                                       configuration_version=published["version"], workspace=self.workspace)
            except (ValueError, KeyError, TypeError) as error:
                raise AssessmentUnavailable("Agent result failed scope, citation or outcome validation") from error

        return (self._with_iq(body, iq_tool, result_validator=validated)
                if iq_tool is not None else validated(self._invoke(payload)))

    def _with_iq(self, body, tool, *, result_validator=None):
        body = deepcopy(body)
        body.update(parallel_tool_calls=False, tool_choice={"type": "function", "name": TOOL_NAME})
        seen = set()
        for turn in range(MAX_TOOL_CALLS + 1):
            payload = encoded(body).encode()
            if len(payload) > MAX_TRANSCRIPT_BYTES:
                raise AssessmentUnavailable("Monitoring IQ transcript exceeds its cumulative byte budget")
            response = self._invoke(payload)
            try:
                output = response["output"]
                if response["status"] != "completed" or not isinstance(output, list) or len(output) != 1:
                    raise ValueError("Exactly one completed response item is required")
                call = output[0]
                if call["type"] != "function_call":
                    if not tool.calls:
                        raise ValueError("Monitoring must read Unified IQ before returning an assessment")
                    if result_validator is None:
                        return response
                    try:
                        return result_validator(response)
                    except AssessmentUnavailable:
                        if turn == MAX_TOOL_CALLS:
                            raise
                        body["input"].extend([
                            {"role": "assistant", "content": call["content"][0]["text"]},
                            {"role": "user", "content": encoded({
                                "status": "rejected-not-accepted",
                                "reason": "The answer failed scope, citation or outcome validation.",
                                "allowedEvidenceIds": [
                                    f"r{index}" if self.citation_encoding == "observation-index-v1" else item["id"]
                                    for index, item in enumerate(tool.evaluation["observations"])],
                                "partialIQ": tool.partial,
                                "incidentWindow": tool.incident_window,
                                "incidentProcessWindowRead": tool.incident_checked,
                                "instruction": "Return one corrected outcome/severity/summary/evidenceIds JSON object. "
                                    "Copy citation strings exactly from allowedEvidenceIds, not IQ reading/event IDs "
                                    "or incident IDs. Do not combine IDs in one string. Preserve the evidence and gaps; "
                                    "partial IQ cannot support no-concern. Do not invent a healthy result.",
                            })},
                        ])
                        body["tool_choice"] = "none"
                        continue
                if (turn == MAX_TOOL_CALLS or call["name"] != TOOL_NAME
                        or call.get("status", "completed") != "completed"
                        or not isinstance(call["call_id"], str)
                        or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", call["call_id"])
                        or call["call_id"] in seen):
                    raise ValueError("Unexpected, duplicate or over-budget IQ function call")
                seen.add(call["call_id"])
                try:
                    result = tool.read(call["arguments"])
                except IQWindowRejected:
                    if result_validator is None:
                        raise
                    result = encoded({
                        "status": "error", "code": "window-outside-admitted-evaluation",
                        "backendReadPerformed": False,
                        "windowStart": tool.evaluation["windowStart"], "windowEnd": tool.evaluation["windowEnd"],
                        "remainingCalls": MAX_TOOL_CALLS - len(seen),
                        "instruction": "No evidence was returned. Copy these exact bounds for a permitted read; "
                                       "do not round timestamps or widen the window.",
                    })
                body["input"].extend([
                    {"type": "function_call", "name": TOOL_NAME,
                     "call_id": call["call_id"], "arguments": call["arguments"]},
                    {"type": "function_call_output", "call_id": call["call_id"], "output": result},
                ])
                body["tool_choice"] = (
                    "none" if len(seen) == MAX_TOOL_CALLS else
                    {"type": "function", "name": TOOL_NAME} if not tool.incident_checked else "auto")
            except AssessmentUnavailable:
                raise
            except (ValueError, KeyError, TypeError, RuntimeError, AzureError, OSError) as error:
                raise AssessmentUnavailable("Monitoring IQ tool exchange failed; no substituted evidence") from error
        raise AssessmentUnavailable("Monitoring IQ function-call budget exhausted")

    def _invoke(self, payload):
        connection = http.client.HTTPSConnection(self.host, timeout=60, context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://ai.azure.com/.default").token
            connection.request("POST", self.path + "/openai/v1/responses",
                               body=payload, headers={"Authorization": "Bearer " + token,
                                                      "Content-Type": "application/json"})
            reply = connection.getresponse()
            if reply.status != 200:
                raise _http_failure(reply)
            raw = reply.read(64001)
            if len(raw) > 64000:
                raise AssessmentUnavailable("Foundry response exceeded the output bound")
            return json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        except (OSError, http.client.HTTPException, AzureError, ValueError) as error:
            raise AssessmentUnavailable("Foundry assessment unavailable; no deterministic or healthy-state fallback") from error
        finally:
            connection.close()
