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
from .monitoring_contract import evidence_gaps, validate_input, validate_result
from .utility_config import configuration_digest, encoded, identifier, validate_configuration

LOG = logging.getLogger(__name__)
ERROR_CODES = frozenset({
    "PermissionDenied", "Forbidden", "AccessDenied", "Unauthorized", "AuthorizationFailed",
    "InvalidAuthenticationToken", "BadRequest", "InvalidRequest", "InvalidRequestError",
    "NotFound", "DeploymentNotFound", "TooManyRequests", "InternalServerError", "ServiceUnavailable",
    "permission_denied", "unauthorized", "invalid_api_key", "invalid_request_error",
    "rate_limit_exceeded", "insufficient_quota", "model_not_found", "server_error", "service_unavailable",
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


class FoundryAssessor:
    def __init__(self, endpoint, credential, *, agent_version, workspace):
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname
                or not re.fullmatch(r"ai-swutgt-[a-z0-9-]+\.services\.ai\.azure\.com", parsed.hostname)
                or parsed.path != "/api/projects/target-monitoring"
                or parsed.port not in (None, 443) or parsed.username or parsed.password
                or parsed.query or parsed.fragment
                or not isinstance(agent_version, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", agent_version)):
            raise ValueError("An exact owned Foundry project and immutable agent version are required")
        self.host, self.path, self.credential = parsed.hostname, parsed.path, credential
        self.agent_version, self.workspace = agent_version, workspace

    def prepare_signal(self, finding, joined):
        """Interpret admitted login evidence, never substitute for plant assessment."""
        from .failed_signins import RECORD_FIELDS, finding_records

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
        body = {"agent_reference": {"type": "agent_reference", "name": "target-monitoring",
                                    "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(packet)}], "store": False,
                "max_output_tokens": 1200}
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
        request = validate_input(joined["evaluation"], utility, configuration=policy,
                                 configuration_version=published["version"], workspace=self.workspace)
        gaps = evidence_gaps(request, policy)
        result = {key: deepcopy(request[key]) for key in (
            "schemaVersion", "utilityId", "evaluationId", "configurationVersion", "configurationSha256")}
        result.update(outcome="insufficient-evidence", severity="none", evidenceIds=[], gaps=gaps,
                      summary="Reviewed, fresh and complete utility evidence is required before assessment.")
        if gaps or joined["context"]["approvalVerified"] is not True:
            return validate_result(result, request, utility, configuration=policy,
                                   configuration_version=published["version"], workspace=self.workspace)
        if policy["monitoring"]["maintenanceNote"]:
            result["summary"] = "A maintenance note is configured. Its active scope needs review before automated assessment."
            return validate_result(result, request, utility, configuration=policy,
                                   configuration_version=published["version"], workspace=self.workspace)
        packet = {"configuration": policy, "evaluation": request,
                  "relationships": joined["context"]["relationships"], "knowledge": joined["knowledge"]}
        body = {"agent_reference": {"type": "agent_reference", "name": "target-monitoring", "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(packet)}], "store": False,
                "max_output_tokens": 1200}
        payload = encoded(body).encode()
        if len(payload) > 32000:
            raise AssessmentUnavailable("Approved IQ snapshot exceeds the model input budget; no truncation fallback")
        response = self._invoke(payload)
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
            result.update(candidate)
            return validate_result(result, request, utility, configuration=policy,
                                   configuration_version=published["version"], workspace=self.workspace)
        except (ValueError, KeyError, TypeError) as error:
            raise AssessmentUnavailable("Agent result failed scope, citation or outcome validation") from error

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
