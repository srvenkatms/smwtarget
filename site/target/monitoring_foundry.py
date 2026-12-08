"""Pinned Foundry prompt-agent assessment of a server-admitted Utility IQ snapshot."""
from copy import deepcopy
import http.client
import json
import re
import ssl
from urllib.parse import urlsplit

from azure.core.exceptions import AzureError

from .case_handoff import unique_fields
from .evidence import invalid_constant
from .monitoring_contract import evidence_gaps, validate_input, validate_result
from .utility_config import encoded, identifier


class AssessmentUnavailable(RuntimeError):
    pass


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
        schema = {
            "type": "object", "additionalProperties": False,
            "properties": {
                "outcome": {"type": "string", "enum": ["no-concern", "potential-concern", "insufficient-evidence"]},
                "severity": {"type": "string", "enum": ["none", "low", "medium", "high", "critical"]},
                "summary": {"type": "string"},
                "evidenceIds": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["outcome", "severity", "summary", "evidenceIds"],
        }
        body = {"model": "target-monitoring-mini",
                "agent": {"type": "agent_reference", "name": "target-monitoring", "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(packet)}], "store": False,
                "max_output_tokens": 1200,
                "text": {"format": {"type": "json_schema", "name": "monitoring_result", "strict": True,
                                    "schema": schema}}}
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
                raise AssessmentUnavailable(f"Foundry assessment returned HTTP {reply.status}")
            raw = reply.read(64001)
            if len(raw) > 64000:
                raise AssessmentUnavailable("Foundry response exceeded the output bound")
            return json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        except (OSError, http.client.HTTPException, AzureError, ValueError) as error:
            raise AssessmentUnavailable("Foundry assessment unavailable; no deterministic or healthy-state fallback") from error
        finally:
            connection.close()
