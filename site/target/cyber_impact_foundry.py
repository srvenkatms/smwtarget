"""Separate immutable cyber-impact prompt agent; no scheduled-monitoring schema reuse."""
import json
import logging
import re

from .case_handoff import unique_fields
from .cyber_impact_contract import validate_result
from .evidence import UTILITY, invalid_constant, utc
from .monitoring_context import MonitoringContext
from .monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from .utility_config import configuration_digest, encoded

LOG = logging.getLogger(__name__)


class CyberImpactAssessor(FoundryAssessor):
    def __init__(self, endpoint, credential, *, agent_version, workspace,
                 incomplete_history_agent_version=""):
        super().__init__(endpoint, credential, agent_version=agent_version, workspace=workspace)
        if (not isinstance(incomplete_history_agent_version, str)
                or incomplete_history_agent_version
                and (not re.fullmatch(r"[1-9][0-9]{0,8}", incomplete_history_agent_version)
                     or incomplete_history_agent_version == agent_version)):
            raise ValueError("An immutable incomplete-history agent version is required")
        self.incomplete_history_agent_version = incomplete_history_agent_version

    def prepare(self, request, *, review_incomplete=False):
        if (type(review_incomplete) is not bool
                or request["utilityId"] != UTILITY or request["binding"]["workspaceId"] != self.workspace
                or request["gaps"] and not review_incomplete
                or review_incomplete and "sourceFinding" not in request):
            raise ValueError("Incomplete historical evidence must not invoke a paid agent")
        if "sourceFinding" in request:
            iq, binding, finding = request["utilityIQ"], request["binding"], request["sourceFinding"]
            if (request["nativeReport"] is not None or finding["kind"] != "hmi-failed-signins"
                    or finding["utilityId"] != UTILITY or finding["workspaceId"] != self.workspace
                    or any(finding[key] != request[key] for key in ("activityStart", "activityEnd"))
                    or iq["utilityId"] != UTILITY or iq["workspaceId"] != self.workspace
                    or iq["approvalVerified"] is not True
                    or iq["configurationVersion"] != binding["configurationVersion"]
                    or iq["configurationSha256"] != binding["configurationSha256"]
                    or iq["context"]["utilityId"] != UTILITY or iq["context"]["status"] != "approved"
                    or iq["context"]["version"] != binding["contextVersion"]
                    or iq["contentSha256"] != binding["contextSha256"]
                    or configuration_digest(iq["context"]) != binding["contextSha256"]
                    or utc(iq["context"]["validFrom"]) > utc(request["windows"]["before"][0])
                    or request["operatorGuidance"] != MonitoringContext.guidance_snapshot(
                        iq["knowledge"], iq["knowledgeStatus"], iq["sourceErrors"])):
                raise ValueError("Owned historical finding and reviewed Utility IQ/procedure binding required")
            for entry in iq["knowledge"]:
                document = entry["document"]
                if entry["status"] == "available":
                    if (document is None or document["utilityId"] != UTILITY
                            or document["approvalVerified"] is not True
                            or any(document[key] != entry[key] for key in ("documentId", "version"))):
                        raise ValueError("Only approved exact-version utility procedures may reach the agent")
                elif document is not None:
                    raise ValueError("Unavailable or unapproved procedure content must not reach the agent")
        body = {"agent_reference": {"type": "agent_reference", "name": "target-cyber-impact",
                                     "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(request)}],
                "store": False, "max_output_tokens": 1600}
        if review_incomplete and request["gaps"]:
            if not self.incomplete_history_agent_version:
                raise ValueError("Incomplete history requires a separately pinned gap-only agent version")
            body["agent_reference"]["version"] = self.incomplete_history_agent_version
        payload = encoded(body).encode()
        if len(payload) > 180_000:
            raise AssessmentUnavailable("Historical packet exceeds the input budget; no truncation fallback")
        return payload

    def evaluate(self, request, *, review_incomplete=False):
        response = self._invoke(self.prepare(request, review_incomplete=review_incomplete))
        try:
            if response["status"] != "completed" or len(response["output"]) != 1:
                raise ValueError("Incomplete impact response")
            output = response["output"][0]
            if (output["type"] != "message" or output["role"] != "assistant"
                    or len(output["content"]) != 1 or output["content"][0]["type"] != "output_text"):
                raise ValueError("Only one literal result without tools is admitted")
            return validate_result(json.loads(output["content"][0]["text"],
                                              parse_constant=invalid_constant,
                                              object_pairs_hook=unique_fields), request)
        except (ValueError, KeyError, TypeError) as error:
            LOG.warning("Historical impact response rejected: responseSha256=%s; validation=%s",
                        configuration_digest(response), str(error)[:200])
            raise AssessmentUnavailable("Invalid historical impact response; no fallback verdict") from error
