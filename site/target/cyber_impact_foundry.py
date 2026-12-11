"""Separate immutable cyber-impact prompt agent; no scheduled-monitoring schema reuse."""
import json

from .case_handoff import unique_fields
from .cyber_impact_contract import validate_result
from .evidence import UTILITY, invalid_constant
from .monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from .utility_config import encoded


class CyberImpactAssessor(FoundryAssessor):
    def evaluate(self, request):
        if (request["utilityId"] != UTILITY or request["binding"]["workspaceId"] != self.workspace
                or request["gaps"]):
            raise ValueError("Incomplete historical evidence must not invoke a paid agent")
        body = {"agent_reference": {"type": "agent_reference", "name": "target-cyber-impact",
                                     "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(request)}],
                "store": False, "max_output_tokens": 1600}
        payload = encoded(body).encode()
        if len(payload) > 180_000:
            raise AssessmentUnavailable("Historical packet exceeds the input budget; no truncation fallback")
        response = self._invoke(payload)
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
            raise AssessmentUnavailable("Invalid historical impact response; no fallback verdict") from error
