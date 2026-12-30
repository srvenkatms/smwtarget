"""Read-only selection of gaps in a server-built, historical coverage packet."""
from copy import deepcopy
import json
import re

from .case_handoff import canonical_evidence_id, canonical_guid, unique_fields
from .cyber_impact_contract import SECURITY_FAMILIES, SOURCE_CADENCE_SECONDS, SHORT_WINDOW_MAX_GAP_SECONDS
from .evidence import UTILITY, invalid_constant
from .monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from .reasoning_responses import request_options, response_text
from .utility_config import configuration_digest, encoded, fields, integer, items, text
from .utility_impact import checked_context
from .utility_scope import UTILITY_SYNC, admitted_utility

FAMILIES = ("process", "audit", "health", *SECURITY_FAMILIES)
SUMMARIES = {
    "reviewed-gaps": "Reviewed historical coverage gaps only; no vulnerability or current-safety verdict.",
    "no-gap-observed": "No gap observed in supplied historical coverage only; configuration, vulnerabilities and current safety remain unverified.",
    "needs-evidence": "Additional reviewed coverage evidence is required; no vulnerability or current-safety verdict.",
}
REASONS = ("missing-coverage", "unavailable", "unauthorized", "records-not-retained",
           "truncated", "no-records-in-window", "continuity-unverified", "late-ingestion")


def _ids(value, maximum=64, *, collector_only=False):
    items(value, maximum)
    validate = canonical_guid if collector_only else canonical_evidence_id
    for item in value:
        validate(item)
    if len(value) != len(set(value)):
        raise ValueError("Distinct actual case evidence identifiers required")
    return set(value)


def validate_packet(packet, *, workspace, utility=UTILITY):
    """Validate server attestations, not authenticate client-supplied evidence."""
    try:
        admitted_utility(utility)
        fields(packet, "utilityId caseId utilityIQ coverage evidenceIds")
        canonical_guid(packet["caseId"])
        canonical_guid(workspace)
        cited = _ids(packet["evidenceIds"])
        iq = packet["utilityIQ"]
        if (packet["utilityId"] != utility or iq["utilityId"] != utility
                or iq["workspaceId"] != workspace or iq["approvalVerified"] is not True
                or iq["tool"] != "utility-iq.read-context"
                or iq["source"] not in ("published-configuration", "CosmosDB/target/context")):
            raise ValueError("Owned reviewed Utility IQ required")
        integer(iq["configurationVersion"], 1, 2_147_483_647)
        if (not isinstance(iq["configurationSha256"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", iq["configurationSha256"])
                or iq["context"]["status"] != "approved"
                or iq["contentSha256"] != configuration_digest(iq["context"])):
            raise ValueError("Reviewed configuration version/hash and exact context hash required")
        checked_context(iq["context"], utility=utility)
        items(packet["coverage"], len(FAMILIES))
        seen = set()
        for record in packet["coverage"]:
            if not isinstance(record, dict):
                raise ValueError("Historical coverage object required")
            family = record["family"]
            if family not in FAMILIES or family in seen:
                raise ValueError("Distinct supported historical coverage families required")
            seen.add(family)
            if (record.get("status") in ("unavailable", "unauthorized")
                    or utility == UTILITY_SYNC and family not in ("process", "health")
                    and record.get("status") == "not-configured"):
                fields(record, "family status" + (" recordsRetained" if "recordsRetained" in record else ""))
            else:
                expected = "family count limit truncated lateIngestedRecords"
                expected += "".join(" " + key for key in ("status", "during", "recordsRetained") if key in record)
                fields(record, expected)
                integer(record["count"], 0, 250)
                if type(record["limit"]) is not int or record["limit"] != 250 or type(record["truncated"]) is not bool:
                    raise ValueError("Exact historical coverage limits required")
                integer(record["lateIngestedRecords"], 0, record["count"])
                if "status" in record:
                    expected_status = ("partial" if record["truncated"] else
                                       "records-returned" if record["count"] else "no-records-in-window")
                    if family not in SECURITY_FAMILIES or record["status"] != expected_status:
                        raise ValueError("Historical security coverage status differs")
                if "during" in record:
                    during = record["during"]
                    fields(during, "method complete nominalCadenceSeconds maximumGapSeconds inPhaseSampleCount bracketingEventIds interpolated")
                    if (family not in ("process", "health")
                            or during["method"] != "cadence-bounded-bracketing"
                            or type(during["complete"]) is not bool or during["interpolated"] is not False
                            or type(during["nominalCadenceSeconds"]) is not int
                            or during["nominalCadenceSeconds"] != SOURCE_CADENCE_SECONDS):
                        raise ValueError("Actual bounded bracketing coverage required")
                    integer(during["maximumGapSeconds"], 1, SHORT_WINDOW_MAX_GAP_SECONDS)
                    integer(during["inPhaseSampleCount"], 0, record["count"])
                    bracket = _ids(during["bracketingEventIds"], 2, collector_only=True)
                    if len(bracket) not in (0, 2) or during["complete"] and len(bracket) != 2:
                        raise ValueError("Complete coverage requires two actual bracketing events")
            if "recordsRetained" in record and type(record["recordsRetained"]) is not bool:
                raise ValueError("Explicit retention state required")
        if len(encoded(packet).encode("utf-8")) > 60_000:
            raise ValueError("Exposure packet exceeds byte budget; no truncation")
        return deepcopy(packet)
    except (KeyError, TypeError, OverflowError, RecursionError) as error:
        raise ValueError("Invalid exposure packet") from error


def coverage_gaps(packet):
    """One bounded, literal gap per family; absent data is never a safety finding."""
    records = {record["family"]: record for record in packet["coverage"]}
    gaps = []
    for family in FAMILIES:
        record = records.get(family)
        reason = None
        if record is None:
            reason = "missing-coverage"
        elif record.get("status") in ("unavailable", "unauthorized"):
            reason = record["status"]
        elif record.get("status") == "not-configured":
            reason = "missing-coverage"
        elif record.get("recordsRetained") is False:
            reason = "records-not-retained"
        elif record["truncated"]:
            reason = "truncated"
        elif not record["count"]:
            reason = "no-records-in-window"
        elif "during" in record and not record["during"]["complete"]:
            reason = "continuity-unverified"
        elif record["lateIngestedRecords"]:
            reason = "late-ingestion"
        if reason:
            brackets = record.get("during", {}).get("bracketingEventIds", []) if record else []
            gaps.append({"family": family, "reason": reason,
                         "evidenceIds": [item for item in brackets if item in packet["evidenceIds"]]})
    return gaps


def coverage_outcome(packet, gaps):
    return ("needs-evidence" if not packet["evidenceIds"] or
            any(item["reason"] == "missing-coverage" for item in gaps) else
            "reviewed-gaps" if gaps else "no-gap-observed")


def validate_result(result, packet):
    fields(result, "outcome summary evidenceIds gaps")
    outcome = result["outcome"]
    if not isinstance(outcome, str) or outcome not in SUMMARIES:
        raise ValueError("Only supported coverage conclusions are permitted")
    text(result["summary"], 1500)
    cited = _ids(result["evidenceIds"])
    if not cited <= set(packet["evidenceIds"]):
        raise ValueError("Exposure citation outside the actual case packet")
    items(result["gaps"], len(FAMILIES))
    expected = coverage_gaps(packet)
    # Exact server-derived gaps prevent invented findings, selective omission and
    # family-specific attribution of unrelated trigger evidence.
    if result["gaps"] != expected:
        raise ValueError("Exposure gaps must preserve exact historical coverage and bracket citations")
    expected_outcome = coverage_outcome(packet, expected)
    if outcome != expected_outcome or outcome != "needs-evidence" and not cited:
        raise ValueError("Exposure conclusion exceeds supplied coverage/evidence")
    return deepcopy(result)


class ExposureAssessor(FoundryAssessor):
    def prepare(self, packet):
        packet = validate_packet(packet, workspace=self.workspace, utility=self.utility)
        gaps = coverage_gaps(packet)
        model_packet = {**packet, "expectedGaps": gaps,
                        "expectedOutcome": coverage_outcome(packet, gaps)}
        body = {"agent_reference": {"type": "agent_reference", "name": "target-exposure-assessor",
                                    "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(model_packet)}],
                "store": False, **request_options(agent_reference=True)}
        payload = encoded(body).encode("utf-8")
        if len(payload) > 64_000:
            raise AssessmentUnavailable("Exposure input exceeds byte budget; no truncation fallback")
        return payload

    def evaluate(self, packet):
        payload = self.prepare(packet)
        # Validate against the exact immutable snapshot sent to Foundry.
        snapshot = json.loads(json.loads(payload)["input"][0]["content"])
        del snapshot["expectedGaps"], snapshot["expectedOutcome"]
        response = self._invoke(payload)
        try:
            raw = response_text(response, expected_agent=json.loads(payload).get("agent_reference"))
            if not isinstance(raw, str) or len(raw.encode("utf-8")) > 16_000:
                raise ValueError("Exposure result exceeds byte budget")
            result = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            return validate_result(result, snapshot)
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError) as error:
            raise AssessmentUnavailable("Invalid Exposure response; no substitute finding or automatic retry") from error
