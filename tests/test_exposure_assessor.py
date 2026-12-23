"""Offline source-contract tests; no deployed agent or live model acceptance."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from target.evidence import UTILITY
from target.exposure_assessor import (
    ExposureAssessor, FAMILIES, SUMMARIES, coverage_gaps, validate_packet,
)
from target.monitoring_foundry import AssessmentUnavailable
from test_monitoring_context import WORKSPACE, sources

CASE = "11111111-1111-4111-8111-111111111111"
EVENT = "22222222-2222-4222-8222-222222222222"
FOREIGN = "33333333-3333-4333-8333-333333333333"


def packet():
    source, *_ = sources()
    return {"utilityId": UTILITY, "caseId": CASE,
            "utilityIQ": source.read_followup_context(UTILITY, 1)["utilityIQ"],
            "evidenceIds": [EVENT],
            "coverage": [{"family": family, "count": 1, "limit": 250,
                          "truncated": False, "lateIngestedRecords": 0}
                         for family in FAMILIES]}


def candidate(value):
    gaps = coverage_gaps(value)
    outcome = ("needs-evidence" if not value["evidenceIds"] or
               any(gap["reason"] == "missing-coverage" for gap in gaps) else
               "reviewed-gaps" if gaps else "no-gap-observed")
    return {"outcome": outcome, "summary": SUMMARIES[outcome],
            "evidenceIds": value["evidenceIds"][:1], "gaps": gaps}


def model(result):
    assessor = ExposureAssessor(
        "https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
        None, agent_version="2", workspace=WORKSPACE)
    calls = []
    def invoke(payload):
        calls.append(json.loads(payload))
        return {"status": "completed", "output": [{"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": json.dumps(result)}]}]}
    assessor._invoke = invoke
    return assessor, calls


def test_exact_followup_packet_pinned_tool_free_and_nonmutating():
    value = packet()
    before = deepcopy(value)
    result = candidate(value)
    assessor, calls = model(result)
    assert validate_packet(value, workspace=WORKSPACE) == value
    assert assessor.evaluate(value) == result and value == before
    body = calls[0]
    assert body["agent_reference"] == {
        "type": "agent_reference", "name": "target-exposure-assessor", "version": "2"}
    assert body["store"] is False and "tools" not in body
    assert body["reasoning"] == {"effort": "medium"} and body["max_output_tokens"] == 8192
    sent = json.loads(body["input"][0]["content"])
    assert sent == {**value, "expectedGaps": result["gaps"], "expectedOutcome": result["outcome"]}
    definition = json.loads((Path(__file__).resolve().parents[1] /
                             "config" / "exposure-assessor-agent.json").read_text())
    assert definition["definition"]["tools"] == []
    assert definition["definition"]["text"]["format"]["strict"] is True


def test_owned_network_hash_citation_is_preserved_in_packet_and_result():
    value = packet()
    value["evidenceIds"].append("a" * 64)
    result = candidate(value)
    result["evidenceIds"] = ["a" * 64]
    assessor, calls = model(result)
    assert assessor.evaluate(value) == result
    assert json.loads(calls[0]["input"][0]["content"])["evidenceIds"] == value["evidenceIds"]


@pytest.mark.parametrize("damage", ["uppercase-hash", "short-hash", "case-hash", "process-bracket-hash"])
def test_security_identifiers_do_not_relax_other_identifier_contracts(damage):
    value = packet()
    if damage == "uppercase-hash":
        value["evidenceIds"] = ["A" * 64]
    elif damage == "short-hash":
        value["evidenceIds"] = ["a" * 63]
    elif damage == "case-hash":
        value["caseId"] = "a" * 64
    else:
        value["coverage"][0]["during"] = {
            "method": "cadence-bounded-bracketing", "complete": True,
            "nominalCadenceSeconds": 10, "maximumGapSeconds": 30,
            "inPhaseSampleCount": 1, "bracketingEventIds": ["a" * 64, EVENT],
            "interpolated": False}
    assessor, calls = model({})
    with pytest.raises(ValueError):
        assessor.evaluate(value)
    assert calls == []


def test_server_supplies_exact_mixed_gaps_and_missing_evidence_conclusion():
    value = packet()
    value["coverage"][0]["during"] = {
        "method": "cadence-bounded-bracketing", "complete": False,
        "nominalCadenceSeconds": 10, "maximumGapSeconds": 30,
        "inPhaseSampleCount": 1, "bracketingEventIds": [FOREIGN, EVENT],
        "interpolated": False}
    value["coverage"] = [record for record in value["coverage"] if record["family"] != "windows"]
    value["coverage"][-1]["lateIngestedRecords"] = 1
    result = candidate(value)
    assessor, calls = model(result)
    assert assessor.evaluate(value) == result
    sent = json.loads(calls[0]["input"][0]["content"])
    assert sent["coverage"] == value["coverage"]
    assert sent["expectedOutcome"] == "needs-evidence"
    assert sent["expectedGaps"] == [
        {"family": "process", "reason": "continuity-unverified", "evidenceIds": [EVENT]},
        {"family": "windows", "reason": "missing-coverage", "evidenceIds": []},
        {"family": "vpn", "reason": "late-ingestion", "evidenceIds": []}]


@pytest.mark.parametrize("key", ["expectedGaps", "expectedOutcome"])
def test_callers_cannot_supply_the_servers_expected_result(key):
    value = packet()
    value[key] = [] if key == "expectedGaps" else "no-gap-observed"
    assessor, calls = model(candidate(value))
    with pytest.raises(ValueError):
        assessor.evaluate(value)
    assert calls == []


@pytest.mark.parametrize("reason", ["unavailable", "unauthorized", "truncated",
                                   "no-records-in-window", "late-ingestion",
                                   "records-not-retained", "continuity-unverified"])
def test_actual_historical_coverage_gaps_only(reason):
    value = packet()
    record = value["coverage"][0]
    if reason in ("unavailable", "unauthorized"):
        value["coverage"][0] = {"family": "process", "status": reason}
    elif reason == "truncated":
        record["truncated"] = True
    elif reason == "no-records-in-window":
        record["count"] = 0
    elif reason == "late-ingestion":
        record["lateIngestedRecords"] = 1
    elif reason == "records-not-retained":
        record["recordsRetained"] = False
    else:
        record["during"] = {"method": "cadence-bounded-bracketing", "complete": False,
            "nominalCadenceSeconds": 10, "maximumGapSeconds": 30, "inPhaseSampleCount": 1,
            "bracketingEventIds": [EVENT, FOREIGN], "interpolated": False}
    result = candidate(value)
    assessor, _ = model(result)
    assert assessor.evaluate(value)["gaps"] == [{"family": "process", "reason": reason,
             "evidenceIds": [EVENT] if reason == "continuity-unverified" else []}]


@pytest.mark.parametrize("empty", ["coverage", "evidenceIds"])
def test_missing_input_discloses_need_not_safety(empty):
    value = packet()
    value[empty] = []
    assessor, _ = model(candidate(value))
    assert assessor.evaluate(value)["outcome"] == "needs-evidence"


@pytest.mark.parametrize("damage", [
    "utility", "iq-utility", "workspace", "unreviewed", "context-utility", "context-hash",
    "configuration-hash", "configuration-version", "duplicate-ids", "non-uuid",
    "foreign-family", "duplicate-family", "count", "bool-count", "limit", "late",
    "status", "extra-key", "byte-budget", "coverage-bound",
])
def test_bad_packets_fail_before_invocation(damage):
    value = packet()
    iq, record = value["utilityIQ"], value["coverage"][0]
    if damage == "utility":
        value["utilityId"] = "foreign-utility"
    elif damage == "iq-utility":
        iq["utilityId"] = "foreign-utility"
    elif damage == "workspace":
        iq["workspaceId"] = FOREIGN
    elif damage == "unreviewed":
        iq["approvalVerified"] = False
    elif damage == "context-utility":
        iq["context"]["utilityId"] = "foreign-utility"
    elif damage == "context-hash":
        iq["context"]["provenance"] += " changed"
    elif damage == "configuration-hash":
        iq["configurationSha256"] = "unknown"
    elif damage == "configuration-version":
        iq["configurationVersion"] = True
    elif damage == "duplicate-ids":
        value["evidenceIds"] *= 2
    elif damage == "non-uuid":
        value["evidenceIds"] = ["invented"]
    elif damage == "foreign-family":
        record["family"] = "foreign-utility"
    elif damage == "duplicate-family":
        value["coverage"][1] = deepcopy(record)
    elif damage == "count":
        record["count"] = 251
    elif damage == "bool-count":
        record["count"] = True
    elif damage == "limit":
        record["limit"] = 500
    elif damage == "late":
        record["lateIngestedRecords"] = 2
    elif damage == "status":
        record["status"] = "safe"
    elif damage == "extra-key":
        value["tools"] = []
    elif damage == "byte-budget":
        iq["limitations"] = ["x" * 60_001]
    else:
        value["coverage"] *= 2
    assessor, calls = model({})
    with pytest.raises(ValueError):
        assessor.evaluate(value)
    assert calls == []


@pytest.mark.parametrize("damage", ["foreign-citation", "foreign-hash-citation", "duplicate-citation",
                                   "vulnerability", "invented-gap", "omitted-gap",
                                   "foreign-gap-citation", "strong-outcome", "empty-citation"])
def test_unsupported_model_claims_and_citations_fail_closed(damage):
    value = packet()
    value["coverage"][0]["truncated"] = True
    result = candidate(value)
    if damage == "foreign-citation":
        result["evidenceIds"] = [FOREIGN]
    elif damage == "foreign-hash-citation":
        result["evidenceIds"] = ["a" * 64]
    elif damage == "duplicate-citation":
        result["evidenceIds"] *= 2
    elif damage == "vulnerability":
        result["vulnerability"] = "Invented"
    elif damage == "invented-gap":
        result["gaps"][0]["reason"] = "exploitable"
    elif damage == "omitted-gap":
        result["gaps"] = []
    elif damage == "foreign-gap-citation":
        result["gaps"][0]["evidenceIds"] = [FOREIGN]
    elif damage == "strong-outcome":
        result.update(outcome="no-gap-observed", summary=SUMMARIES["no-gap-observed"])
    else:
        result["evidenceIds"] = []
    assessor, calls = model(result)
    with pytest.raises(AssessmentUnavailable):
        assessor.evaluate(value)
    assert len(calls) == 1


def test_model_can_explain_reviewed_inventory_and_actual_coverage_in_its_own_words():
    value = packet()
    value["coverage"][0]["truncated"] = True
    result = candidate(value)
    result["summary"] = (
        "Reviewed utility inventory and relationships provide topology context, not observed activity. "
        "Truncated process coverage limits visibility in this bounded historical review; "
        "live access paths, vulnerabilities and current safety remain unverified.")
    assessor, _ = model(result)
    assert assessor.evaluate(value) == result


@pytest.mark.parametrize("summary", ["", "   ", "x" * 1501, "line\nbreak", "tab\ttext",
                                   "control\x00text", None, 123, []])
def test_summary_must_be_bounded_nonempty_single_line_literal_text(summary):
    value = packet()
    result = candidate(value)
    result["summary"] = summary
    assessor, calls = model(result)
    with pytest.raises(AssessmentUnavailable):
        assessor.evaluate(value)
    assert len(calls) == 1


def test_summary_accepts_exact_character_boundary():
    value = packet()
    result = candidate(value)
    result["summary"] = "x" * 1500
    assessor, _ = model(result)
    assert assessor.evaluate(value)["summary"] == result["summary"]


@pytest.mark.parametrize("response", [
    {"status": "completed", "output": [{"type": "function_call", "name": "scan"}]},
    {"status": "incomplete", "output": []},
    {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": "```json\n{}\n```"}]}]},
    {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": '{"outcome":"needs-evidence","outcome":"reviewed-gaps"}'}]}]},
    {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": '{"summary":NaN}'}]}]},
    {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": "x" * 16_001}]}]},
])
def test_literal_json_only_and_tool_refusal(response):
    assessor, _ = model({})
    assessor._invoke = lambda _: response
    with pytest.raises(AssessmentUnavailable):
        assessor.evaluate(packet())
