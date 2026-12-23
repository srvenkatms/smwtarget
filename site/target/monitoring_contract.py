"""MON-01 contracts only: no queries, evaluation, notification or runtime activation."""
from copy import deepcopy
from datetime import timedelta
import re
from typing import Literal, NotRequired, TypedDict

from .case_handoff import canonical_guid, selection_key
from .evidence import METRICS, utc
from .utility_config import (
    configuration_digest, encoded, fields, identifier, integer, items, number, text,
    validate_configuration,
)


class ContextReference(TypedDict):
    version: str
    status: Literal["reviewed", "missing", "stale", "unreviewed"]
    contentSha256: str | None


class SourceReference(TypedDict):
    workspaceId: str
    table: Literal["TargetEvidence_CL"]
    recordId: str


class Observation(TypedDict):
    id: str
    assetId: str
    tag: str
    unit: str
    value: int | float
    observedAt: str
    ingestedAt: str
    quality: Literal["good", "uncertain", "bad"]
    provenance: SourceReference


class EvaluationInput(TypedDict):
    schemaVersion: Literal["1"]
    utilityId: str
    evaluationId: str
    configurationVersion: int
    configurationSha256: str
    evaluatedAt: str
    windowStart: str
    windowEnd: str
    context: ContextReference
    evidenceStatus: Literal["complete", "partial", "unavailable"]
    observations: list[Observation]
    allowedTools: list[str]
    knowledgeStatus: NotRequired[Literal["complete", "partial", "unavailable", "not-required"]]


class EvidenceGap(TypedDict):
    code: Literal["context-missing", "context-stale", "context-unreviewed",
                  "evidence-partial", "evidence-unavailable", "no-monitored-measurements",
                  "reading-missing", "reading-stale", "reading-uncertain", "reading-bad",
                  "knowledge-partial", "knowledge-unavailable"]
    assetId: str | None
    tag: str | None


class EvaluationResult(TypedDict):
    schemaVersion: Literal["1"]
    utilityId: str
    evaluationId: str
    configurationVersion: int
    configurationSha256: str
    outcome: Literal["no-concern", "potential-concern", "insufficient-evidence"]
    severity: Literal["none", "low", "medium", "high", "critical"]
    summary: str
    evidenceIds: list[str]
    gaps: list[EvidenceGap]


READ_TOOLS = ["utility-iq.read-context"]


def _sha256(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("An exact SHA-256 reference is required")


def _measurements(configuration):
    return {(asset["id"], limit["tag"]): limit
            for asset in configuration["assets"] for limit in asset["limits"]}


def validate_input(value, utility, *, configuration, configuration_version, workspace) -> EvaluationInput:
    """Bind to a trusted published snapshot supplied by the caller, never a draft.

    The future authenticated adapter must prove publication, reviewed context and
    source mappings. Fields in an incoming packet are not proof of that authority.
    """
    configuration = validate_configuration(configuration, utility)
    integer(configuration_version, 1, 2_147_483_647)
    canonical_guid(workspace)
    expected = ("schemaVersion utilityId evaluationId configurationVersion configurationSha256 "
                "evaluatedAt windowStart windowEnd context evidenceStatus observations allowedTools")
    fields(value, expected + (" knowledgeStatus" if isinstance(value, dict) and "knowledgeStatus" in value else ""))
    if value["schemaVersion"] != "1" or value["utilityId"] != utility:
        raise ValueError("Evaluation must match the assigned utility and schema")
    canonical_guid(value["evaluationId"])
    integer(value["configurationVersion"], 1, 2_147_483_647)
    if (value["configurationVersion"] != configuration_version
            or value["configurationSha256"] != configuration_digest(configuration)):
        raise ValueError("Evaluation differs from the selected published configuration")
    now, start, end = (utc(value[key]) for key in ("evaluatedAt", "windowStart", "windowEnd"))
    if end != now or start != end - timedelta(minutes=configuration["monitoring"]["trendMinutes"]):
        raise ValueError("Evaluation window must match the configured trend window and evaluation time")
    if value["allowedTools"] != READ_TOOLS:
        raise ValueError("Only the scoped read-only Utility IQ tool contract is permitted")
    context = value["context"]
    fields(context, "version status contentSha256")
    if (context["version"] != configuration["contextVersion"]
            or context["status"] not in ("reviewed", "missing", "stale", "unreviewed")):
        raise ValueError("Explicit selected context version and availability required")
    if context["status"] == "missing":
        if context["contentSha256"] is not None:
            raise ValueError("Missing context cannot claim content")
    else:
        _sha256(context["contentSha256"])
    if value["evidenceStatus"] not in ("complete", "partial", "unavailable"):
        raise ValueError("Explicit evidence query completeness required")
    knowledge = value.get("knowledgeStatus", "not-required")
    if (configuration["playbooks"] and knowledge not in ("complete", "partial", "unavailable")
            or not configuration["playbooks"] and knowledge != "not-required"):
        raise ValueError("Explicit knowledge coverage matching the assigned procedures is required")
    measurements, ids, references = _measurements(configuration), set(), set()
    observations = items(value["observations"], 512)
    if value["evidenceStatus"] == "unavailable" and observations:
        raise ValueError("Unavailable evidence cannot contain readings")
    for observation in observations:
        fields(observation, "id assetId tag unit value observedAt ingestedAt quality provenance")
        key = identifier(observation["id"])
        asset, tag = observation["assetId"], observation["tag"]
        identifier(asset)
        if not isinstance(tag, str) or (asset, tag) not in measurements or key in ids:
            raise ValueError("Unique observations for configured utility measurements required")
        ids.add(key)
        if (observation["unit"] != measurements[asset, tag]["unit"]
                or observation["quality"] not in ("good", "uncertain", "bad")):
            raise ValueError("Measurement units and explicit quality must match the contract")
        numeric = number(observation["value"])
        _, low, high = METRICS[tag]
        if observation["quality"] == "good" and (
                not low <= numeric <= high
                or tag in ("Mode", "PumpState", "PumpOverride") and numeric not in (0, 1)):
            raise ValueError("Good readings must match the supported physical measurement range")
        observed, ingested = utc(observation["observedAt"]), utc(observation["ingestedAt"])
        if not start <= observed <= end or not observed <= ingested <= now:
            raise ValueError("Reading times must be ordered within the admitted UTC window")
        reference = observation["provenance"]
        selected = selection_key(reference, workspace)
        if reference["table"] != "TargetEvidence_CL":
            raise ValueError("Process measurements require the process evidence table")
        canonical_guid(reference["recordId"])
        identity = (*selected, asset, tag)
        if identity in references:
            raise ValueError("Duplicate source measurement")
        references.add(identity)
    if len(encoded(value).encode("utf-8")) > 512_000:
        raise ValueError("Evaluation input exceeds its bounded contract")
    return deepcopy(value)


def evidence_gaps(value: EvaluationInput, configuration) -> list[EvidenceGap]:
    """Derive coverage gaps from a validated packet; this does not evaluate limits."""
    gaps = []
    def add(code, asset=None, tag=None):
        gaps.append({"code": code, "assetId": asset, "tag": tag})
    if value["context"]["status"] != "reviewed":
        add("context-" + value["context"]["status"])
    if value["evidenceStatus"] != "complete":
        add("evidence-" + value["evidenceStatus"])
    if value.get("knowledgeStatus", "not-required") in ("partial", "unavailable"):
        add("knowledge-" + value["knowledgeStatus"])
    measurements = _measurements(configuration)
    if not measurements:
        add("no-monitored-measurements")
    latest = {}
    for observation in value["observations"]:
        key = observation["assetId"], observation["tag"]
        previous = latest.get(key)
        # Equal-time conflicting samples are not resolved by list order.
        if previous is None or utc(observation["observedAt"]) > utc(previous["observedAt"]):
            latest[key] = observation
    for asset, tag in sorted(measurements):
        observation = latest.get((asset, tag))
        if observation is None:
            add("reading-missing", asset, tag)
            continue
        same_time = [item for item in value["observations"]
                     if (item["assetId"], item["tag"], utc(item["observedAt"]))
                     == (asset, tag, utc(observation["observedAt"]))]
        if len({(item["value"], item["quality"]) for item in same_time}) > 1:
            add("reading-uncertain", asset, tag)
        elif observation["quality"] != "good":
            add("reading-" + observation["quality"], asset, tag)
        age = (utc(value["evaluatedAt"]) - utc(observation["observedAt"])).total_seconds()
        if age > configuration["monitoring"]["freshnessSeconds"]:
            add("reading-stale", asset, tag)
    return gaps


def _fresh_observations(value: EvaluationInput, configuration) -> list[Observation]:
    gaps = evidence_gaps(value, configuration)
    if any(item["code"].startswith("context-") for item in gaps):
        return []
    excluded = {(item["assetId"], item["tag"]) for item in gaps
                if item["code"] in ("reading-uncertain", "reading-bad")}
    now = utc(value["evaluatedAt"])
    fresh = []
    for observation in value["observations"]:
        key = observation["assetId"], observation["tag"]
        age = (now - utc(observation["observedAt"])).total_seconds()
        same_time = [item for item in value["observations"]
                     if (item["assetId"], item["tag"], utc(item["observedAt"]))
                     == (*key, utc(observation["observedAt"]))]
        if (key not in excluded and observation["quality"] == "good"
                and 0 <= age <= configuration["monitoring"]["freshnessSeconds"]
                and len({(item["value"], item["quality"]) for item in same_time}) == 1):
            fresh.append(deepcopy(observation))
    return fresh


def concern_observations(value: EvaluationInput, configuration) -> list[Observation]:
    """Find trustworthy limit breaches without treating other coverage as complete."""
    measurements = _measurements(configuration)
    return [item for item in _fresh_observations(value, configuration)
            if not measurements[item["assetId"], item["tag"]]["minimum"]
            <= item["value"] <= measurements[item["assetId"], item["tag"]]["maximum"]]


def assessment_permitted(value: EvaluationInput, configuration) -> bool:
    return not evidence_gaps(value, configuration) or bool(concern_observations(value, configuration))


def validate_result(value, request, utility, *, configuration, configuration_version, workspace) -> EvaluationResult:
    """Validate a candidate result, not its factual reasoning or notification authority."""
    request = validate_input(request, utility, configuration=configuration,
                             configuration_version=configuration_version, workspace=workspace)
    fields(value, "schemaVersion utilityId evaluationId configurationVersion configurationSha256 "
           "outcome severity summary evidenceIds gaps")
    for key in ("schemaVersion", "utilityId", "evaluationId", "configurationVersion", "configurationSha256"):
        if type(value[key]) is not type(request[key]) or value[key] != request[key]:
            raise ValueError("Result identity or published configuration differs from its evaluation")
    text(value["summary"], 2000)
    if value["outcome"] not in ("no-concern", "potential-concern", "insufficient-evidence"):
        raise ValueError("Explicit supported monitoring outcome required")
    gaps = evidence_gaps(request, configuration)
    if encoded(value["gaps"]) != encoded(gaps):
        raise ValueError("Result must preserve all derived evidence/context gaps")
    references = items(value["evidenceIds"], 512)
    for reference in references:
        identifier(reference)
    if len(set(references)) != len(references):
        raise ValueError("Duplicate result citation")
    available = {item["id"]: item for item in request["observations"]}
    if any(reference not in available for reference in references):
        raise ValueError("Results may cite only admitted utility evidence")
    if value["outcome"] == "potential-concern":
        if value["severity"] not in ("low", "medium", "high", "critical") or not references:
            raise ValueError("A preliminary concern needs severity and cited evidence; gaps alone are not a concern")
        if gaps:
            cited = set(references)
            if (not cited.intersection(item["id"] for item in concern_observations(request, configuration))
                    or not cited.issubset(item["id"] for item in _fresh_observations(request, configuration))):
                raise ValueError("An incomplete assessment needs fresh unambiguous citations and a limit breach")
    elif value["severity"] != "none":
        raise ValueError("Only a preliminary concern may claim operational severity")
    if value["outcome"] == "no-concern":
        if gaps:
            raise ValueError("Missing, stale, uncertain or incomplete evidence cannot imply no concern")
        if concern_observations(request, configuration):
            raise ValueError("Fresh out-of-limit observations cannot imply no concern")
        covered = {(available[key]["assetId"], available[key]["tag"]) for key in references
                   if available[key]["quality"] == "good"
                   and (utc(request["evaluatedAt"]) - utc(available[key]["observedAt"])).total_seconds()
                   <= configuration["monitoring"]["freshnessSeconds"]}
        if covered != set(_measurements(configuration)):
            raise ValueError("No-concern requires fresh citations for every monitored measurement")
    return deepcopy(value)
