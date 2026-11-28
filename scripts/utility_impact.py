"""Offline case-bound process impact drafts; no approved impact or cyber verdict."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

from publish_context import validate

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "site"))
from target.case_handoff import MAX_INPUT_BYTES, build_draft, seal_draft, unique_fields
from target.evidence import METRICS, invalid_constant, utc
from target.registers import MAP, SCALE

# Version-one demo alert bounds, not drinking-water standards or operating advice.
DEMO_BOUNDS = {"TankLevelPct": (10, 95), "ClResidual": (0.2, 4)}
TAG_TYPES = {"TankLevelPct": "Tank", "ClResidual": "Tank", "PumpState": "Pump"}


def checked_context(context):
    if not isinstance(context, dict):
        raise ValueError("Versioned utility context object required")
    validate(context)
    if context["status"] not in ("review-required", "approved"):
        raise ValueError("Explicit context review state required")
    if context["status"] == "approved":
        validate(context, approved=True)
    elif context["approvedBy"] is not None or context["approvalReference"] is not None:
        raise ValueError("Unreviewed context cannot carry approval claims")
    if (not isinstance(context["provenance"], str) or len(context["provenance"]) > 1000
            or len(context["entities"]) > 64 or len(context["relationships"]) > 128
            or len(context["tags"]) > 64):
        raise ValueError("Context exceeds bounded draft limits")
    valid_from = utc(context["validFrom"])
    entities = {entity["id"]: entity["type"] for entity in context["entities"]}
    tags = {}
    for tag in context["tags"]:
        name = tag["name"]
        if (name not in TAG_TYPES or tag["register"] != MAP[name]
                or type(tag["scale"]) is not int or tag["scale"] != SCALE
                or tag["unit"] != METRICS[name][0]
                or entities[tag["entity"]] != TAG_TYPES[name]):
            raise ValueError("Context tag must match the supported register, unit and entity type")
        tags[name] = tag["entity"]
    return valid_from, tags


def build_impact_draft(request, context, now):
    packet = build_draft(request, now)
    valid_from, mappings = checked_context(context)
    if valid_from > now:
        raise ValueError("Future-effective context is not applicable to this draft")
    context_hash = hashlib.sha256(json.dumps(
        context, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    observations = []
    for record, reference in zip(request["records"], packet["draft"]["citations"]):
        if record["kind"] != "process":
            continue
        for tag, (low, high) in DEMO_BOUNDS.items():
            value = record["payload"][tag]
            mapping_status = ("outside-context-validity" if utc(reference["observedAt"]) < valid_from
                              else "review-required" if tag in mappings else "missing-mapping")
            observations.append({
                "eventId": reference["eventId"], "provenance": reference["provenance"],
                "sourceAssetId": reference["sourceAssetId"], "observedAt": reference["observedAt"],
                "freshness": reference["freshness"], "delivery": reference["delivery"],
                "tag": tag, "value": value, "unit": METRICS[tag][0],
                "demoBounds": {"minimum": low, "maximum": high},
                "condition": "below-demo-bound" if value < low else "above-demo-bound" if value > high
                             else "within-demo-bounds",
                "candidateEntityId": mappings.get(tag) if mapping_status == "review-required" else None,
                "mappingStatus": mapping_status, "simulation": True,
            })
    current = any(item["freshness"] == "fresh" and item["delivery"] == "timely"
                  for item in observations)
    assessment = {
        "schemaVersion": "1", "state": "draft", "method": "deterministic-demo-bounds-v1",
        "boundsReference": {"file": "infra/data.bicep", "resource": "target-process-bounds"},
        "context": {"utilityId": context["utilityId"], "version": context["version"],
                    "contentSha256": context_hash, "validFrom": context["validFrom"],
                    "provenance": context["provenance"], "submittedReviewState": context["status"],
                    "approvalVerified": False, "sourceAuthenticityVerified": False},
        "observations": observations,
        "processCoverage": "available-for-review" if current else "historical-or-delayed-only"
                           if observations else "no-process-evidence",
        "confirmedUtilityImpact": False, "cyberCausation": "not-established",
        "drinkingWaterSafety": "not-assessed", "equipmentHealth": "not-assessed",
        "humanReview": "required",
        "limitations": [
            "Demo bounds identify observed simulated conditions, not confirmed operational harm.",
            "Context approval fields and hashes do not establish reviewer authority or source authenticity.",
            "Candidate equipment mappings require independent review; one version is not supersession proof.",
            "Historical/delayed data is not current plant status; an HMI intent is not process readback.",
            "No Perception finding, causal attribution, operating instruction or external delivery is produced.",
        ],
    }
    body = packet["draft"]
    body["schemaVersion"] = "2"
    body["utilityImpactAssessment"] = assessment
    return seal_draft(body)


def read_input(path):
    with path.open("rb") as source:
        raw = source.read(MAX_INPUT_BYTES + 1)
    if not 0 < len(raw) <= MAX_INPUT_BYTES:
        raise ValueError("Each input must be nonempty and at most 4 MiB")
    return json.loads(raw.decode("utf-8"), parse_constant=invalid_constant,
                      object_pairs_hook=unique_fields)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--context", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        packet = build_impact_draft(read_input(args.input), read_input(args.context),
                                    datetime.now(timezone.utc))
        with args.output.open("x", encoding="utf-8") as output:
            output.write(json.dumps(packet, indent=2, allow_nan=False) + "\n")
        print("Impact draft saved; mappings, source authenticity and operational impact require review.")
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
