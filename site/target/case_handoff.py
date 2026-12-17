"""Offline source-cited case drafts; no review authorization or external delivery."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import uuid

from .evidence import UTILITY, VM_IDS, bounded_minutes, invalid_constant, normalize

MAX_RECORDS = 100
MAX_INPUT_BYTES = 4 * 1024 * 1024
CUSTOM_SOURCES = {
    "process": "plant", "hmi-audit": "hmi",
    "hmi-health": "hmi", "collection-error": "edge",
}


class SelectionUnavailable(ValueError):
    """Selected evidence no longer exists in the bounded query."""


def selection_key(reference, workspace):
    if (not isinstance(reference, dict) or set(reference) != {"workspaceId", "table", "recordId"}
            or reference["workspaceId"] != workspace
            or reference["table"] not in ("TargetEvidence_CL", "Heartbeat", "Syslog", "Event")
            or not isinstance(reference["recordId"], str)):
        raise ValueError("Exact source reference in the configured workspace required")
    record_id = reference["recordId"]
    if reference["table"] == "TargetEvidence_CL":
        record_id = str(uuid.UUID(record_id))
    elif not re.fullmatch(r"[a-f0-9]{64}", record_id):
        raise ValueError("Native host record reference must match the evidence contract")
    return reference["table"], record_id


def validate_selection(value, workspace):
    fields = {"windowMinutes", "title", "summary", "citations"}
    if (not isinstance(value, dict) or set(value) not in (fields, fields | {"includeImpact"})
            or type(value.get("includeImpact", False)) is not bool):
        raise ValueError("Only a bounded window, title, summary, source references and optional boolean includeImpact are accepted")
    minutes = bounded_minutes(value["windowMinutes"])
    bounded_text(value["title"], 200)
    bounded_text(value["summary"], 2000)
    if not isinstance(value["citations"], list) or not 1 <= len(value["citations"]) <= MAX_RECORDS:
        raise ValueError("Select 1-100 source references")
    keys = [selection_key(item, workspace) for item in value["citations"]]
    if len(set(keys)) != len(keys):
        raise ValueError("Duplicate source citation")
    return minutes, keys


def selected_case_input(value, snapshot, workspace):
    minutes, keys = validate_selection(value, workspace)
    if (snapshot["utilityId"] != UTILITY or snapshot["windowMinutes"] != minutes
            or snapshot["sourceErrors"]):
        raise ValueError("Complete scoped evidence query required")
    available = {}
    for record in snapshot["records"]:
        reference = record["provenance"]
        key = selection_key({name: reference[name] for name in ("workspaceId", "table", "recordId")}, workspace)
        if key in available:
            raise ValueError("Ambiguous source reference in query")
        available[key] = record
    if any(key not in available for key in keys):
        raise SelectionUnavailable("Selected evidence is no longer in this window; refresh and select again")
    return {
        "caseId": str(uuid.uuid4()), "workspaceId": workspace,
        "title": value["title"], "summary": value["summary"],
        "records": [available[key] for key in keys],
    }


def prepare_selection(value, snapshot, workspace, now):
    return build_draft(selected_case_input(value, snapshot, workspace), now)


def canonical_guid(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("Canonical case/workspace GUID required")
    return value


def canonical_evidence_id(value):
    """Collector UUID or Azure Monitor diagnostic SHA-256; not authorization."""
    if isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value):
        return value
    return canonical_guid(value)


def bounded_text(value, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError("Nonempty bounded case title/summary required")
    return value


def citation(record, workspace, now):
    if not isinstance(record, dict):
        raise ValueError("Normalized evidence record required")
    kind = record.get("kind")
    if not isinstance(kind, str):
        raise ValueError("Explicit supported evidence kind required")
    if kind in CUSTOM_SOURCES:
        source, resource = CUSTOM_SOURCES[kind], ""
    elif kind in ("heartbeat", "syslog", "windows-event"):
        resource = record.get("sourceAssetId")
        source = next((role for role, identifier in VM_IDS.items()
                       if isinstance(resource, str) and resource.casefold() == identifier.casefold()), None)
        if source is None:
            raise ValueError("Case citation is outside owned asset scope")
    else:
        raise ValueError("Only supported Monitor/process/HMI evidence can be cited; no finding adapter")
    raw = json.dumps(record.get("payload"), allow_nan=False, separators=(",", ":"))
    checked = normalize([
        record.get("eventId"), record.get("observedAt"), record.get("ingestedAt"),
        source, kind, raw, resource,
    ], workspace, now)
    if (set(record) != set(checked) or any(record.get(key) != checked[key] for key in (
            "schemaVersion", "utilityId", "sourceAssetId", "sourceKind", "provenance"))):
        raise ValueError("Case citation scope/provenance differs from the evidence contract")
    return {key: checked[key] for key in (
        "eventId", "sourceAssetId", "sourceKind", "kind", "observedAt", "ingestedAt",
        "freshness", "delivery", "replayStatus", "provenance",
    )}


def build_draft(request, now):
    if not isinstance(request, dict) or set(request) != {
            "caseId", "workspaceId", "title", "summary", "records"}:
        raise ValueError("Exact case draft input required; approvals/findings are not input fields")
    if not isinstance(now, datetime) or now.tzinfo != timezone.utc:
        raise ValueError("Explicit UTC draft time required")
    workspace = canonical_guid(request["workspaceId"])
    case_id = canonical_guid(request["caseId"])
    title = bounded_text(request["title"], 200)
    summary = bounded_text(request["summary"], 2000)
    records = request["records"]
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError("A case draft requires 1-100 source citations; empty queries are not findings")
    citations, seen = [], set()
    for record in records:
        item = citation(record, workspace, now)
        reference = item["provenance"]
        identifier = (str(uuid.UUID(item["eventId"])) if reference["table"] == "TargetEvidence_CL"
                      else item["eventId"])
        identity = (reference["workspaceId"], reference["table"], identifier)
        if identity in seen:
            raise ValueError("Duplicate source citation")
        seen.add(identity)
        citations.append(item)
    body = {
        "schemaVersion": "1", "utilityId": UTILITY, "caseId": case_id,
        "createdAt": now.isoformat(), "state": "draft",
        "title": title, "summary": summary, "citations": citations,
        "validation": "structure-and-scope-only",
        "sourceAuthenticityVerified": False,
        "humanReview": "required", "assetRelationships": "review-required",
        "utilityImpactAssessment": "not-performed",
        "perceptionFindingVerified": False, "externalSharingAuthorized": False,
        "delivery": "not-performed",
    }
    return seal_draft(body)


def seal_draft(body):
    content = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return {"contentSha256": hashlib.sha256(content).hexdigest(), "draft": body}


def unique_fields(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Duplicate JSON field in case input")
        value[key] = item
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        with args.input.open("rb") as source:
            raw = source.read(MAX_INPUT_BYTES + 1)
        if not 0 < len(raw) <= MAX_INPUT_BYTES:
            raise ValueError("Case input must be nonempty and at most 4 MiB")
        request = json.loads(raw.decode("utf-8"),
                             parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        draft = build_draft(request, datetime.now(timezone.utc))
        content = json.dumps(draft, indent=2, allow_nan=False) + "\n"
        with args.output.open("x", encoding="utf-8") as output:
            output.write(content)
        print("Offline draft saved; source authenticity, human authorization and delivery are not verified.")
    except (ValueError, OSError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
