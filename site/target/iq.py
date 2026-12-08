"""Scoped context point reads and candidate asset/evidence views; no reasoning or writes."""
from datetime import datetime, timezone
import hashlib
import json
import re

from .case_handoff import canonical_guid, citation, selection_key
from .evidence import UTILITY, utc
from .evidence_query import query_text
from .utility_impact import checked_context

SYSTEM_FIELDS = {"_rid", "_self", "_etag", "_attachments", "_ts"}


class ContextUnavailable(ValueError):
    pass


class AssetNotFound(ValueError):
    pass


def context_version(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", value):
        raise ValueError("An explicit bounded contextVersion is required")
    return value


def asset_identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", value):
        raise ValueError("A bounded asset identifier is required")
    return value


class CosmosContext:
    def __init__(self, container, *, utility=UTILITY):
        self.container = container
        self.utility = asset_identifier(utility)

    def read(self, version, now):
        context_version(version)
        item = self.container.read_item(item=f"context-{version}", partition_key=self.utility)
        if not isinstance(item, dict):
            raise ContextUnavailable("Cosmos context is not an object")
        item = {key: value for key, value in item.items() if key not in SYSTEM_FIELDS}
        document = {key: value for key, value in item.items() if key not in ("id", "sha256")}
        valid_from, _ = checked_context(document, utility=self.utility)
        digest = hashlib.sha256(json.dumps(
            document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        if (item.get("id") != f"context-{version}" or document["version"] != version
                or item.get("sha256") != digest or valid_from > now):
            raise ContextUnavailable("Context identity, hash or effective date differs from the requested version")
        for entity in document["entities"]:
            asset_identifier(entity["id"])
            if not isinstance(entity["label"], str) or not 1 <= len(entity["label"]) <= 200:
                raise ContextUnavailable("Bounded asset labels required")
        return document, digest


class UtilityIQ:
    def __init__(self, context_source, evidence_source, workspace):
        if context_source.utility != UTILITY:
            raise ValueError("The existing asset IQ reader remains scoped to the initial utility")
        self.context_source, self.evidence_source = context_source, evidence_source
        self.workspace = canonical_guid(workspace)

    def asset(self, identifier, version, minutes):
        asset_identifier(identifier)
        context_version(version)
        queries = {family: query_text(family, minutes) for family in ("process", "audit", "health", "hosts")}
        now = datetime.now(timezone.utc)
        document, digest = self.context_source.read(version, now)
        entities = {entity["id"]: entity for entity in document["entities"]}
        if identifier not in entities:
            raise AssetNotFound("Asset is not present in the requested utility context version")
        mappings = [tag for tag in document["tags"] if tag["entity"] == identifier]
        relationships = [relation for relation in document["relationships"]
                         if identifier in (relation["source"], relation["target"])]
        snapshot = self.evidence_source.snapshot(minutes)
        now = datetime.now(timezone.utc)
        if (snapshot["utilityId"] != UTILITY or snapshot["windowMinutes"] != minutes
                or not isinstance(snapshot["records"], list) or len(snapshot["records"]) > 1000
                or not isinstance(snapshot["sourceErrors"], list)
                or not set(snapshot["sourceErrors"]) <= set(queries)):
            raise ContextUnavailable("Evidence scope/window differs from the IQ request")
        points, citations = [], []
        seen = set()
        valid_from = utc(document["validFrom"])
        for record in snapshot["records"]:
            checked = citation(record, self.workspace, now)
            key = selection_key({name: checked["provenance"][name]
                                 for name in ("workspaceId", "table", "recordId")}, self.workspace)
            if key in seen:
                raise ContextUnavailable("Ambiguous source reference in IQ evidence")
            seen.add(key)
            if record["sourceAssetId"] != identifier and not (mappings and record["kind"] == "process"):
                continue
            citations.append(checked)
            if record["kind"] != "process":
                continue
            for tag in mappings:
                points.append({
                    "tag": tag["name"], "value": record["payload"][tag["name"]], "unit": tag["unit"],
                    "observedAt": checked["observedAt"], "ingestedAt": checked["ingestedAt"],
                    "sourceAssetId": checked["sourceAssetId"], "eventId": checked["eventId"],
                    "provenance": checked["provenance"], "freshness": checked["freshness"],
                    "delivery": checked["delivery"], "simulation": True,
                    "mappingStatus": "review-required" if utc(checked["observedAt"]) >= valid_from
                                     else "outside-context-validity",
                })
        points.sort(key=lambda point: (utc(point["observedAt"]), point["eventId"], point["tag"]))
        citations.sort(key=lambda item: (utc(item["observedAt"]), item["eventId"]))
        return {
            "schemaVersion": "1", "utilityId": UTILITY, "generatedAt": now.isoformat(),
            "asset": entities[identifier],
            "context": {"version": version, "contentSha256": digest, "validFrom": document["validFrom"],
                        "source": "CosmosDB/target/context", "submittedReviewState": document["status"],
                        "approvalVerified": False, "activeVersionVerified": False},
            "tagMappings": mappings, "relationships": relationships,
            "relationshipApprovalVerified": False, "history": points, "citations": citations,
            "sourceErrors": snapshot["sourceErrors"],
            "status": "partial" if snapshot["sourceErrors"] else "queried",
            "queryPlan": {"workspaceId": self.workspace, "windowMinutes": minutes,
                          "perFamilyLimit": 250, "ingestionScan": "P1D",
                          "kql": queries},
            "limitations": [
                "Explicit context version only; no active/superseded-version or reviewer-authority proof.",
                "Tag-associated process history and direct relationships are candidates, not approved equipment links.",
                "Bounded returned samples are not complete history; no interpolation or causal correlation is performed.",
                "No native Defender/Perception findings, document retrieval, advice, case writes or equipment controls.",
            ],
        }
