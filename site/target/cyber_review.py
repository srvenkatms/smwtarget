"""Manual native-export review gate; no native invocation or impact dispatch."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import re
import uuid

from .case_handoff import canonical_guid
from .evidence import UTILITY, utc
from .monitoring_state import WorkflowCapacity
from .utility_config import configuration_approval_mode, configuration_digest, encoded, fields, integer, items, text, validate_configuration
from .authorization import assignment_principal, SELF_APPROVAL


class CyberReviewDenied(RuntimeError):
    pass


class CyberReviewConflict(RuntimeError):
    """A user revision conflict, not a retryable Cosmos ETag conflict."""


class CyberReviewNotFound(LookupError):
    pass


def checked_assignments(value):
    if not isinstance(value, dict) or not value:
        raise ValueError("Explicit cyber-review assignments required")
    result = {}
    for actor, bindings in value.items():
        assignment_principal(actor)
        if not isinstance(bindings, dict) or set(bindings) != {UTILITY}:
            raise ValueError("Cyber review is restricted to the initial Target utility")
        permissions = bindings[UTILITY]
        if (not isinstance(permissions, list) or not permissions or "view" not in permissions
                or any(not isinstance(item, str) or item not in ("view", "submit", "review", "review-own", "coach",
                       "coordinate-view", "coordinate", "coordinate-review", "coordinate-agent")
                       for item in permissions) or len(set(permissions)) != len(permissions)):
            raise ValueError("Explicit supported cyber-review permissions required")
        if "review-own" in permissions and "review" not in permissions:
            raise ValueError("Self-review requires explicit review authority")
        if any(item in permissions for item in ("coordinate", "coordinate-review", "coordinate-agent")) and "coordinate-view" not in permissions:
            raise ValueError("Coordination writes require explicit coordinate-view authority")
        result[actor] = {UTILITY: tuple(permissions)}
    return result


class CyberReview:
    def __init__(self, store, context, *, clock=None):
        if store.document_id != "cyber-review":
            raise ValueError("Cyber review cannot write the scheduled monitoring document")
        self.store, self.context = store, context
        self.workspace = canonical_guid(context.workspace)
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def _scope(self, version):
        joined = self.context.read_binding(UTILITY, version)
        published = joined["configuration"]
        policy = validate_configuration(published["configuration"], UTILITY)
        reference = joined["context"]["reference"]
        for actor in ("author", "approver", "publishedBy"):
            canonical_guid(published[actor])
        if (joined["utilityId"] != UTILITY or published["utilityId"] != UTILITY
                or type(published["version"]) is not int or published["version"] != version
                or published["contentSha256"] != configuration_digest(policy)
                or configuration_approval_mode(published["author"], published["approver"], published)
                   != joined.get("configurationApprovalMode", "independent")
                or joined["context"]["approvalVerified"] is not True
                or reference["status"] != "reviewed" or reference["version"] != policy["contextVersion"]
                or not isinstance(reference["contentSha256"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", reference["contentSha256"])):
            raise CyberReviewDenied("Approved published policy and pinned reviewed context are required")
        assets = {asset["id"]: asset for asset in policy["assets"]}
        if assets.get("hmi-01", {}).get("type") != "HMI":
            raise CyberReviewDenied("Configure the actual hmi-01 source in the reviewed policy")
        # A reviewed relationship path admits association, never cyber causation.
        reviewed = {(link["source"], link["type"], link["target"])
                    for link in joined["context"]["relationships"]}
        links = [(link["source"], link["target"]) for link in policy["relationships"]
                 if (link["source"], link["type"], link["target"]) in reviewed]
        reachable = {"hmi-01"}
        for _ in assets:
            before = len(reachable)
            for source, target in links:
                if source in reachable or target in reachable:
                    reachable.update((source, target))
            if len(reachable) == before:
                break
        reachable -= {gap["assetId"] for gap in joined["mappingGaps"]}
        binding = {"workspaceId": self.workspace, "configurationVersion": version,
                   "configurationSha256": published["contentSha256"],
                   "contextVersion": reference["version"], "contextSha256": reference["contentSha256"]}
        return assets, reachable, binding

    def _binding(self, version, asset_ids):
        assets, reachable, binding = self._scope(version)
        if (not asset_ids or len(set(asset_ids)) != len(asset_ids)
                or any(asset not in assets or not assets[asset]["limits"] for asset in asset_ids)):
            raise CyberReviewDenied("Select unique monitored assets from the reviewed policy")
        if any(asset not in reachable for asset in asset_ids):
            raise CyberReviewDenied("Every selected asset requires a reviewed relationship path from hmi-01 and complete tag mappings")
        return binding

    def configuration(self, version):
        integer(version, 1, 2_147_483_647)
        assets, reachable, binding = self._scope(version)
        eligible = [deepcopy(asset) for key, asset in sorted(assets.items())
                    if key in reachable and asset["limits"]]
        if not eligible:
            raise CyberReviewDenied("No monitored assets have a reviewed HMI relationship path")
        return {"utilityId": UTILITY, **binding, "assets": eligible}

    def _packet(self, value):
        fields(value, "sentinelIncidentId defenderIncidentId nativeSessionId activityStart activityEnd "
               "reportMarkdown assetIds configurationVersion")
        canonical_guid(value["sentinelIncidentId"])
        text(value["defenderIncidentId"], 128)
        text(value["nativeSessionId"], 128)
        report = value["reportMarkdown"]
        if (not isinstance(report, str) or not report.strip()
                or len(report.encode("utf-8")) > 64000
                or any(ord(char) < 32 and char not in "\r\n\t" for char in report)):
            raise ValueError("A native Markdown export up to 64000 UTF-8 bytes is required")
        start, end, now = utc(value["activityStart"]), utc(value["activityEnd"]), self.clock()
        if (not isinstance(now, datetime) or now.utcoffset() != timedelta(0)
                or not now - timedelta(days=30) <= start <= end <= now
                or end - start > timedelta(hours=1)):
            raise ValueError("An actual incident activity window up to one hour, within the last 30 days, is required")
        integer(value["configurationVersion"], 1, 2_147_483_647)
        assets = items(value["assetIds"], 16)
        for asset in assets:
            text(asset, 64)
        binding = self._binding(value["configurationVersion"], assets)
        return {**deepcopy(value), "assetIds": sorted(assets), "binding": binding,
                "reportSha256": hashlib.sha256(report.encode("utf-8")).hexdigest()}

    def read(self, case_id):
        canonical_guid(case_id)
        cases = self.store.read_existing(UTILITY)["cases"]
        if case_id not in cases:
            raise CyberReviewNotFound("The requested case has not been submitted")
        return deepcopy(cases[case_id])

    def submit(self, actor, expected_revision, value):
        canonical_guid(actor)
        integer(expected_revision, 0, 2_147_483_647)
        packet = self._packet(value)
        case_id, now = packet["sentinelIncidentId"], self.clock().isoformat()
        digest = configuration_digest(packet)

        def save(state):
            case = state["cases"].get(case_id)
            if (case["revision"] if case else 0) != expected_revision:
                raise CyberReviewConflict("Case revision changed; reload before submitting")
            if case and case["versions"][-1]["packetSha256"] == digest:
                return
            if case is None:
                case = {"id": case_id, "utilityId": UTILITY, "revision": 0,
                        "versions": [], "review": None, "handoff": None, "audit": []}
                state["cases"][case_id] = case
            if len(case["versions"]) >= 8 or len(case["audit"]) >= 32:
                raise WorkflowCapacity("Case history is full; nothing was evicted")
            case["versions"].append({"version": len(case["versions"]) + 1, "packet": packet,
                                     "packetSha256": digest, "submittedBy": actor, "submittedAt": now})
            case["revision"] += 1
            case["review"], case["handoff"] = None, None
            case["audit"].append({"action": "submit", "actor": actor, "at": now,
                                  "packetSha256": digest})
        saved = self.store.mutate(UTILITY, save)
        return deepcopy(saved["cases"][case_id])

    def review(self, case_id, actor, expected_revision, packet_sha256, decision, note, source_checked,
               *, allow_self_approval=False):
        canonical_guid(case_id)
        canonical_guid(actor)
        integer(expected_revision, 1, 2_147_483_647)
        if not isinstance(packet_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", packet_sha256):
            raise ValueError("An exact report-packet hash is required")
        if decision not in ("approve", "reject") or type(source_checked) is not bool:
            raise ValueError("An explicit review decision and native-source attestation are required")
        text(note, 2000)
        current = self.read(case_id)
        selected = current["versions"][-1]
        if (current["revision"] != expected_revision or selected["packetSha256"] != packet_sha256):
            raise CyberReviewConflict("Selected report version changed; reload before reviewing")
        if type(allow_self_approval) is not bool:
            raise ValueError("Explicit server-side self-review authorization required")
        if actor == selected["submittedBy"] and not allow_self_approval:
            raise CyberReviewDenied("The report submitter cannot perform its independent human review")
        if current["review"] is not None:
            raise CyberReviewConflict("This version already has a decision; submit a revised report for another review")
        if decision == "approve":
            if not source_checked:
                raise CyberReviewDenied("Verify the actual incident, native session, export and mapping before approval")
            packet = selected["packet"]
            if self._binding(packet["configurationVersion"], packet["assetIds"]) != packet["binding"]:
                raise CyberReviewDenied("Pinned source context changed; submit the report against the new binding")
        now = self.clock().isoformat()

        def record(state):
            case = state["cases"][case_id]
            latest = case["versions"][-1]
            if case["revision"] != expected_revision or latest["packetSha256"] != packet_sha256:
                raise CyberReviewConflict("Selected report version changed during review")
            if len(case["audit"]) >= 32:
                raise WorkflowCapacity("Case review history is full; nothing was evicted")
            if case["review"] is not None:
                raise CyberReviewConflict("This version already has a decision; submit a revised report for another review")
            case["review"] = {"decision": decision, "reviewer": actor, "reviewedAt": now,
                              "packetSha256": packet_sha256, "note": note,
                              **({"approvalMode": SELF_APPROVAL} if actor == latest["submittedBy"] else {}),
                              "nativeSourceCheckedByReviewer": source_checked,
                              "verificationMethod": "human-attestation-not-api-verification"}
            case["handoff"] = ({"id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{UTILITY}/{case_id}/{packet_sha256}")),
                                "status": "ready-not-dispatched", "packetSha256": packet_sha256}
                               if decision == "approve" else None)
            case["revision"] += 1
            case["audit"].append({"action": decision, "actor": actor, "at": now,
                                  "packetSha256": packet_sha256, "note": note,
                                  **({"approvalMode": SELF_APPROVAL} if actor == latest["submittedBy"] else {}),
                                  "nativeSourceCheckedByReviewer": source_checked,
                                  "verificationMethod": "human-attestation-not-api-verification"})
        saved = self.store.mutate(UTILITY, record)
        return deepcopy(saved["cases"][case_id])

    def handoff(self, case_id):
        case = self.read(case_id)
        selected = case["versions"][-1]
        if (case["review"] is None or case["review"]["decision"] != "approve"
                or case["handoff"] is None or case["review"]["packetSha256"] != selected["packetSha256"]
                or case["handoff"]["packetSha256"] != selected["packetSha256"]):
            raise CyberReviewDenied("No approved current report is available for handoff")
        mode = configuration_approval_mode(selected["submittedBy"], case["review"]["reviewer"], case["review"])
        if mode not in ("independent", SELF_APPROVAL):
            raise CyberReviewDenied("Security-report self-review requires explicit role authorization")
        packet = selected["packet"]
        if self._binding(packet["configurationVersion"], packet["assetIds"]) != packet["binding"]:
            raise CyberReviewDenied("Source bindings changed; this review cannot authorize a new handoff")
        return {"schemaVersion": "1", "utilityId": UTILITY, "caseId": case_id,
                "handoff": deepcopy(case["handoff"]), "reportVersion": selected["version"],
                "packet": deepcopy(packet), "review": deepcopy(case["review"]),
                "impactAssessment": "not-performed", "notification": "not-sent",
                "limitations": [
                    "Manual native export; hashes prove integrity, not origin or truth.",
                    "Native provenance was attested by the named human, not verified through an agent API.",
                    "Ready is not dispatched. No Monitoring invocation or notification occurred.",
                    "Asset association is not evidence that the cyber incident caused operational impact.",
                ]}
