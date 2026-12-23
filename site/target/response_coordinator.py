"""Human coordination and explicitly admitted advisory AI; no delivery or control."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import re
import logging
import uuid

from .case_handoff import canonical_guid
from .cyber_review import CyberReviewConflict, CyberReviewDenied, CyberReviewNotFound
from .evidence import UTILITY, utc
from .monitoring_state import CAS_ATTEMPTS, DAILY_ASSESSMENT_LIMIT, METADATA, WorkflowCapacity, WorkflowConflict, WorkflowUnavailable
from .monitoring_workflow import EXPECTED_FAILURES
from .response_coordinator_foundry import validate_packet, validate_result
from .utility_config import configuration_digest, encoded, fields, integer, text

STAGES = ("new", "triage", "investigating", "action-proposed", "awaiting-approval",
          "action-recorded", "verified", "closed")
ACTION_FIELDS = {
    "claim": "", "acknowledge": "", "follow-up": "dueAt", "transition": "stage",
    "draft": "content", "review": "draftSha256 decision contentReviewed expiresAt",
    "record-action": "draftSha256 proofReference", "verify": "draftSha256 proofReference",
    "close": "", "reopen": "", "rebind": "", "generate-proposal": "",
}
LOG = logging.getLogger(__name__)
LIMITATIONS = [
    "AI proposals are advisory, never approval, instructions or proof of plant safety.",
    "A reviewed coordination draft is not authorization for external sharing or remediation.",
    "Manual action/verification records are human attestations, not independently observed execution.",
    "Closing this coordination record does not resolve the source security incident or establish plant safety.",
    "No email, external submission, assessment dispatch or worker activation occurs here.",
]


def sha256(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("An exact SHA-256 binding is required")
    return value


def draft_digest(draft):
    return configuration_digest({key: draft[key] for key in (
        "version", "sourceSha256", "content", "author", "at")})


class CoordinatorSources:
    def __init__(self, review, impact=None):
        self.review, self.impact = review, impact

    def read(self, case_id):
        canonical_guid(case_id)
        assessment, coach, evidence_ids, signal_summary = None, None, [], ""
        try:
            try:
                document = self.review.store.container.operation("GET", UTILITY)
            except KeyError as error:
                raise CyberReviewNotFound("The requested native source case does not exist") from error
            cases = self.review.store._checked(document, UTILITY)["cases"]
            if case_id not in cases:
                raise CyberReviewNotFound("The requested native source case does not exist")
            case = deepcopy(cases[case_id])
        except CyberReviewNotFound:
            if self.impact is None or self.impact.failed_signins is None:
                raise
            try:
                self.impact.store.container.operation("GET", UTILITY)
            except KeyError as error:
                raise CyberReviewNotFound("The requested audit source case does not exist") from error
            cases = self.impact.failed_signins.status(include_advisory=False)["cases"]
            selected = [entry for entry in cases if entry["id"] == case_id]
            if len(selected) != 1:
                raise CyberReviewNotFound("The requested source case does not exist")
            case = selected[0]
            if (case["utilityId"] != UTILITY or case["sourceKind"] != "hmi-failed-signins"
                    or configuration_digest(case["sourceFinding"]) != case["sourceEvidenceSha256"]):
                raise CyberReviewDenied("Audit-derived source identity or evidence changed")
            kind, edition, identity, review_status = "hmi-failed-signins", None, case["sourceEvidenceSha256"], "audit-derived-not-native"
            assessment, coach = case.get("assessment"), case.get("operatorCoaching")
            evidence_ids = [record["eventId"] for record in case["sourceFinding"]["records"]]
            signal_summary = f"{len(evidence_ids)} failed HMI sign-ins in the admitted historical window; not proof of compromise or plant impact."
        else:
            latest = case["versions"][-1]
            if (case["utilityId"] != UTILITY or case["id"] != case_id
                    or configuration_digest(latest["packet"]) != latest["packetSha256"]):
                raise CyberReviewDenied("Native report packet identity or content changed")
            kind, edition, identity = "native-report", latest["version"], latest["packetSha256"]
            review_status = "unreviewed" if case["review"] is None else case["review"]["decision"]
            if review_status == "approve":
                try:
                    self.review.handoff(case_id)
                except CyberReviewDenied:
                    review_status = "stale-review"
            if self.impact is not None:
                tasks = self.impact.status(case_id, edition)["tasks"]
                if len(tasks) > 1:
                    raise CyberReviewDenied("Ambiguous source assessment tasks")
                assessment = tasks[0] if tasks else None
        result = assessment.get("result") if assessment else None
        if result:
            evidence_ids = list(dict.fromkeys(evidence_ids + result["evidenceIds"]))
        coach_result = coach.get("result") if coach else None
        coach_references = [{key: deepcopy(step[key]) for key in (
            "documentId", "version", "contentSha256", "evidenceIds")}
            for step in coach_result["checklist"]] if coach_result else []
        value = {"utilityId": UTILITY, "caseId": case_id, "sourceKind": kind,
            "reportVersion": edition, "sourceIdentitySha256": sha256(identity), "reviewStatus": review_status,
            "assessmentStatus": assessment["status"] if assessment else "not-performed",
            "assessmentSha256": configuration_digest(result) if result else None,
            "assessmentSummary": result["summary"] if result else "",
            "assessmentGaps": deepcopy(result["gaps"]) if result else ["No current completed assessment is available."],
            "coachStatus": coach["status"] if coach else "not-performed",
            "coachSha256": coach.get("coachingSha256") if coach else None,
            "signalSummary": signal_summary, "evidenceIds": evidence_ids, "coachReferences": coach_references}
        if len(encoded(value).encode()) > 32_000:
            raise WorkflowUnavailable("Coordinator source metadata exceeds its bound; no truncation")
        return value


class ResponseCoordinator:
    def __init__(self, container, sources, *, clock=None, assessor=None, daily_limit=1):
        if container.document_id != "response-coordinator":
            raise ValueError("Coordinator requires its isolated private document")
        self.container, self.sources = container, sources
        integer(daily_limit, 1, DAILY_ASSESSMENT_LIMIT)
        self.assessor, self.daily_limit = assessor, daily_limit
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def _now(self):
        return utc(self.clock().isoformat())

    def _checked(self, document):
        try:
            if not isinstance(document, dict):
                raise ValueError("Coordinator document must be an object")
            value = {key: deepcopy(item) for key, item in document.items() if key not in METADATA}
            fields(value, "id schemaVersion utilityId revision cases agentDays")
            if value["id"] != "response-coordinator" or value["schemaVersion"] != "1" or value["utilityId"] != UTILITY:
                raise ValueError("Coordinator identity differs")
            integer(value["revision"], 0, 2_147_483_647)
            if not isinstance(value["agentDays"], dict) or len(value["agentDays"]) > 366:
                raise WorkflowCapacity("Coordinator daily ledger full; no reset or eviction")
            for day, attempts in value["agentDays"].items():
                if not isinstance(day, str) or datetime.strptime(day, "%Y-%m-%d").date().isoformat() != day:
                    raise ValueError("Invalid Coordinator reservation day")
                integer(attempts, 1, DAILY_ASSESSMENT_LIMIT)
            if not isinstance(value["cases"], dict) or len(value["cases"]) > 128:
                raise WorkflowCapacity("Coordinator case capacity reached; nothing evicted")
            for case_id, case in value["cases"].items():
                canonical_guid(case_id)
                fields(case, "id utilityId revision sourceSha256 sourceKind stage owner acknowledgements followUp drafts audit aiProposal")
                if (case["id"] != case_id or case["utilityId"] != UTILITY or case["stage"] not in STAGES
                        or case["sourceKind"] not in ("native-report", "hmi-failed-signins")):
                    raise ValueError("Coordinator case scope or lifecycle differs")
                integer(case["revision"], 1, 2_147_483_647)
                sha256(case["sourceSha256"])
                canonical_guid(case["owner"])
                if (not isinstance(case["acknowledgements"], dict) or len(case["acknowledgements"]) > 8
                        or not isinstance(case["drafts"], list) or len(case["drafts"]) > 8
                        or not isinstance(case["audit"], list) or len(case["audit"]) > 32):
                    raise WorkflowCapacity("Coordinator history full; nothing evicted")
                for actor, entry in case["acknowledgements"].items():
                    canonical_guid(actor); fields(entry, "at note"); utc(entry["at"]); text(entry["note"], 1000)
                if case["followUp"] is not None:
                    fields(case["followUp"], "dueAt actor at note")
                    utc(case["followUp"]["dueAt"]); utc(case["followUp"]["at"])
                    canonical_guid(case["followUp"]["actor"]); text(case["followUp"]["note"], 1000)
                for index, draft in enumerate(case["drafts"], 1):
                    fields(draft, "version sourceSha256 content author at draftSha256 review action verification")
                    integer(draft["version"], 1, 8)
                    if draft["version"] != index or draft_digest(draft) != draft["draftSha256"]:
                        raise ValueError("Coordinator draft identity or content changed")
                    sha256(draft["sourceSha256"]); text(draft["content"], 4000)
                    canonical_guid(draft["author"]); utc(draft["at"])
                    review, action, verification = draft["review"], draft["action"], draft["verification"]
                    if review is not None:
                        fields(review, "actor at decision note expiresAt")
                        canonical_guid(review["actor"]); utc(review["at"]); text(review["note"], 1000)
                        if utc(review["at"]) < utc(draft["at"]):
                            raise ValueError("Review cannot precede its draft")
                        if review["actor"] == draft["author"] or review["decision"] not in ("approve", "reject"):
                            raise ValueError("A distinct reviewer must decide on the exact draft")
                        if review["decision"] == "approve":
                            if not utc(review["at"]) < utc(review["expiresAt"]) <= utc(review["at"]) + timedelta(hours=24):
                                raise ValueError("Approval expiry exceeds its bound")
                        elif review["expiresAt"] is not None:
                            raise ValueError("Rejection cannot have approval expiry")
                    for record in (action, verification):
                        if record is not None:
                            fields(record, "actor at note proofReference")
                            canonical_guid(record["actor"]); utc(record["at"])
                            text(record["note"], 1000); text(record["proofReference"], 256)
                    if action is not None and (review is None or review["decision"] != "approve"
                            or not utc(review["at"]) <= utc(action["at"]) < utc(review["expiresAt"])):
                        raise ValueError("Recorded follow-up lacks an unexpired approval")
                    if verification is not None and (action is None or verification["actor"] == action["actor"]
                            or utc(verification["at"]) < utc(action["at"])):
                        raise ValueError("Follow-up verification requires a different person")
                for entry in case["audit"]:
                    fields(entry, "action actor at note data")
                    if entry["action"] not in (*ACTION_FIELDS, "agent-result") or not isinstance(entry["data"], dict):
                        raise ValueError("Invalid Coordinator audit entry")
                    canonical_guid(entry["actor"]); utc(entry["at"]); text(entry["note"], 1000)
                latest = case["drafts"][-1] if case["drafts"] else None
                if (case["stage"] in ("action-proposed", "awaiting-approval", "action-recorded", "verified", "closed")
                        and (latest is None or latest["sourceSha256"] != case["sourceSha256"])
                        or case["stage"] == "action-recorded" and (latest["action"] is None or latest["verification"] is not None)
                        or case["stage"] in ("verified", "closed") and latest["verification"] is None):
                    raise ValueError("Stored lifecycle lacks its current draft or preceding human gates")
                proposal = case["aiProposal"]
                if proposal is not None:
                    fields(proposal, "operationId status agentName agentVersion inputSha256 packet actor at result resultSha256")
                    canonical_guid(proposal["operationId"]); canonical_guid(proposal["actor"]); utc(proposal["at"])
                    if (proposal["agentName"] != "target-response-coordinator"
                            or not isinstance(proposal["agentVersion"], str)
                            or not re.fullmatch(r"[1-9][0-9]{0,8}", proposal["agentVersion"])
                            or proposal["status"] not in ("running", "completed", "unknown", "stale")
                            or proposal["inputSha256"] != configuration_digest(proposal["packet"])
                            or proposal["packet"]["caseId"] != case_id):
                        raise ValueError("Invalid pinned Coordinator model reservation")
                    validate_packet(proposal["packet"])
                    if proposal["status"] == "completed":
                        validate_result(proposal["result"], proposal["packet"])
                        if proposal["resultSha256"] != configuration_digest(proposal["result"]):
                            raise ValueError("Coordinator result content changed")
                    elif proposal["result"] is not None or proposal["resultSha256"] is not None:
                        raise ValueError("Incomplete model attempt cannot supply a result")
        except (ValueError, TypeError, KeyError) as error:
            raise WorkflowUnavailable("Stored Coordinator record is invalid; no authority substituted") from error
        if len(encoded(value).encode()) > 1_300_000:
            raise WorkflowCapacity("Coordinator byte budget exhausted; nothing evicted")
        return value

    def _load(self):
        try:
            value = self.container.operation("GET", UTILITY)
        except KeyError:
            return {"id": "response-coordinator", "schemaVersion": "1", "utilityId": UTILITY,
                    "revision": 0, "cases": {}, "agentDays": {}}, None
        if not isinstance(value, dict) or not isinstance(value.get("_etag"), str) or not value["_etag"]:
            raise WorkflowUnavailable("Coordinator requires a server ETag")
        return self._checked(value), value["_etag"]

    def read(self, case_id):
        source = self.sources.read(case_id)
        if source["utilityId"] != UTILITY or source["caseId"] != case_id:
            raise CyberReviewDenied("Coordinator source differs from the requested case")
        source_hash = configuration_digest(source)
        case = self._load()[0]["cases"].get(case_id)
        current = case is None or case["sourceSha256"] == source_hash
        draft = case["drafts"][-1] if case and case["drafts"] else None
        active = bool(current and draft and draft["sourceSha256"] == source_hash and draft["review"]
                      and draft["review"]["decision"] == "approve"
                      and self._now() < utc(draft["review"]["expiresAt"])
                      and case["stage"] in ("awaiting-approval", "action-recorded", "verified"))
        due = case["followUp"]["dueAt"] if case and case["followUp"] else None
        proposal = case["aiProposal"] if case else None
        proposal_current = bool(current and proposal and proposal["status"] == "completed"
                               and proposal["inputSha256"] == configuration_digest(self._packet(case, source)))
        return {"schemaVersion": "1", "utilityId": UTILITY, "caseId": case_id,
            "source": source, "sourceSha256": source_hash, "sourceCurrent": current,
            "record": deepcopy(case), "activeDraft": deepcopy(draft) if active else None,
            "deadlineStatus": "closed" if case and case["stage"] == "closed" else
                "none" if due is None else "overdue" if utc(due) <= self._now() else "scheduled",
            "limitations": LIMITATIONS, "externalEscalation": "not-authorized-not-sent",
            "agentEnabled": self.assessor is not None,
            "agentProposal": deepcopy(proposal) if proposal_current else None}

    def change(self, case_id, actor, action, value):
        canonical_guid(case_id); canonical_guid(actor)
        if action not in ACTION_FIELDS or action == "generate-proposal":
            raise ValueError("Unsupported Coordinator action")
        fields(value, "expectedRevision sourceSha256 note " + ACTION_FIELDS[action])
        integer(value["expectedRevision"], 0, 2_147_483_647)
        sha256(value["sourceSha256"]); text(value["note"], 1000)
        for _ in range(CAS_ATTEMPTS):
            source = self.sources.read(case_id)
            if source["utilityId"] != UTILITY or source["caseId"] != case_id:
                raise CyberReviewDenied("Coordinator source scope differs")
            if configuration_digest(source) != value["sourceSha256"]:
                raise CyberReviewConflict("Source case changed; reload before coordinating")
            state, etag = self._load()
            changed = deepcopy(state)
            case = changed["cases"].get(case_id)
            if (case["revision"] if case else 0) != value["expectedRevision"]:
                raise CyberReviewConflict("Coordinator revision changed; reload before writing")
            if case is None:
                if action != "claim":
                    raise CyberReviewDenied("Claim this source case before coordinating")
                case = {"id": case_id, "utilityId": UTILITY, "revision": 0,
                    "sourceSha256": value["sourceSha256"], "sourceKind": source["sourceKind"],
                    "stage": "new", "owner": actor, "acknowledgements": {}, "followUp": None,
                    "drafts": [], "audit": [], "aiProposal": None}
                changed["cases"][case_id] = case
            if case["sourceKind"] != source["sourceKind"]:
                raise CyberReviewDenied("An existing record cannot adopt a different source kind")
            if case["sourceSha256"] != value["sourceSha256"] and action not in ("rebind", "claim"):
                raise CyberReviewDenied("Source changed; deliberately rebind before another action")
            now = self._now().isoformat()
            self._apply(case, actor, action, value, now)
            if changed == state:
                return self.read(case_id)
            if len(case["audit"]) >= 32:
                raise WorkflowCapacity("Coordinator audit full; nothing evicted")
            case["audit"].append({"action": action, "actor": actor, "at": now, "note": value["note"],
                "data": {key: deepcopy(value[key]) for key in ACTION_FIELDS[action].split() if key != "content"}})
            case["revision"] += 1; changed["revision"] += 1
            self._checked(changed)
            try:
                saved = self.container.operation("PUT" if etag else "POST", UTILITY, changed, etag)
            except WorkflowConflict:
                continue
            if self._checked(saved) != changed:
                raise WorkflowUnavailable("Coordinator write receipt differs; reload without retrying")
            return self.read(case_id)
        raise WorkflowConflict("Coordinator CAS budget exhausted; reload before another action")

    def _apply(self, case, actor, action, value, now):
        if action == "claim":
            if case["stage"] == "closed":
                raise CyberReviewDenied("A closed record must be reopened by its owner first")
            case["owner"] = actor
            return
        if case["stage"] == "closed" and action not in ("reopen", "rebind"):
            raise CyberReviewDenied("Reopen a closed coordination record before another action")
        if action not in ("review", "verify") and actor != case["owner"]:
            raise CyberReviewDenied("Only the current case owner may perform this coordination action")
        if action == "acknowledge":
            if actor not in case["acknowledgements"]:
                case["acknowledgements"][actor] = {"at": now, "note": value["note"]}
            return
        if action == "rebind":
            if case["sourceSha256"] == value["sourceSha256"]:
                raise CyberReviewDenied("Rebind requires a changed source; use the explicit reopen action otherwise")
            case.update(sourceSha256=value["sourceSha256"], stage="investigating", followUp=None)
            return
        if action not in ("review", "verify") and actor not in case["acknowledgements"]:
            raise CyberReviewDenied("The current owner must acknowledge before progressing")
        stage = case["stage"]
        draft = case["drafts"][-1] if case["drafts"] else None
        if action == "follow-up":
            if stage == "closed":
                raise CyberReviewDenied("Closed coordination records cannot schedule follow-up")
            due = value["dueAt"]
            if due is not None and not utc(now) < utc(due) <= utc(now) + timedelta(days=30):
                raise ValueError("Follow-up must be in the next 30 days or explicitly cancelled")
            case["followUp"] = {"dueAt": due, "actor": actor, "at": now, "note": value["note"]} if due else None
        elif action == "transition":
            allowed = {"new": ("triage",), "triage": ("investigating",),
                "action-proposed": ("awaiting-approval", "investigating"), "awaiting-approval": ("investigating",)}
            if value["stage"] not in allowed.get(stage, ()):
                raise CyberReviewDenied("Lifecycle transition requires its preceding human gate")
            case["stage"] = value["stage"]
        elif action == "draft":
            if stage not in ("investigating", "action-proposed"):
                raise CyberReviewDenied("Investigate before preparing a coordination draft")
            text(value["content"], 4000)
            draft = {"version": len(case["drafts"]) + 1, "sourceSha256": case["sourceSha256"],
                "content": value["content"], "author": actor, "at": now,
                "review": None, "action": None, "verification": None}
            draft["draftSha256"] = draft_digest(draft)
            case["drafts"].append(draft); case["stage"] = "action-proposed"
        elif action in ("review", "record-action", "verify"):
            sha256(value["draftSha256"])
            if not draft or draft["draftSha256"] != value["draftSha256"] or draft["sourceSha256"] != case["sourceSha256"]:
                raise CyberReviewConflict("Exact current coordination draft required")
            if action == "review":
                if (stage != "awaiting-approval" or draft["review"] is not None or actor == draft["author"]):
                    raise CyberReviewDenied("A different person must review the pending exact draft once")
                if value["decision"] not in ("approve", "reject") or type(value["contentReviewed"]) is not bool:
                    raise ValueError("Explicit human decision and full-content attestation required")
                expiry = value["expiresAt"]
                if value["decision"] == "approve":
                    if not value["contentReviewed"] or not utc(now) < utc(expiry) <= utc(now) + timedelta(hours=24):
                        raise CyberReviewDenied("Full review and an approval expiry within 24 hours required")
                elif expiry is not None:
                    raise ValueError("A rejection cannot carry approval expiry")
                draft["review"] = {"actor": actor, "at": now, "decision": value["decision"],
                                  "note": value["note"], "expiresAt": expiry}
                if value["decision"] == "reject":
                    case["stage"] = "investigating"
            else:
                text(value["proofReference"], 256)
                if not draft["review"] or draft["review"]["decision"] != "approve":
                    raise CyberReviewDenied("A reviewed coordination draft is required")
                record = {"actor": actor, "at": now, "note": value["note"], "proofReference": value["proofReference"]}
                if action == "record-action":
                    if (stage != "awaiting-approval" or draft["action"] is not None
                            or utc(now) >= utc(draft["review"]["expiresAt"])):
                        raise CyberReviewDenied("Unexpired approval required to record manual follow-up")
                    draft["action"] = record; case["stage"] = "action-recorded"
                else:
                    if stage != "action-recorded" or actor == draft["action"]["actor"] or draft["verification"] is not None:
                        raise CyberReviewDenied("A different person must verify the recorded manual follow-up")
                    draft["verification"] = record; case["stage"] = "verified"
        elif action == "close":
            if stage != "verified" or not draft or not draft["verification"] or draft["sourceSha256"] != case["sourceSha256"]:
                raise CyberReviewDenied("Independent follow-up verification required before closing this record")
            case["stage"] = "closed"; case["followUp"] = None
        elif action == "reopen":
            if stage != "closed":
                raise CyberReviewDenied("Only a closed coordination record can be reopened")
            case["stage"] = "investigating"

    @staticmethod
    def _packet(case, source):
        return {"schemaVersion": "1", "utilityId": UTILITY, "caseId": case["id"],
            "sourceSha256": configuration_digest(source), "source": deepcopy(source),
            "coordination": {"owner": case["owner"], "stage": case["stage"],
                "acknowledged": case["owner"] in case["acknowledgements"],
                "followUp": deepcopy(case["followUp"]),
                "draftSha256": case["drafts"][-1]["draftSha256"] if case["drafts"] else None}}

    def _save(self, changed, etag):
        self._checked(changed)
        saved = self.container.operation("PUT" if etag else "POST", UTILITY, changed, etag)
        if self._checked(saved) != changed:
            raise WorkflowUnavailable("Coordinator write receipt differs; reload without retrying")

    def generate(self, case_id, actor, value):
        """One explicitly authorized attempt per case; lost responses never replay."""
        canonical_guid(case_id); canonical_guid(actor)
        fields(value, "expectedRevision sourceSha256 note")
        integer(value["expectedRevision"], 1, 2_147_483_647)
        sha256(value["sourceSha256"]); text(value["note"], 1000)
        if self.assessor is None:
            raise CyberReviewDenied("Coordinator AI is separately disabled")
        operation_id = str(uuid.uuid4())
        for _ in range(CAS_ATTEMPTS):
            source = self.sources.read(case_id)
            state, etag = self._load()
            changed = deepcopy(state)
            case = changed["cases"].get(case_id)
            if (case is None or case["revision"] != value["expectedRevision"]
                    or case["sourceSha256"] != value["sourceSha256"]
                    or configuration_digest(source) != value["sourceSha256"]):
                raise CyberReviewConflict("Current case/source revision required for model admission")
            if case["owner"] != actor or case["aiProposal"] is not None:
                raise CyberReviewDenied("Only the owner may admit one model attempt; no retry or replacement")
            packet = self._packet(case, source)
            self.assessor.prepare(packet)
            now = self._now().isoformat()
            day = now[:10]
            if changed["agentDays"].get(day, 0) >= self.daily_limit:
                raise WorkflowCapacity("Explicit Coordinator daily reservation limit reached")
            if len(case["audit"]) > 30:
                raise WorkflowCapacity("Two audit slots required before model admission")
            proposal = {"operationId": operation_id, "status": "running", "agentName": "target-response-coordinator",
                "agentVersion": self.assessor.agent_version, "inputSha256": configuration_digest(packet),
                "packet": packet, "actor": actor, "at": now, "result": None, "resultSha256": None}
            case["aiProposal"] = proposal
            case["audit"].append({"action": "generate-proposal", "actor": actor, "at": now,
                                 "note": value["note"], "data": {"operationId": operation_id}})
            changed["agentDays"][day] = changed["agentDays"].get(day, 0) + 1
            case["revision"] += 1; changed["revision"] += 1
            try:
                self._save(changed, etag)
            except WorkflowConflict:
                continue
            break
        else:
            raise WorkflowConflict("Coordinator model reservation CAS budget exhausted")
        try:
            current = self.read(case_id)
            if not current["sourceCurrent"] or configuration_digest(
                    self._packet(current["record"], current["source"])) != proposal["inputSha256"]:
                self._finish(case_id, operation_id, "stale", None)
                raise CyberReviewConflict("Source/coordination changed before inference; no model call")
            result = self.assessor.evaluate(packet)
        except EXPECTED_FAILURES:
            LOG.warning("Coordinator model attempt unavailable or stale; no response content logged or automatic retry")
            self._finish(case_id, operation_id, "unknown", None)
            raise
        self._finish(case_id, operation_id, "completed", result)
        return self.read(case_id)

    def _finish(self, case_id, operation_id, status, result):
        for _ in range(CAS_ATTEMPTS):
            state, etag = self._load()
            changed = deepcopy(state)
            case = changed["cases"][case_id]
            proposal = case["aiProposal"]
            if proposal is None or proposal["operationId"] != operation_id:
                raise WorkflowUnavailable("Coordinator model reservation identity changed")
            if proposal["status"] != "running":
                return
            proposal.update(status=status, result=deepcopy(result),
                            resultSha256=configuration_digest(result) if result is not None else None)
            if len(case["audit"]) >= 32:
                raise WorkflowCapacity("Model receipt audit capacity reached; no result substituted")
            case["audit"].append({"action": "agent-result", "actor": proposal["actor"],
                "at": self._now().isoformat(), "note": "Advisory model attempt only; no action authorized.",
                "data": {"operationId": operation_id, "status": status}})
            case["revision"] += 1; changed["revision"] += 1
            try:
                self._save(changed, etag)
            except WorkflowConflict:
                continue
            return
        raise WorkflowConflict("Coordinator model receipt CAS budget exhausted; reload without replay")
