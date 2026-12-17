"""Opt-in case-based procedure selection; never model-authored equipment commands."""
from copy import deepcopy
from datetime import timedelta
import json
import logging
import re
import uuid

from .case_handoff import canonical_guid, unique_fields
from .cyber_review import CyberReviewConflict, CyberReviewDenied, CyberReviewNotFound
from .evidence import UTILITY, invalid_constant, utc
from .monitoring_foundry import AssessmentUnavailable, FoundryAssessor
from .monitoring_state import DAILY_ASSESSMENT_LIMIT, MAX_BACKLOG, WorkflowCapacity
from .monitoring_workflow import EXPECTED_FAILURES
from .utility_config import configuration_digest, encoded, integer

LOG = logging.getLogger(__name__)
LIMITATIONS = [
    "Agent-selected references are not an authorized incident-specific response plan.",
    "Read each complete approved procedure, including warnings and prerequisites, with an authorized operator.",
    "Historical findings do not establish current plant safety, cyber causation or equipment actions.",
]


def coaching_digest(record):
    return configuration_digest({key: record[key] for key in (
        "agentName", "agentVersion", "inputSha256", "resultSha256", "result")})


def empty_progress():
    return {"revision": 0, "acknowledgement": None, "steps": {}, "audit": []}


def guidance_gaps(packet):
    gaps = []
    assessment = packet["assessment"]
    if assessment["outcome"] == "insufficient-evidence" or assessment["gaps"] or not assessment["evidenceIds"]:
        gaps.append("insufficient-assessment-evidence")
    if packet["utilityIQ"]["knowledgeStatus"] != "complete":
        gaps.append("approved-procedures-unavailable")
    return gaps


class OperatorCoachAssessor(FoundryAssessor):
    def prepare(self, packet):
        return self._prepare(packet)

    def _prepare(self, packet, *, operational_review=False):
        iq, binding = packet["utilityIQ"], packet["assessment"]["binding"]
        if not operational_review and "guidanceScope" in packet and (
                packet["guidanceScope"] != "local-failed-login-review-only"
                or packet["assessment"]["assessmentMethod"] != "monitoring-security-triage-only"):
            raise ValueError("Only explicit Monitoring-based local failed-login review is supported")
        if (packet["utilityId"] != UTILITY or binding["workspaceId"] != self.workspace
                or iq["utilityId"] != UTILITY or iq["workspaceId"] != self.workspace
                or iq["approvalVerified"] is not True
                or iq["configurationVersion"] != binding["configurationVersion"]
                or iq["configurationSha256"] != binding["configurationSha256"]
                or iq["context"]["utilityId"] != UTILITY or iq["context"]["status"] != "approved"
                or iq["context"]["version"] != binding["contextVersion"]
                or iq["contentSha256"] != binding["contextSha256"]
                or configuration_digest(iq["context"]) != binding["contextSha256"]
                or not operational_review and (
                    utc(iq["context"]["validFrom"]) > utc(packet["assessment"]["windows"]["before"][0]))
                or not packet["assetIds"]
                or not set(packet["assetIds"]) <= {item["id"] for item in iq["context"]["entities"]}
                or (iq["knowledgeStatus"] != "complete" if operational_review else guidance_gaps(packet))):
            raise ValueError("Coach requires owned, complete historical assessment and reviewed Utility IQ")
        documents = iq["knowledge"]
        if not documents or len(documents) > 32:
            raise ValueError("Coach requires bounded approved procedure references")
        seen = set()
        for entry in documents:
            document = entry["document"]
            key = entry["documentId"], entry["version"]
            if (entry["status"] != "available" or not isinstance(document, dict)
                    or document["utilityId"] != UTILITY or document["approvalVerified"] is not True
                    or any(document[name] != entry[name] for name in ("documentId", "version"))
                    or key in seen or not isinstance(document["content"], str)
                    or not 0 < len(document["content"]) <= 8000):
                raise ValueError("Coach procedures must be approved exact versions for this utility")
            seen.add(key)
        body = {"agent_reference": {"type": "agent_reference", "name": "target-operator-coach",
                                    "version": self.agent_version},
                "input": [{"role": "user", "content": encoded(packet)}],
                "store": False, "max_output_tokens": 1200}
        payload = encoded(body).encode()
        if len(payload) > 64_000:
            raise AssessmentUnavailable("Coach input exceeds its byte budget; no truncation fallback")
        return payload

    def evaluate(self, packet):
        response = self._invoke(self.prepare(packet))
        try:
            output = response["output"]
            if (response["status"] != "completed" or len(output) != 1
                    or output[0]["type"] != "message" or output[0]["role"] != "assistant"
                    or len(output[0]["content"]) != 1 or output[0]["content"][0]["type"] != "output_text"):
                raise ValueError("Coach may return one literal selection, never tools")
            selected = json.loads(output[0]["content"][0]["text"], parse_constant=invalid_constant,
                                  object_pairs_hook=unique_fields)
            if (not isinstance(selected, dict) or set(selected) != {"outcome", "references"}
                    or selected["outcome"] not in ("guidance", "not-applicable")
                    or not isinstance(selected["references"], list)
                    or not 0 <= len(selected["references"]) <= 8
                    or bool(selected["references"]) != (selected["outcome"] == "guidance")):
                raise ValueError("Invalid Coach selection shape")
            documents = {(entry["documentId"], entry["version"]): entry["document"]
                         for entry in packet["utilityIQ"]["knowledge"]}
            cited = set(packet["assessment"]["evidenceIds"])
            checklist, seen = [], set()
            for entry in selected["references"]:
                if not isinstance(entry, dict) or set(entry) != {
                        "documentId", "version", "contentSha256", "evidenceIds"}:
                    raise ValueError("Only procedure references, not generated actions, are permitted")
                key = entry["documentId"], entry["version"]
                document = documents[key]
                ids = entry["evidenceIds"]
                if (key in seen or entry["contentSha256"] != document["contentSha256"]
                        or not isinstance(ids, list) or not 1 <= len(ids) <= 16
                        or any(not isinstance(item, str) or item not in cited for item in ids)
                        or len(ids) != len(set(ids))):
                    raise ValueError("Coach reference or evidence citation is outside the bound packet")
                seen.add(key)
                checklist.append({"step": len(checklist) + 1,
                    "instruction": "Review this complete approved procedure with an authorized operator.",
                    **entry, "document": deepcopy(document)})
            result = {"outcome": selected["outcome"], "checklist": checklist,
                      "gaps": [], "limitations": LIMITATIONS}
            if "guidanceScope" in packet:
                result["guidanceScope"] = packet["guidanceScope"]
            return result
        except (ValueError, KeyError, TypeError) as error:
            raise AssessmentUnavailable("Invalid Coach response; no substitute procedure or automatic retry") from error


class OperatorCoach:
    def __init__(self, impact, assessor, *, enabled=False, signal_only=False):
        if type(enabled) is not bool or type(signal_only) is not bool or enabled and assessor is None:
            raise ValueError("An explicit Coach gate and pinned assessor are required")
        self.impact, self.assessor, self.enabled = impact, assessor, enabled
        self.signal_only = signal_only

    def _assessment_digest(self, task):
        if self.signal_only:
            case = self.impact.store.read(UTILITY)["cases"][task["caseId"]]
            return configuration_digest(case["monitoringAssessment"])
        return configuration_digest(task["result"])

    def _packet(self, task):
        handoff = self.impact._current(task)
        joined = self.impact.review.context.read_followup_context(
            UTILITY, task["binding"]["configurationVersion"])
        if self.signal_only:
            case = self.impact.store.read(UTILITY)["cases"][task["caseId"]]
            monitoring = case.get("monitoringAssessment", {})
            if (monitoring.get("status") != "completed"
                    or monitoring["bindingSha256"] != configuration_digest({
                        key: value for key, value in joined.items() if key != "operatorGuidance"})):
                raise CyberReviewDenied("Current Monitoring triage required for security-only coaching")
            signal = monitoring["result"]
            first, last = utc(handoff["packet"]["activityStart"]), utc(handoff["packet"]["activityEnd"])
            result = {
                "outcome": signal["outcome"], "severity": signal["severity"], "summary": signal["summary"],
                "evidenceIds": deepcopy(signal["evidenceIds"]), "binding": task["binding"],
                "gaps": ["monitoring-evidence-insufficient"] if signal["outcome"] == "insufficient-evidence" else [],
                "windows": {"before": [(first - timedelta(minutes=5)).isoformat(), first.isoformat()],
                            "during": [first.isoformat(), last.isoformat()],
                            "after": [last.isoformat(), (last + timedelta(minutes=5)).isoformat()]},
                "retrievedAt": monitoring["finishedAt"], "assessmentMethod": "monitoring-security-triage-only"}
        else:
            result = task["result"]
            if result["binding"] != task["binding"] or result["operatorGuidance"] != joined["operatorGuidance"]:
                raise CyberReviewDenied("Assessment evidence or approved procedures changed before coaching")
        packet = {"utilityId": UTILITY, "caseId": task["caseId"], "assessmentTaskId": task["id"],
                "assetIds": deepcopy(handoff["packet"]["assetIds"]),
                "assessment": {key: deepcopy(result[key]) for key in (
                    "outcome", "severity", "summary", "evidenceIds", "gaps", "binding",
                    "windows", "retrievedAt", "assessmentMethod")},
                "utilityIQ": joined["utilityIQ"]}
        if self.signal_only:
            packet["guidanceScope"] = "local-failed-login-review-only"
        return packet

    def _current(self, task_id, record, *, reserved=False):
        if not self.enabled or self.assessor is None or self.assessor.agent_version != record["agentVersion"]:
            raise CyberReviewDenied("Coach gate or immutable agent pin changed")
        task = self.impact.store.read(UTILITY)["tasks"][task_id]
        if (task["status"] not in (("pending", "running", "completed") if self.signal_only else ("completed",))
                or self._assessment_digest(task) != record["resultSha256"]
                or configuration_digest(self._packet(task)) != record["inputSha256"]):
            raise CyberReviewDenied("Coach case, evidence, context or approved procedure binding changed")
        if reserved:
            current = task.get("operatorCoaching")
            if (not self.impact.work_active() or not current or current["status"] != "running"
                    or current["reservation"] != record["reservation"]
                    or not current["lease"] or utc(current["lease"]["until"]) <= self.impact.clock()):
                raise AssessmentUnavailable("Coach reservation expired or is no longer owned; no automatic retry")

    def public_status(self, task):
        record = deepcopy(task["operatorCoaching"])
        record.pop("lease", None)
        record.pop("reservation", None)
        if record.get("inputSha256"):
            try:
                self._current(task["id"], record)
            except EXPECTED_FAILURES:
                record.update(result=None, visibility="stale-coaching-result-suppressed")
        if record.get("result") and record["status"] == "completed":
            record["coachingSha256"] = coaching_digest(record)
            record.setdefault("progress", empty_progress())
        if record.get("visibility"):
            record.pop("progress", None)
        return record

    def record_action(self, case_id, actor, expected_revision, coaching_sha256, *, step=None, reviewed=None):
        canonical_guid(case_id)
        canonical_guid(actor)
        integer(expected_revision, 0, 2_147_483_647)
        if not isinstance(coaching_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", coaching_sha256):
            raise ValueError("An exact Coach guidance hash is required")
        if step is None:
            if reviewed is not None:
                raise ValueError("Acknowledgement does not set checklist progress")
        else:
            integer(step, 1, 8)
            if type(reviewed) is not bool:
                raise ValueError("An explicit procedure-review state is required")

        def save(document):
            case = document["cases"].get(case_id)
            if not case or case.get("sourceKind") != "hmi-failed-signins":
                raise CyberReviewNotFound("The audit-derived Coach case does not exist")
            task = document["tasks"].get(case["taskId"])
            record = task.get("operatorCoaching") if task else None
            if (not task or task["caseId"] != case_id or task["kind"] != "hmi-failed-signins"
                    or not record or record["status"] != "completed"
                    or not isinstance(record.get("result"), dict)
                    or record["result"].get("outcome") != "guidance"):
                raise CyberReviewDenied("Current completed Coach guidance is required")
            if coaching_digest(record) != coaching_sha256:
                raise CyberReviewConflict("Coach guidance changed; reload before recording an action")
            self._current(task["id"], record)
            progress = record.setdefault("progress", empty_progress())
            if progress["revision"] != expected_revision:
                raise CyberReviewConflict("Coach progress changed; reload before recording an action")
            if len(progress["audit"]) >= 32:
                raise WorkflowCapacity("Coach action history is full; nothing was evicted")
            now = self.impact.clock().isoformat()
            receipt = {"actor": actor, "at": now}
            if step is None:
                if progress["acknowledgement"] is not None:
                    raise CyberReviewConflict("This guidance has already been acknowledged")
                progress["acknowledgement"] = receipt
                action = {"action": "acknowledge"}
            else:
                checklist = record["result"]["checklist"]
                if step > len(checklist) or checklist[step - 1]["step"] != step:
                    raise ValueError("Select an exact step from this Coach checklist")
                if progress["acknowledgement"] is None:
                    raise CyberReviewDenied("Acknowledge this guidance before recording procedure review")
                if progress["steps"].get(str(step), {}).get("reviewed", False) == reviewed:
                    raise CyberReviewConflict("The selected step already has this review state")
                progress["steps"][str(step)] = {**receipt, "reviewed": reviewed}
                action = {"action": "review-step" if reviewed else "reopen-step", "step": step}
            progress["revision"] += 1
            progress["audit"].append({**action, **receipt, "coachingSha256": coaching_sha256})

        saved = self.impact.store.mutate(UTILITY, save)
        case = saved["cases"][case_id]
        status = self.public_status(saved["tasks"][case["taskId"]])
        if status.get("visibility"):
            raise CyberReviewConflict("Coach context changed; reload to inspect the recorded action")
        return {"utilityId": UTILITY, "caseId": case_id, "operatorCoaching": status}

    def tick(self):
        owner = self.impact
        if not self.enabled or not owner.enabled:
            return {"status": "disabled"}
        if not owner.work_active():
            return {"status": "outside-activation-window"}
        now = owner.clock()
        def expire(document):
            for task in document["tasks"].values():
                if not owner.case_allowed(document, task.get("caseId")):
                    continue
                record = task.get("operatorCoaching")
                if record and record["status"] == "running" and utc(record["lease"]["until"]) <= now:
                    record.update(status="unknown", lease=None, error="interrupted-coach-call-no-automatic-retry")
        document = owner.store.mutate(UTILITY, expire)
        task = next((item for item in document["tasks"].values()
                     if item.get("kind") == "hmi-failed-signins"
                     and item["status"] in (("pending", "running", "completed") if self.signal_only else ("completed",))
                     and owner.case_allowed(document, item["caseId"])
                     and not item.get("operatorCoaching")), None)
        if task is None:
            return {"status": "idle"}
        record = {"status": "unavailable", "agentName": "target-operator-coach",
                  "agentVersion": self.assessor.agent_version,
                  "admittedAt": now.isoformat(),
                  "resultSha256": self._assessment_digest(task), "inputSha256": None,
                  "reservation": None, "lease": None, "result": None, "error": None}
        packet = None
        try:
            packet = self._packet(task)
            record["inputSha256"] = configuration_digest(packet)
            gaps = guidance_gaps(packet)
            if gaps:
                record.update(status="guidance-unavailable", result={
                    "outcome": "guidance-unavailable", "checklist": [], "gaps": gaps, "limitations": LIMITATIONS})
            else:
                self.assessor.prepare(packet)
                record["status"] = "pending"
        except EXPECTED_FAILURES as error:
            LOG.warning("Operator Coach admission unavailable: %s", type(error).__name__)
            record["error"] = type(error).__name__
        token, day = str(uuid.uuid4()), now.date().isoformat()
        def reserve(document):
            current = document["tasks"][task["id"]]
            digest = configuration_digest(document["cases"][task["caseId"]]["monitoringAssessment"]
                                           if self.signal_only else current["result"])
            if (current.get("operatorCoaching")
                    or current["status"] not in (("pending", "running", "completed") if self.signal_only else ("completed",))
                    or digest != record["resultSha256"]):
                return
            current["operatorCoaching"] = deepcopy(record)
            saved = current["operatorCoaching"]
            if saved["status"] == "pending":
                running = sum(item.get("operatorCoaching", {}).get("status") == "running"
                              for item in document["tasks"].values())
                if running >= MAX_BACKLOG:
                    saved.update(status="held", error="coach-backlog-capacity-reached")
                elif document["assessmentDays"].get(day, 0) >= DAILY_ASSESSMENT_LIMIT:
                    saved.update(status="held", error="daily-assessment-cap-reached")
                else:
                    document["assessmentDays"][day] = document["assessmentDays"].get(day, 0) + 1
                    saved.update(status="running", reservation=token,
                                 lease={"until": (now + timedelta(seconds=300)).isoformat()})
        saved = owner.store.mutate(UTILITY, reserve)["tasks"][task["id"]].get("operatorCoaching")
        if not saved or saved["reservation"] != token:
            return {"status": saved["status"] if saved else "idle"}
        try:
            self._current(task["id"], saved, reserved=True)
            result = self.assessor.evaluate(packet)
            self._current(task["id"], saved, reserved=True)
            finished = owner.clock()
            def commit(document):
                current = document["tasks"][task["id"]]["operatorCoaching"]
                if current["status"] == "running" and current["reservation"] == token:
                    if utc(current["lease"]["until"]) <= finished:
                        current.update(status="unknown", lease=None, error="coach-lease-expired-after-call")
                    else:
                        current.update(status="completed", lease=None, result=result, completedAt=finished.isoformat())
            state = owner.store.mutate(UTILITY, commit)["tasks"][task["id"]]["operatorCoaching"]
            return {"status": state["status"]}
        except EXPECTED_FAILURES as error:
            LOG.warning("Operator Coach reserved call held: %s", type(error).__name__)
            def fail(document):
                current = document["tasks"][task["id"]]["operatorCoaching"]
                if current["status"] == "running" and current["reservation"] == token:
                    current.update(status="stale" if isinstance(error, CyberReviewDenied) else "unknown",
                                   lease=None, error=type(error).__name__)
            state = owner.store.mutate(UTILITY, fail)["tasks"][task["id"]]["operatorCoaching"]
            return {"status": state["status"]}
