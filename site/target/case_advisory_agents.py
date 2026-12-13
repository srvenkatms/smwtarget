"""Automatic read-only case briefs, separate from human ownership and approval."""
from copy import deepcopy
from datetime import timedelta
import logging
import re
import uuid

from .case_handoff import canonical_guid
from .cyber_review import CyberReviewDenied
from .evidence import UTILITY, utc
from .monitoring_state import DAILY_ASSESSMENT_LIMIT, WorkflowCapacity, WorkflowUnavailable
from .monitoring_workflow import EXPECTED_FAILURES
from .response_coordinator import CoordinatorSources
from .utility_config import configuration_digest, fields, integer

LOG = logging.getLogger(__name__)
NAMES = {"responseCoordination": "target-response-coordinator",
         "exposureAssessment": "target-exposure-assessor"}


class CaseAdvisoryAgents:
    def __init__(self, impact, coordinator, exposure, *, daily_limit):
        integer(daily_limit, 1, DAILY_ASSESSMENT_LIMIT)
        if not impact.enabled or impact.activation_window is None or coordinator is None or exposure is None:
            raise ValueError("Automatic advice requires enabled, bounded activation and separately pinned agents")
        self.impact, self.daily_limit = impact, daily_limit
        self.models = {"responseCoordination": coordinator, "exposureAssessment": exposure}
        self.sources = CoordinatorSources(impact.review, impact)

    def _packet(self, task, key):
        owner = self.impact
        document = owner.store.read(UTILITY)
        current = document["tasks"][task["id"]]
        if (not owner.enabled or not owner.case_allowed(document, task["caseId"])
                or current["status"] != "completed" or current["caseId"] != task["caseId"]
                or configuration_digest(current["result"]) != configuration_digest(task["result"])):
            raise CyberReviewDenied("Automatic advice requires a current completed in-scope case")
        owner._current(task)
        case = document["cases"][task["caseId"]]
        if case.get("monitoringAssessment", {}).get("status") != "completed":
            raise CyberReviewDenied("Monitoring Agent triage must complete before automatic case advice")
        source = self.sources.read(task["caseId"])
        if key == "responseCoordination":
            return {"schemaVersion": "1", "admission": "automatic-triage", "utilityId": UTILITY,
                    "caseId": task["caseId"], "source": source,
                    "sourceSha256": configuration_digest(source),
                    "coordination": {"owner": None, "stage": "triage", "acknowledged": False,
                                     "followUp": None, "draftSha256": None}}
        joined = owner.review.context.read_followup_context(UTILITY, task["binding"]["configurationVersion"])
        return {"utilityId": UTILITY, "caseId": task["caseId"], "utilityIQ": joined["utilityIQ"],
                "coverage": deepcopy(task["result"]["coverage"]), "evidenceIds": source["evidenceIds"]}

    def _checked(self, record, key):
        fields(record, "status agentName agentVersion inputSha256 reservation admittedAt lease result resultSha256 error")
        if (record["agentName"] != NAMES[key] or record["status"] not in (
                "running", "completed", "unknown", "stale", "unavailable", "budget-held")
                or not isinstance(record["agentVersion"], str)
                or not re.fullmatch(r"[1-9][0-9]{0,8}", record["agentVersion"])):
            raise WorkflowUnavailable("Invalid stored automatic-agent reservation")
        utc(record["admittedAt"])
        if record["reservation"] is not None:
            canonical_guid(record["reservation"])
        if record["inputSha256"] is not None and not re.fullmatch(r"[a-f0-9]{64}", record["inputSha256"]):
            raise WorkflowUnavailable("Invalid automatic-agent input binding")
        if record["status"] == "completed":
            if not isinstance(record["result"], dict) or configuration_digest(record["result"]) != record["resultSha256"]:
                raise WorkflowUnavailable("Automatic-agent result binding changed")
        elif record["result"] is not None or record["resultSha256"] is not None:
            raise WorkflowUnavailable("Incomplete automatic-agent attempt cannot supply advice")
        if record["status"] == "running":
            if (record["reservation"] is None or record["inputSha256"] is None or not isinstance(record["lease"], dict)
                    or set(record["lease"]) != {"until"}):
                raise WorkflowUnavailable("Running automatic-agent attempt requires an owned bounded lease")
            utc(record["lease"]["until"])
        return record

    def public_status(self, task, key):
        record = deepcopy(self._checked(task[key], key))
        record.pop("lease"); record.pop("reservation")
        if record["status"] == "completed":
            try:
                if (self.models[key].agent_version != record["agentVersion"]
                        or configuration_digest(self._packet(task, key)) != record["inputSha256"]):
                    raise CyberReviewDenied("Automatic-agent source or pin changed")
            except EXPECTED_FAILURES:
                record.update(result=None, visibility="stale-agent-result-suppressed")
        return record

    def tick(self):
        owner, now = self.impact, self.impact.clock()
        if not owner.enabled:
            return {"status": "disabled"}
        window = owner.activation_window
        if not utc(window["start"]) <= now < utc(window["end"]):
            return {"status": "outside-activation-window"}
        results = {}
        for key, model in self.models.items():
            now = owner.clock()
            if not utc(window["start"]) <= now < utc(window["end"]):
                results[key] = {"status": "outside-activation-window"}
                continue
            def expire(document):
                for task in document["tasks"].values():
                    if not owner.case_allowed(document, task["caseId"]):
                        continue
                    record = task.get(key)
                    if record:
                        self._checked(record, key)
                        if record["status"] == "running" and utc(record["lease"]["until"]) <= now:
                            record.update(status="unknown", lease=None, error="interrupted-call-no-automatic-retry")
            document = owner.store.mutate(UTILITY, expire)
            task = next((task for task in document["tasks"].values()
                         if task.get("kind") == "hmi-failed-signins" and task["status"] == "completed"
                         and owner.case_allowed(document, task["caseId"]) and key not in task), None)
            if task is None:
                results[key] = {"status": "idle"}
                continue
            record = {"status": "unavailable", "agentName": NAMES[key], "agentVersion": model.agent_version,
                      "inputSha256": None, "reservation": None, "admittedAt": now.isoformat(),
                      "lease": None, "result": None, "resultSha256": None, "error": None}
            packet = None
            try:
                packet = self._packet(task, key)
                model.prepare(packet)
                record["inputSha256"] = configuration_digest(packet)
                record.update(status="running", reservation=str(uuid.uuid4()),
                              lease={"until": (now + timedelta(seconds=300)).isoformat()})
            except EXPECTED_FAILURES as error:
                LOG.warning("Automatic %s admission unavailable: %s", NAMES[key], type(error).__name__)
                record["error"] = type(error).__name__
            day = now.date().isoformat()
            def reserve(document):
                current = document["tasks"][task["id"]]
                if key in current:
                    return
                if current["status"] != "completed" or current["result"] != task["result"]:
                    raise CyberReviewDenied("Case changed before automatic advice reservation")
                if record["status"] == "running":
                    ledger = document["scheduler"].setdefault("agenticFollowupDays", {})
                    if len(ledger) >= 366 and day not in ledger:
                        raise WorkflowCapacity("Automatic-agent daily ledger full; nothing evicted")
                    if (ledger.get(day, 0) >= self.daily_limit
                            or document["assessmentDays"].get(day, 0) >= DAILY_ASSESSMENT_LIMIT):
                        current[key] = {**record, "status": "budget-held", "reservation": None,
                                        "lease": None, "error": "daily-reservation-limit"}
                        return
                    ledger[day] = ledger.get(day, 0) + 1
                    document["assessmentDays"][day] = document["assessmentDays"].get(day, 0) + 1
                current[key] = deepcopy(record)
            saved = owner.store.mutate(UTILITY, reserve)["tasks"][task["id"]][key]
            if saved["status"] != "running" or saved["reservation"] != record["reservation"]:
                results[key] = {"status": saved["status"], "caseId": task["caseId"]}
                continue
            result, status = None, "unknown"
            try:
                if configuration_digest(self._packet(task, key)) != record["inputSha256"]:
                    raise CyberReviewDenied("Source changed before inference")
                current = owner.store.read(UTILITY)["tasks"][task["id"]][key]
                call_at = owner.clock()
                if (current["status"] != "running" or current["reservation"] != record["reservation"]
                        or utc(current["lease"]["until"]) <= call_at
                        or not utc(window["start"]) <= call_at < utc(window["end"])):
                    raise CyberReviewDenied("Automatic model reservation or activation expired before inference")
                result = model.evaluate(packet)
                if configuration_digest(self._packet(task, key)) != record["inputSha256"]:
                    raise CyberReviewDenied("Source changed during inference")
                status = "completed"
            except EXPECTED_FAILURES as error:
                LOG.warning("Automatic %s attempt held: %s", NAMES[key], type(error).__name__)
                status = "stale" if isinstance(error, CyberReviewDenied) else "unknown"
                result = None
            def finish(document):
                current = document["tasks"][task["id"]][key]
                if current["status"] == "running" and current["reservation"] == record["reservation"]:
                    expired = utc(current["lease"]["until"]) <= owner.clock()
                    current.update(status="unknown" if expired else status, lease=None,
                                   result=deepcopy(result) if not expired else None,
                                   resultSha256=configuration_digest(result) if result is not None and not expired else None,
                                   error=None if status == "completed" and not expired else "held-no-automatic-retry")
            saved = owner.store.mutate(UTILITY, finish)["tasks"][task["id"]][key]
            results[key] = {"status": saved["status"], "caseId": task["caseId"]}
        return results
