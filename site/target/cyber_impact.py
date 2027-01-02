"""Approved-report or audit-derived historical tasks with independent case outboxes."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import uuid

from .case_handoff import canonical_guid
from .cyber_impact_contract import EVIDENCE_FAMILIES, LIMITATIONS, historical_packet, validate_result
from .cyber_review import CyberReviewConflict, CyberReviewDenied
from .evidence import UTILITY, utc
from .monitoring_state import DAILY_ASSESSMENT_LIMIT
from .monitoring_workflow import APPROVED_RECIPIENT, EXPECTED_FAILURES, MonitoringWorkflow, _now
from .utility_config import configuration_digest, integer

LEASE_SECONDS = 300


def approval_digest(handoff):
    return configuration_digest({key: handoff[key] for key in ("handoff", "reportVersion", "packet", "review")})


class CyberImpact:
    def __init__(self, store, review, evidence, assessor, *, enabled=False,
                 notifications_enabled=False, clock=None,
                 failed_signin_assessment_mode="deterministic-configured-limits",
                 review_incomplete_history=False):
        if store.document_id != "cyber-impact" or type(enabled) is not bool or type(notifications_enabled) is not bool:
            raise ValueError("An isolated, explicitly enabled cyber-impact runtime is required")
        if notifications_enabled and not enabled:
            raise ValueError("Notifications cannot activate a disabled cyber-impact runtime")
        if failed_signin_assessment_mode not in ("deterministic-configured-limits", "pinned-foundry-agent"):
            raise ValueError("Unsupported failed-login assessment mode")
        if enabled and failed_signin_assessment_mode == "pinned-foundry-agent" and assessor is None:
            raise ValueError("Agentic follow-up requires a pinned impact assessor; no deterministic fallback")
        self.store, self.review, self.evidence, self.assessor = store, review, evidence, assessor
        self.enabled, self.notifications_enabled = enabled, notifications_enabled
        self.initial_router = None
        self.failed_signins = None
        self.monitoring_assessor = None
        self.operator_coach = None
        self.agentic_agents = None
        self.activation_window = None
        self.failed_signin_assessment_mode = failed_signin_assessment_mode
        if type(review_incomplete_history) is not bool:
            raise ValueError("Incomplete-history agent review requires an explicit boolean")
        self.review_incomplete_history = review_incomplete_history
        self.utility = UTILITY
        selected_clock = clock or (lambda: datetime.now(timezone.utc))
        self.clock = lambda: _now(selected_clock())

    def case_allowed(self, document, case_id):
        if self.activation_window is None:
            return True
        case = document["cases"].get(case_id)
        if not case or case.get("sourceKind") != "hmi-failed-signins":
            return False
        finding = case["sourceFinding"]
        return (utc(self.activation_window["start"]) <= utc(finding["activityStart"])
                <= utc(finding["activityEnd"]) <= utc(self.activation_window["end"]))

    def notification_allowed(self, document, entry, *, test_run=None):
        if test_run is not None or not self.case_allowed(document, entry["caseId"]):
            return False
        case = document["cases"].get(entry["caseId"])
        if case and case.get("sourceKind") == "hmi-failed-signins":
            if (self.monitoring_assessor is not None
                    and case.get("monitoringAssessment", {}).get("status") != "completed"):
                return False
            if entry["kind"] == "utility-impact-final" and self.agentic_agents is not None:
                task = document["tasks"].get(entry["taskId"], {})
                return (task.get("status") == "completed"
                        and all(task.get(key, {}).get("status") == "completed" for key in (
                            "operatorCoaching", "responseCoordination", "exposureAssessment")))
        return True

    def work_active(self):
        if not self.enabled:
            return False
        if self.activation_window is None:
            return True
        return utc(self.activation_window["start"]) <= self.clock() < utc(self.activation_window["end"])

    def _current(self, task):
        if task.get("kind") == "hmi-failed-signins":
            if self.failed_signins is None:
                raise CyberReviewDenied("Audit-derived UC-01 processing is not configured")
            return self.failed_signins.handoff(task)
        handoff = self.review.handoff(task["caseId"])
        if (handoff["reportVersion"] != task["reportVersion"]
                or handoff["handoff"]["packetSha256"] != task["packetSha256"]
                or approval_digest(handoff) != task["approvalSha256"]):
            raise CyberReviewDenied("Approved report/review/binding changed; result and notification suppressed")
        return handoff

    def dispatch(self, case_id, actor, expected_revision, report_version, packet_sha256):
        if not self.enabled or self.assessor is None:
            raise CyberReviewDenied("Historical cyber-impact dispatch is disabled")
        canonical_guid(actor)
        integer(expected_revision, 1, 2_147_483_647)
        integer(report_version, 1, 8)
        current = self.review.read(case_id)
        handoff = self.review.handoff(case_id)
        if (current["revision"] != expected_revision or handoff["reportVersion"] != report_version
                or handoff["handoff"]["packetSha256"] != packet_sha256):
            raise CyberReviewConflict("Selected approved report changed; reload before dispatch")
        task_id = str(uuid.uuid5(uuid.NAMESPACE_URL,
                                f"cyber-impact/{UTILITY}/{handoff['handoff']['id']}/{report_version}/{packet_sha256}"))
        task = {"id": task_id, "caseId": case_id, "reportVersion": report_version,
                "packetSha256": packet_sha256, "approvalSha256": approval_digest(handoff),
                "binding": handoff["packet"]["binding"], "dispatchedBy": actor,
                "dispatchedAt": self.clock().isoformat(), "status": "pending", "attempts": 0,
                "lease": None, "reservation": None, "result": None, "error": None}
        def enqueue(document):
            existing = document["tasks"].get(task_id)
            if existing and existing["approvalSha256"] != task["approvalSha256"]:
                raise CyberReviewConflict("Existing dispatch has a different approval binding")
            if not existing:
                document["tasks"][task_id] = task
        self.store.mutate(UTILITY, enqueue)
        return self.status(case_id, report_version)

    def status(self, case_id, report_version):
        canonical_guid(case_id)
        integer(report_version, 1, 8)
        case = self.review.read(case_id)
        selected = next((version for version in case["versions"] if version["version"] == report_version), None)
        if selected is None:
            raise CyberReviewConflict("Report version does not exist in this case")
        document = self.store.read_existing(UTILITY)
        tasks = [deepcopy(item) for item in document["tasks"].values()
                 if item["caseId"] == case_id and item["reportVersion"] == report_version
                 and item["packetSha256"] == selected["packetSha256"]]
        for task in tasks:
            try:
                self._current(task)
                task["currentApproval"] = True
            except CyberReviewDenied:
                task["currentApproval"] = False
                task["result"] = None
                task["visibility"] = "stale-approval-result-suppressed"
            task.pop("lease", None)
        ids = {item["id"] for item in tasks}
        notifications = [{key: value for key, value in item.items()
                          if key not in ("lease", "pollLease", "recipient")}
                         for item in document["notifications"].values() if item.get("taskId") in ids]
        stale_ids = {item["id"] for item in tasks if not item["currentApproval"]}
        for entry in notifications:
            if entry["taskId"] in stale_ids:
                entry.pop("summary", None)
                entry["visibility"] = "stale-approval-notification-suppressed"
        return {"schemaVersion": "1", "utilityId": UTILITY, "caseId": case_id,
                "reportVersion": report_version, "packetSha256": selected["packetSha256"],
                "enabled": self.enabled, "notificationsEnabled": self.notifications_enabled,
                "tasks": tasks, "notifications": notifications, "limitations": LIMITATIONS,
                "deliveryNote": "Submitted/service success is not proof of recipient delivery."}

    def initial_notification(self, case_id, actor):
        if not self.enabled or not self.notifications_enabled or self.initial_router is None:
            raise CyberReviewDenied("Initial security notification dispatch is disabled")
        self.initial_router.admit(case_id, actor)
        return self.initial_status(case_id)

    def initial_status(self, case_id):
        canonical_guid(case_id)
        document = self.store.read(UTILITY)
        case = document["cases"].get(case_id, {})
        message_id = case.get("initialNotificationId")
        entry = document["notifications"].get(message_id)
        return {"utilityId": UTILITY, "caseId": case_id, "enabled": self.enabled,
                "notificationsEnabled": self.notifications_enabled,
                "admissionEnabled": self.initial_router is not None,
                "securityIncident": deepcopy(case.get("securityIncident")),
                "notification": {key: deepcopy(value) for key, value in entry.items()
                                 if key not in ("recipient", "lease", "pollLease")} if entry else None,
                "deliveryNote": "Submitted/service success is not proof of recipient delivery."}

    @staticmethod
    def _owns(task, token, now):
        return bool(task["status"] == "running" and task["lease"]
                    and task["lease"]["token"] == token and utc(task["lease"]["until"]) > now)

    def tick(self):
        if not self.enabled:
            return {"status": "disabled"}
        if self.activation_window and not (
                utc(self.activation_window["start"]) <= self.clock() < utc(self.activation_window["end"])):
            return {"status": "outside-activation-window"}
        now, token = self.clock(), str(uuid.uuid4())
        def claim(document):
            for task in document["tasks"].values():
                if not self.case_allowed(document, task["caseId"]):
                    continue
                if (task["status"] == "pending"
                        and (task.get("kind") != "hmi-failed-signins"
                             or task.get("assessmentMode") == "pinned-foundry-agent")
                        and self.assessor is None):
                    task.update(status="held", error="report-assessor-not-configured")
                if task["status"] == "running" and utc(task["lease"]["until"]) <= now:
                    task.update(status="unknown" if task["reservation"] else "pending", lease=None,
                                error="interrupted-reserved-call-no-automatic-retry" if task["reservation"] else "lease-expired")
                if task["status"] == "pending" and task["attempts"] >= 3:
                    task.update(status="failed", error="pre-call-attempt-limit")
            for task in document["tasks"].values():
                if task["status"] == "pending" and self.case_allowed(document, task["caseId"]):
                    if self.activation_window and task.get("kind") == "hmi-failed-signins":
                        case = document["cases"][task["caseId"]]
                        ready = utc(case["sourceFinding"]["activityEnd"]) + timedelta(minutes=5)
                        if now < ready:
                            continue
                    task.update(status="running", attempts=task["attempts"] + 1,
                                lease={"token": token, "until": (now + timedelta(seconds=LEASE_SECONDS)).isoformat()})
                    break
        document = self.store.mutate(UTILITY, claim)
        task = next((item for item in document["tasks"].values() if self._owns(item, token, now)), None)
        if task is None:
            return {"status": "idle"}
        task_id = task["id"]
        try:
            failed_signins = task.get("kind") == "hmi-failed-signins"
            agentic_followup = failed_signins and task.get("assessmentMode") == "pinned-foundry-agent"
            handoff = self._current(task)
            read_context = (self.review.context.read_followup_context if agentic_followup
                            else self.review.context.read_binding)
            joined = read_context(UTILITY, handoff["packet"]["configurationVersion"])
            if agentic_followup and configuration_digest(joined) != task["followupContextSha256"]:
                raise CyberReviewDenied("Follow-up snapshot differs from its admitted context binding")
            request = historical_packet(handoff, joined, self.evidence, self.clock())
            self._current(task)
            review_incomplete = bool(request["gaps"] and agentic_followup
                                     and self.review_incomplete_history)
            if (review_incomplete and task.get("incompleteHistoryAgentVersion")
                    != self.assessor.incomplete_history_agent_version):
                raise CyberReviewDenied("Gap-only agent pin differs from the admitted historical task")
            if request["gaps"] and not review_incomplete:
                result = {"outcome": "insufficient-evidence", "severity": "low", "evidenceIds": [],
                          "summary": "Historical assessment is insufficient: " + "; ".join(request["gaps"])}
                result["summary"] = result["summary"][:2000]
            elif failed_signins and not agentic_followup:
                from .failed_signins import deterministic_assessment
                result = deterministic_assessment(request)
            else:
                reserved_at = self.clock()
                day = reserved_at.date().isoformat()
                def reserve(document):
                    current = document["tasks"][task_id]
                    if not self._owns(current, token, reserved_at):
                        return
                    if document["assessmentDays"].get(day, 0) >= DAILY_ASSESSMENT_LIMIT:
                        current.update(status="held", error="daily-assessment-cap-reached", lease=None)
                        return
                    document["assessmentDays"][day] = document["assessmentDays"].get(day, 0) + 1
                    current["reservation"] = {"token": token, "utcDay": day}
                saved = self.store.mutate(UTILITY, reserve)
                if not self._owns(saved["tasks"][task_id], token, self.clock()):
                    return {"status": saved["tasks"][task_id]["status"], "taskId": task_id}
                self._current(task)
                if not self.work_active():
                    raise CyberReviewDenied("Activation expired before historical inference")
                result = validate_result(
                    self.assessor.evaluate(request, review_incomplete=True) if review_incomplete
                    else self.assessor.evaluate(request), request)
            result = validate_result(result, request)
            guidance = (joined["operatorGuidance"] if agentic_followup else
                        self.review.context.operator_guidance(UTILITY, task["binding"]["configurationVersion"])
                        if failed_signins else None)
            self._current(task)
            finished = self.clock()
            used_agent = review_incomplete or not request["gaps"] and (not failed_signins or agentic_followup)
            method = ("pinned-foundry-agent-incomplete-history-review" if review_incomplete else
                      "historical-evidence-gate-no-model" if request["gaps"] else
                      "pinned-foundry-agent" if used_agent else "deterministic-configured-limits")
            def commit(document):
                current = document["tasks"][task_id]
                if not self._owns(current, token, finished):
                    return
                current.update(status="completed", lease=None, completedAt=finished.isoformat(),
                               result={**result, "retrievedAt": request["retrievedAt"],
                                       "assessmentMethod": method,
                                       "agentName": "target-cyber-impact" if used_agent else None,
                                       "agentVersion": (self.assessor.incomplete_history_agent_version
                                                        if review_incomplete else
                                                        getattr(self.assessor, "agent_version", None))
                                                       if used_agent else None,
                                       "windows": request["windows"], "coverage": request["coverage"],
                                       "gaps": request["gaps"], "limitations": LIMITATIONS,
                                       "binding": request["binding"],
                                       "securityAssociation": request["securityAssociation"],
                                       "relationships": request.get("relationships", []),
                                       "evidence": {key: request.get(key, []) for key in EVIDENCE_FAMILIES}})
                if guidance is not None:
                    current["result"].update(sourceFinding=request["sourceFinding"], operatorGuidance=guidance)
                if agentic_followup:
                    current["result"].update(utilityIQ=request["utilityIQ"],
                                             followupContextSha256=task["followupContextSha256"])
                if self.notifications_enabled:
                    message_id = "impact-" + uuid.uuid5(uuid.NAMESPACE_URL, task_id).hex
                    document["notifications"][message_id] = {
                        "messageId": message_id, "taskId": task_id, "kind": "utility-impact-final",
                        "utilityId": UTILITY, "caseId": task["caseId"], "reportVersion": task["reportVersion"],
                        "packetSha256": task["packetSha256"], "recipient": APPROVED_RECIPIENT,
                        "severity": result["severity"], "summary": result["outcome"] + ": " + result["summary"][:1800],
                        "status": "pending", "attempts": 0, "lease": None}
                    if task.get("kind") == "hmi-failed-signins":
                        document["notifications"][message_id]["sourceKind"] = "hmi-failed-signins"
            saved = self.store.mutate(UTILITY, commit)
            return {"status": saved["tasks"][task_id]["status"], "taskId": task_id}
        except EXPECTED_FAILURES as error:
            def fail(document):
                current = document["tasks"][task_id]
                if current["lease"] and current["lease"]["token"] == token:
                    stale = isinstance(error, CyberReviewDenied)
                    current.update(status="stale" if stale else "unknown" if current["reservation"] else "pending",
                                   lease=None, error=type(error).__name__)
            saved = self.store.mutate(UTILITY, fail)
            return {"status": saved["tasks"][task_id]["status"], "taskId": task_id}

    def deliver(self, sender):
        if not self.enabled or not self.notifications_enabled:
            return {"status": "disabled"}
        if self.activation_window and not (
                utc(self.activation_window["start"]) <= self.clock() < utc(self.activation_window["end"])):
            return {"status": "outside-activation-window"}
        if sender is None:
            return MonitoringWorkflow.deliver(self, None)
        owner = self
        # Source validation is deliberately outside CAS mutation callbacks.
        document = self.store.read(UTILITY)
        suppressed = []
        for entry in document["notifications"].values():
            if not self.notification_allowed(document, entry):
                continue
            if entry["kind"] == "utility-impact-final" and entry["status"] in ("pending", "failed", "not-configured"):
                try:
                    self._current(document["tasks"][entry["taskId"]])
                except CyberReviewDenied:
                    suppressed.append(entry["messageId"])
        def hold(document):
            for message_id in suppressed:
                entry = document["notifications"][message_id]
                if entry["status"] in ("pending", "failed", "not-configured"):
                    entry.update(status="suppressed", held=True)
        self.store.mutate(UTILITY, hold)
        class Adapter:
            def send(self, entry):
                if not owner.work_active():
                    raise CyberReviewDenied("Activation expired before email submission")
                if not owner.notification_allowed(owner.store.read(UTILITY), entry):
                    raise CyberReviewDenied("Notification prerequisites changed before submission")
                if entry["kind"] == "utility-impact-final":
                    owner._current(owner.store.read(UTILITY)["tasks"][entry["taskId"]])
                return sender.send_cyber(entry)
        return MonitoringWorkflow.deliver(self, Adapter())

    def poll(self, sender):
        if not self.enabled or not self.notifications_enabled:
            return {"status": "disabled"}
        return MonitoringWorkflow.poll(self, sender)

    _poll_response = staticmethod(MonitoringWorkflow._poll_response)
