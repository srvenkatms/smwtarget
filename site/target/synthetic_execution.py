"""Default-off manual synthetic workflow; no global scheduler activation."""
from datetime import datetime
import logging
import threading
import time

from .case_handoff import canonical_guid
from .monitoring_state import (
    DAILY_ASSESSMENT_LIMIT, MAX_BACKLOG, MAX_CASES, MAX_OUTBOX, MAX_TASKS,
    WorkflowCapacity, WorkflowConflict, WorkflowUnavailable,
)
from .monitoring_workflow import EXPECTED_FAILURES, TERMINAL, _identity
from .utility_config import fields

LOG = logging.getLogger(__name__)


class SyntheticExecution:
    def __init__(self, configuration, source, runtime, *, pipeline, wait=None, launch=None):
        fields(configuration, "enabled utilityId configurationVersion queueOnly recipient followup")
        if (configuration["enabled"] is not True or type(configuration["queueOnly"]) is not bool
                or configuration["utilityId"] != source.utility
                or type(configuration["configurationVersion"]) is not int
                or configuration["configurationVersion"] != source.configuration_version
                or runtime is None or runtime.workflow is None or runtime.assessor is None
                or runtime.utility != source.utility
                or runtime.configuration_version != source.configuration_version):
            raise ValueError("Explicit targeted capability and same utility/version assessor required")
        if (not isinstance(configuration["recipient"], str) or not configuration["recipient"].strip()
                or configuration["recipient"] != runtime.workflow.recipient):
            raise ValueError("Only the existing approved notification recipient is supported")
        self.source, self.runtime, self.workflow = source, runtime, runtime.workflow
        self.queue_only, self.recipient = configuration["queueOnly"], configuration["recipient"]
        if (pipeline is None or pipeline.workflow is not self.workflow
                or pipeline.configuration["configurationVersion"] != source.configuration_version):
            raise ValueError("The complete explicitly bound fresh-case pipeline is required")
        self.pipeline = pipeline
        self.wait = wait or time.sleep
        self.launch = launch or self._launch

    @staticmethod
    def _launch(callback):
        threading.Thread(target=callback, name="synthetic-targeted", daemon=True).start()

    def preflight(self):
        self.pipeline.preflight()
        if self.runtime.stopping.is_set():
            raise WorkflowUnavailable("Monitoring is stopping; no test upload is authorized")
        joined, policy = self.workflow._joined(self.source.configuration_version)
        published = self.source.configurations.read_published(
            self.source.utility, self.source.configuration_version)
        if (not policy["monitoring"]["enabled"] or joined["context"]["approvalVerified"] is not True
                or joined["evaluation"]["context"]["status"] != "reviewed"
                or joined.get("mappingGaps") or joined.get("sourceErrors")
                or joined["status"] not in ("ready", "partial")
                or published["contentSha256"] != joined["configuration"]["contentSha256"]
                or not self.queue_only and (self.runtime.sender is None
                                           or policy["notifications"]["recipients"] != [self.recipient])):
            raise WorkflowUnavailable("Published policy/context/source readiness blocked; no upload started")
        document = self.workflow.store.read_existing(self.source.utility)
        now = self.workflow.clock()
        if any("syntheticTest" in task and (task["status"] not in TERMINAL
               or task.get("pipelineStage") in ("pending", "running"))
               for task in document["tasks"].values()):
            raise WorkflowConflict("An existing targeted test is active or held; no new upload started")
        if document["lease"] and self.workflow.clock() < self._lease_end(document):
            raise WorkflowConflict("Another Monitoring task holds the lease; no upload started")
        if (len(document["tasks"]) >= MAX_TASKS
                or sum(task["status"] not in TERMINAL for task in document["tasks"].values()) >= MAX_BACKLOG
                or len(document["cases"]) >= MAX_CASES or len(document["notifications"]) + 2 > MAX_OUTBOX
                or document["assessmentDays"].get(now.date().isoformat(), 0) >= DAILY_ASSESSMENT_LIMIT):
            raise WorkflowCapacity("Assessment/case/outbox capacity blocked; no upload started")
        return published["contentSha256"]

    @staticmethod
    def _lease_end(document):
        from .evidence import utc
        return utc(document["lease"]["until"])

    def start(self, actor, body):
        canonical_guid(actor)
        fields(body, "runId previousRunId scenario confirmed recipient")
        if body["recipient"] != self.recipient:
            raise ValueError("Explicitly confirm the exact configured notification recipient")
        sha = self.preflight()
        task_id = _identity("synthetic-monitoring", self.source.utility, body["runId"])
        self.source.start(actor, {key: value for key, value in body.items() if key != "recipient"},
                          before_upload=lambda plan: self.workflow.admit_test(
                              plan, actor, sha, queue_only=self.queue_only,
                              model_budget=self.pipeline.model_budget,
                              daily_limit=self.pipeline.configuration["dailyLimit"]))
        try:
            self.launch(lambda: self._execute(body["runId"], task_id))
        except (RuntimeError, OSError) as error:
            LOG.exception("Targeted worker could not start; no execution retry")
            self.workflow.fail_test(task_id, "Worker start failed; inspect the saved run")
            raise WorkflowUnavailable("Upload may be accepted but worker could not start; never replay") from error
        entry = next(run for run in self.source._read()["runs"] if run["runId"] == body["runId"])
        return {"utilityId": self.source.utility,
                "run": self.source._projection(entry),
                "execution": self._task(body["runId"])}

    def _execute(self, run_id, task_id):
        claimed = [False]
        def claim(state):
            claimed[0] = False
            task = state["tasks"][task_id]
            if task["syntheticTest"]["runId"] != run_id:
                raise WorkflowConflict("Worker belongs to another synthetic run")
            if task["status"] != "waiting-ingestion" or task.get("executionWorkerClaimedAt"):
                return
            task["executionWorkerClaimedAt"] = self.workflow.clock().isoformat()
            claimed[0] = True
        self.workflow.store.mutate(self.source.utility, claim)
        if not claimed[0]:
            return
        try:
            deadline = time.monotonic() + 300
            for attempt in range(31):
                if self.runtime.stopping.is_set():
                    raise WorkflowUnavailable("Runtime stopped; remaining test actions held")
                value = self.source.read(run_id)
                if time.monotonic() >= deadline:
                    raise WorkflowUnavailable("Ingestion observation budget expired; no assessment started")
                if value["run"]["status"] != "upload-accepted":
                    raise WorkflowUnavailable("Submission is uncertain; assessment held")
                if value["ingestion"]["complete"]:
                    self.workflow.confirm_test_ingestion(task_id, value["eventIds"])
                    break
                if attempt == 30 or time.monotonic() >= deadline:
                    raise WorkflowUnavailable("Exact ingestion verification budget exhausted; no re-upload")
                self.wait(10)
            result = self.workflow.execute_test(task_id)
            if result["taskId"] != task_id or result["status"] not in (
                    "no-concern", "potential-concern", "insufficient-evidence"):
                raise WorkflowUnavailable("Targeted assessment did not complete; inspect saved task")
            self._notice_stage(run_id, task_id)
            self._full_pipeline(run_id, task_id)
        except EXPECTED_FAILURES as error:
            LOG.exception("Targeted synthetic test failed; no retry or unrelated delivery")
            self.workflow.fail_test(task_id, str(error))

    def _notice_stage(self, run_id, task_id, message_ids=None):
        if self.queue_only:
            return
        try:
            self._deliver(run_id, task_id, message_ids)
        except EXPECTED_FAILURES as error:
            LOG.exception("Selected notification held; investigation does not wait for email success")
            self.workflow.store.mutate(self.source.utility, lambda state:
                state["tasks"][task_id].update(notificationError=str(error), notificationStage="finished"))

    def _full_pipeline(self, run_id, task_id):
        state = self.workflow.store.read_existing(self.source.utility)
        cases = state["tasks"][task_id].get("caseSnapshots", [])
        def mark(status, reason=""):
            self.workflow.store.mutate(self.source.utility, lambda state:
                state["tasks"][task_id].update(pipelineStage=status, pipelineReason=reason))
        if not cases:
            mark("not-applicable", "No concern case; no investigation or notice is forced")
            return
        if len(cases) != 1 or cases[0]["creation"] != "new":
            mark("held", "Fresh continuation requires one newly created case; existing cases are not replayed")
            return
        case_id = cases[0]["id"]
        mark("running")
        try:
            deadline = time.monotonic() + 310
            for attempt in range(32):
                result = self.pipeline.run_case(case_id)
                if result["status"] != "waiting-historical-window":
                    break
                if attempt == 31 or time.monotonic() >= deadline:
                    raise WorkflowUnavailable("Historical window is not ready; no model replay")
                self.wait(10)
            if result["status"] != "awaiting-human-review":
                raise WorkflowUnavailable("Full case pipeline did not complete; inspect saved stage receipts")
            snapshot = self.pipeline.snapshot(case_id)
            notice = snapshot["followUp"].get("notification")
            if notice:
                self.workflow.store.mutate(self.source.utility, lambda state:
                    state["tasks"][task_id]["notificationIds"].append(notice["messageId"]))
                self._notice_stage(run_id, task_id, [notice["messageId"]])
            mark("finished")
        except EXPECTED_FAILURES as error:
            LOG.exception("Full selected-case pipeline held; saved actual stages remain observable")
            mark("held", str(error))

    def _deliver(self, run_id, task_id, selected_ids=None):
        document = self.workflow.store.read_existing(self.source.utility)
        joined, policy = self.workflow._joined(self.source.configuration_version)
        task = document["tasks"][task_id]
        if (self.runtime.stopping.is_set() or self.runtime.sender is None
                or not policy["monitoring"]["enabled"]
                or policy["notifications"]["recipients"] != [self.recipient]
                or task["syntheticTest"]["configurationSha256"] != joined["configuration"]["contentSha256"]):
            raise WorkflowUnavailable("Recipient/policy/runtime changed before send; all test notices remain held")
        message_ids = selected_ids if selected_ids is not None else document["tasks"][task_id].get("notificationIds", [])
        if len(message_ids) > 1:
            raise WorkflowUnavailable("More than one eligible test notice; all remain held, no email attempted")
        for message_id in message_ids:
            def authorize(state):
                notice = state["notifications"][message_id]
                if (notice.get("syntheticTestRunId") != run_id or notice["attempts"] != 0
                        or notice["status"] not in ("not-configured", "pending") or notice["held"] is not True
                        or notice["recipient"] != self.recipient):
                    raise WorkflowConflict("Selected synthetic outbox cannot be replayed or rebound")
                notice.update(held=False, maximumSendAttempts=1)
            self.workflow.store.mutate(self.source.utility, authorize)
            def ready(entry):
                current, selected_policy = self.workflow._joined(self.source.configuration_version)
                if (self.runtime.stopping.is_set() or self.runtime.sender is None
                        or not selected_policy["monitoring"]["enabled"]
                        or selected_policy["notifications"]["recipients"] != [self.recipient]
                        or entry["recipient"] != self.recipient
                        or current["configuration"]["contentSha256"] != task["syntheticTest"]["configurationSha256"]):
                    raise WorkflowUnavailable("Recipient/policy/runtime changed at send; notice held without submission")
                if entry.get("targetedFollowupId"):
                    snapshot = self.pipeline.snapshot(entry["concernId"])
                    if (snapshot["capabilities"]["restriction"]
                            or snapshot["sourceSha256"] != entry["sourceSha256"]):
                        raise WorkflowUnavailable("Full findings/history changed at send; notice held")
            sent = self.workflow.deliver(self.runtime.sender, message_id=message_id, test_run=run_id,
                                         before_send=ready)
            if sent["messageId"] != message_id:
                raise WorkflowUnavailable("Targeted sender did not return the selected outbox")
            if sent["status"] == "not-configured":
                raise WorkflowUnavailable("Selected email held by send-time readiness; no submission")
            for attempt in range(3):
                notice = self.workflow.store.read_existing(self.source.utility)["notifications"][message_id]
                if (notice["status"] != "submitted" or notice.get("held")
                        or notice.get("serviceStatus") in ("Succeeded", "Failed", "Canceled", "unknown")
                        or notice.get("pollExhausted")):
                    break
                if attempt:
                    self.wait(10)
                polled = self.workflow.poll(self.runtime.sender, message_id=message_id, test_run=run_id)
                if polled["messageId"] != message_id:
                    raise WorkflowUnavailable("Targeted poll did not return the selected outbox")
        self.workflow.store.mutate(
            self.source.utility,
            lambda state: state["tasks"][task_id].update(notificationStage="finished"))

    def _task(self, run_id):
        task_id = _identity("synthetic-monitoring", self.source.utility, run_id)
        document = self.workflow.store.read_existing(self.source.utility)
        task = document["tasks"].get(task_id)
        if task is None:
            return {"status": "unavailable", "reason": "No targeted task was admitted for this run"}
        binding = task.get("syntheticTest")
        if (not binding or binding["runId"] != run_id or binding["queueOnly"] != self.queue_only
                or task["configurationVersion"] != self.source.configuration_version):
            raise WorkflowUnavailable("Selected task differs from the exact test binding")
        unfinished = task["status"] not in TERMINAL or (
            task["status"] == "completed" and task["error"] is None and not self.queue_only
            and task.get("pipelineStage") not in ("finished", "held", "not-applicable"))
        expired = (unfinished
                   and datetime.fromisoformat(task["executionExpiresAt"]) <= self.workflow.clock())
        cases = task.get("caseSnapshots", [])
        notices = []
        for key in task.get("notificationIds", []):
            notice = document["notifications"][key]
            if notice.get("syntheticTestRunId") != run_id:
                raise WorkflowUnavailable("Targeted notice binding differs")
            notices.append({"messageId": key, "concernId": notice["concernId"],
                            "status": "queued-held" if notice.get("held") and not notice["attempts"] else notice["status"],
                            "attempts": notice["attempts"],
                            **{key: notice[key] for key in ("operationId", "serviceStatus", "held",
                                                           "pollExhausted", "createdAt", "attemptedAt",
                                                           "lastPolledAt") if key in notice},
                            "reason": notice.get("holdReason", "Submitted/service success is not verified recipient delivery")})
        full = None
        if len(cases) == 1 and cases[0]["creation"] == "new":
            full = self.pipeline.snapshot(cases[0]["id"], run_id)
        follow = full["followUp"] if full else None
        return {"taskId": task_id, "runId": run_id, "queueOnly": self.queue_only,
                "configurationVersion": task["configurationVersion"],
                "configurationSha256": binding["configurationSha256"],
                "eventIds": binding["eventIds"], "status": task["status"],
                "assessmentStatus": task["assessmentStatus"], "error": task["error"],
                "notificationError": task.get("notificationError"),
                "pipelineStage": task.get("pipelineStage"), "pipelineReason": task.get("pipelineReason"),
                "assessment": task.get("assessment"), "modelReceipt": task.get("modelReceipt"),
                "completedAt": task.get("completedAt"),
                "timeline": [{"stage": label, "at": task[key]} for key, label in
                             (("admittedAt", "Targeted task admitted"),
                              ("ingestionVerifiedAt", "Exact ingestion verified"),
                              ("executionWorkerClaimedAt", "One full-pipeline worker claimed"),
                              ("startedAt", "Assessment lease claimed"),
                              ("completedAt", "Assessment persisted")) if key in task],
                "inputSummary": task.get("inputSummary", []),
                "modelBudget": task.get("modelBudget"),
                "otherInputsMayBeIncluded": True,
                "cases": cases, "notifications": notices,
                "followup": {"status": follow["status"] if follow else task.get("pipelineStage", "pending"),
                             "stages": follow.get("stages", {}) if follow else {},
                             "reason": task.get("pipelineReason") or (full["capabilities"]["restriction"] if full else "")
                             or "", "case": full},
                "humanReview": {"status": "recorded" if follow and follow.get("review") else
                                "blocked" if follow and follow.get("draft") and full["capabilities"]["restriction"] else
                                "pending" if follow and follow.get("draft") else
                                "not-recorded" if cases else "not-applicable",
                                "review": follow.get("review") if follow else None,
                                "reason": full["capabilities"]["restriction"] if full and full["capabilities"]["restriction"]
                                else "Actual authorized human review only; no automated approval"},
                "terminal": expired or task["status"] in TERMINAL and (
                    task["error"] is not None or task.get("pipelineStage") in ("finished", "held", "not-applicable")),
                "interrupted": expired,
                "reason": ("Execution observation expired; inspect the saved task. No automatic resume or retry."
                           if expired else "Exact manual full-accelerator task; global scheduling unchanged")}

    def read(self, run_id=None):
        value = self.source.read(run_id)
        value["execution"] = self._task(value["run"]["runId"]) if value["run"] else None
        task = value["execution"]
        if task and task.get("taskId"):
            value["assessment"] = {
                "status": "evaluated" if task["status"] == "completed" else "not-evaluated",
                "scope": "targeted-synthetic-task",
                "reason": task["error"] or task["assessmentStatus"],
                "evaluations": ([{"outcome": task["assessmentStatus"], "completedAt": task["completedAt"]}]
                                if task["status"] == "completed" else []),
            }
            value["notifications"] = {
                "status": "evaluated" if task["notifications"] else "not-evaluated",
                "scope": "selected-targeted-outboxes",
                "reason": ("Actual outbox/service receipts shown below; recipient delivery is unverified"
                           if task["notifications"] else "No new eligible outbox is saved for this run"),
            }
        return value
