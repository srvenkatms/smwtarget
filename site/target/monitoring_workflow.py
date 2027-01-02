"""Bounded read-only assessment workflow; cases and outboxes commit atomically."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import logging
import uuid

from azure.core.exceptions import AzureError

from .evidence import utc
from .monitoring_contract import assessment_permitted, evidence_gaps, validate_input, validate_result
from .monitoring_state import (
    DAILY_ASSESSMENT_LIMIT, MAX_BACKLOG, MAX_TASKS, WorkflowCapacity, WorkflowConflict,
    MAX_STATUS_CHECKS, MAX_PROCESSED_OBSERVATIONS, WorkflowUnavailable, valid_service_status,
)
from .utility_config import configuration_digest, encoded, identifier, integer, validate_configuration
from .sentinel_monitoring import checked_reference, monitoring_decision

LEASE_SECONDS = 120
MAX_ATTEMPTS = 3
TASK_MAX_AGE_SECONDS = 86400
APPROVED_RECIPIENT = "srvenkat@microsoft.com"
TERMINAL = ("completed", "expired")
EXPECTED_FAILURES = (RuntimeError, ValueError, TypeError, KeyError, OSError, AzureError)
LOG = logging.getLogger(__name__)


def _now(value):
    if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
        raise ValueError("An explicit UTC workflow clock is required")
    return value


def _identity(*parts):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, encoded(list(parts))))


def _visibility(status, now, details=None):
    return {"status": status, "observedAt": now.isoformat(), "details": details or []}


class MonitoringWorkflow:
    """One tick admits due slots and executes at most one leased assessment.

    A context provider is the server-scoped MonitoringContext (including workspace).
    The assessor accepts its joined read-only output, never equipment/tool authority.
    No delivery takes place in tick(); deliver() is a separate outbox consumer.
    """

    def __init__(self, store, context_provider, assessor, *, utility, configuration_version,
                 recipient, clock=None, sentinel_source=None, scheduled=True):
        self.store, self.context_provider, self.assessor = store, context_provider, assessor
        self.utility = identifier(utility)
        integer(configuration_version, 1, 2_147_483_647)
        if recipient != APPROVED_RECIPIENT:
            raise ValueError("An explicit server-approved monitoring recipient is required")
        self.configuration_version, self.recipient = configuration_version, recipient
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        if type(scheduled) is not bool:
            raise ValueError("Explicit scheduled Monitoring setting required")
        self.sentinel_source, self.scheduled = sentinel_source, scheduled

    def _ingest_sentinel(self, now, published):
        message = self.sentinel_source.receive()
        if message is None:
            return
        reference = checked_reference(self.sentinel_source.reference(message))
        if (reference["utilityId"] != self.utility
                or reference["configurationVersion"] != self.configuration_version
                or reference["configurationSha256"] != published["contentSha256"]
                or utc(reference["createdAt"]) > now + timedelta(seconds=30)):
            raise ValueError("Sentinel task differs from the selected Monitoring runtime")
        task_id = _identity("sentinel-monitoring", self.utility, reference["incidentResourceId"],
                            reference["packetSha256"])
        def admit(document):
            existing = document["tasks"].get(task_id)
            if existing is not None:
                if existing.get("sentinelTrigger") != reference:
                    raise ValueError("Existing Sentinel task differs; no overwrite")
                return
            if (len(document["tasks"]) >= MAX_TASKS
                    or sum(task["status"] not in TERMINAL for task in document["tasks"].values()) >= MAX_BACKLOG):
                raise WorkflowCapacity("Monitoring history/backlog full; Sentinel message not acknowledged")
            document["tasks"][task_id] = {
                "id": task_id, "configurationVersion": self.configuration_version,
                "slot": reference["createdAt"], "admittedAt": now.isoformat(),
                "status": "pending", "attempts": 0, "lease": None, "attemptToken": None,
                "assessmentStatus": "pending", "error": None, "sentinelTrigger": reference,
            }
        self.store.mutate(self.utility, admit)
        self.sentinel_source.acknowledge(message)

    def _joined(self, version):
        joined = deepcopy(self.context_provider.read(self.utility, version))
        published = joined["configuration"]
        policy = validate_configuration(published["configuration"], self.utility)
        if (joined["utilityId"] != self.utility or published["utilityId"] != self.utility
                or published["version"] != version
                or published["contentSha256"] != configuration_digest(policy)):
            raise ValueError("Monitoring context differs from the selected published utility policy")
        return joined, policy

    def _admit(self, document, now, policy):
        interval = policy["monitoring"]["intervalSeconds"]
        slot = int(now.timestamp()) // interval * interval
        key = str(self.configuration_version)
        scheduler = document["scheduler"].get(key)
        if scheduler and scheduler["intervalSeconds"] != interval:
            raise ValueError("A published version cannot change cadence")
        next_slot = scheduler["lastSlot"] + interval if scheduler and "lastSlot" in scheduler else slot
        active = sum(task["status"] not in TERMINAL for task in document["tasks"].values())
        if (document["visibility"] and document["visibility"]["status"] == "backlog-full"
                and active < MAX_BACKLOG):
            document["visibility"] = _visibility("available" if document["lastEvaluation"] else "not-evaluated", now)
        while next_slot <= slot:
            if active >= MAX_BACKLOG:
                document["visibility"] = _visibility("backlog-full", now)
                break
            if len(document["tasks"]) >= MAX_TASKS:
                raise WorkflowCapacity("Task history capacity reached; checkpoint not advanced")
            task_id = _identity("monitoring-task", self.utility, self.configuration_version, next_slot)
            document["tasks"][task_id] = {
                "id": task_id, "configurationVersion": self.configuration_version,
                "slot": datetime.fromtimestamp(next_slot, timezone.utc).isoformat(),
                "admittedAt": now.isoformat(), "status": "pending", "attempts": 0,
                "lease": None, "attemptToken": None, "assessmentStatus": "pending", "error": None,
            }
            document["scheduler"].setdefault(key, {}).update(
                intervalSeconds=interval, lastSlot=next_slot, lastTaskId=task_id)
            active += 1
            next_slot += interval

    def _claim(self, document, now, token):
        lease = document["lease"]
        if lease and utc(lease["until"]) > now:
            return
        document["lease"] = None
        for task in sorted(document["tasks"].values(), key=lambda item: (
                "sentinelTrigger" not in item, item["slot"], item["id"])):
            if "syntheticTest" in task:
                continue
            if task["status"] in TERMINAL:
                continue
            if not self.scheduled and "sentinelTrigger" not in task:
                continue
            if (task["attempts"] >= MAX_ATTEMPTS
                    or (now - utc(task["slot"])).total_seconds() > TASK_MAX_AGE_SECONDS):
                task.update(status="expired", assessmentStatus="failed", lease=None,
                            error="attempt-limit" if task["attempts"] >= MAX_ATTEMPTS else "task-too-old")
                document["visibility"] = _visibility("assessment-expired", now, [task["id"], task["error"]])
                continue
            task.update(status="running", attempts=task["attempts"] + 1,
                        attemptToken=token,
                        assessmentStatus="running", lease={"token": token,
                                                         "until": (now + timedelta(seconds=LEASE_SECONDS)).isoformat()})
            document["lease"] = {"taskId": task["id"], **task["lease"]}
            return

    def _owns(self, document, task_id, token, now):
        lease = document["lease"]
        return bool(lease and lease["taskId"] == task_id and lease["token"] == token
                    and utc(lease["until"]) > now)

    def _reserve_assessment(self, task_id, token, *, security_reference=None):
        """Charge before calling the assessor; crashes/unknown outcomes never refund."""
        now = _now(self.clock())
        day = now.date().isoformat()
        def reserve(document):
            if not self._owns(document, task_id, token, now):
                return
            task = document["tasks"][task_id]
            if security_reference is not None:
                task["decision"] = monitoring_decision("not-assessed", reference=security_reference)
            if task.get("assessmentReservation", {}).get("token") == token:
                return
            budget = task.get("modelBudget")
            if budget:
                if budget["utcDay"] != day or budget["remaining"] < 1:
                    raise WorkflowUnavailable("Reserved full-pipeline model budget expired or exhausted")
                budget["remaining"] -= 1
                task["assessmentReservation"] = {"utcDay": day, "token": token}
                return
            attempts = document["assessmentDays"].get(day, 0)
            if attempts >= DAILY_ASSESSMENT_LIMIT:
                task.update(status="pending", assessmentStatus="daily-assessment-cap-reached",
                            attempts=task["attempts"] - 1, lease=None)
                document["lease"] = None
                if "syntheticTest" not in task:
                    document["visibility"] = _visibility("daily-assessment-cap-reached", now, [{
                        "utcDay": day, "attempts": attempts, "limit": DAILY_ASSESSMENT_LIMIT,
                    }])
                return
            document["assessmentDays"][day] = attempts + 1
            task["assessmentReservation"] = {"utcDay": day, "token": token}
        saved = self.store.mutate(self.utility, reserve)
        task = saved["tasks"][task_id]
        if task["attemptToken"] == token and task["assessmentStatus"] == "daily-assessment-cap-reached":
            return "daily-assessment-cap-reached"
        if (self._owns(saved, task_id, token, now)
                and task.get("assessmentReservation", {}).get("token") == token):
            return "reserved"
        return "lease-lost"

    def _evidence_progress(self, document, request, joined):
        key = str(request["configurationVersion"])
        prior = document["scheduler"][key].get("evidenceProgress")
        start, end = utc(request["windowStart"]), utc(request["windowEnd"])
        if prior and end < utc(prior["windowEnd"]):
            raise ValueError("Monitoring evidence retrieval time cannot move backwards")
        processed = deepcopy(prior["processed"]) if prior else {}
        current, new, late = {}, 0, 0
        for item in request["observations"]:
            reference = item["provenance"]
            identity = configuration_digest([
                reference["workspaceId"], reference["table"], reference["recordId"],
                item["assetId"], item["tag"],
            ])
            content = {field: item[field] for field in
                       ("id", "assetId", "tag", "unit", "value", "quality", "provenance")}
            content["observedAt"] = utc(item["observedAt"]).isoformat()
            entry = {"sha256": configuration_digest(content), "observedAt": content["observedAt"]}
            if identity in processed:
                if processed[identity] != entry:
                    raise ValueError("A processed source measurement changed; review is required")
            else:
                new += 1
                late += bool(prior and utc(item["observedAt"]) <= utc(prior["windowEnd"]))
            current[identity] = entry
        processed = {identity: entry for identity, entry in processed.items()
                     if utc(entry["observedAt"]) >= start}
        processed.update(current)
        other_count = sum(len(scheduler.get("evidenceProgress", {}).get("processed", {}))
                          for version, scheduler in document["scheduler"].items() if version != key)
        if len(processed) + other_count > MAX_PROCESSED_OBSERVATIONS:
            raise WorkflowCapacity("Monitoring evidence ledger full; no assessment or evidence acknowledgement")
        snapshot = configuration_digest({
            "configurationSha256": request["configurationSha256"], "context": request["context"],
            "observations": current, "knowledge": joined.get("knowledge", []),
            "mappingGaps": joined.get("mappingGaps", []), "sourceErrors": joined.get("sourceErrors", []),
        })
        gap = deepcopy(prior["coverageGap"]) if prior else None
        if prior and start > utc(prior["windowEnd"]):
            gap = {"windowStart": gap["windowStart"] if gap else prior["windowEnd"],
                   "windowEnd": start.isoformat()}
        progress = {"snapshotSha256": snapshot, "windowEnd": end.isoformat(),
                    "taskId": request["evaluationId"], "processed": processed, "coverageGap": gap}
        counts = {"newObservations": new, "reusedObservations": len(current) - new,
                  "lateObservations": late}
        return progress, counts, bool(prior and prior["snapshotSha256"] == snapshot)

    def admit_test(self, plan, actor, configuration_sha256, *, queue_only=True, model_budget=0, daily_limit=None):
        """Reserve a targeted task; ordinary workers never claim it."""
        from .case_handoff import canonical_guid
        canonical_guid(actor)
        canonical_guid(plan["runId"])
        if plan["utilityId"] != self.utility:
            raise ValueError("Synthetic task belongs to another utility")
        ids = [row["EventId"] for row in plan["records"]]
        if len(ids) not in (3, 6) or len(set(ids)) != len(ids):
            raise ValueError("One bounded exact synthetic batch is required")
        for value in ids:
            canonical_guid(value)
        task_id = _identity("synthetic-monitoring", self.utility, plan["runId"])
        now = _now(self.clock())
        if type(queue_only) is not bool:
            raise ValueError("Explicit targeted notification mode required")
        if (type(model_budget) is not int or not 0 <= model_budget <= DAILY_ASSESSMENT_LIMIT
                or daily_limit is not None and (type(daily_limit) is not int or not 1 <= daily_limit <= 4)):
            raise ValueError("Bounded full-pipeline model/task reservations required")
        binding = {"runId": plan["runId"], "actorId": actor, "queueOnly": queue_only,
                   "configurationSha256": configuration_sha256, "eventIds": sorted(ids),
                   "processEventIds": sorted(plan["processEventIds"])}
        def admit(document):
            if task_id in document["tasks"]:
                raise WorkflowConflict("Synthetic task already admitted; never replay")
            if (len(document["tasks"]) >= MAX_TASKS
                    or sum(task["status"] not in TERMINAL for task in document["tasks"].values()) >= MAX_BACKLOG):
                raise WorkflowCapacity("Monitoring task history/backlog full")
            day = now.date().isoformat()
            if model_budget:
                if (document["assessmentDays"].get(day, 0) + model_budget > DAILY_ASSESSMENT_LIMIT
                        or daily_limit is not None and sum(
                            bool(task.get("modelBudget")) and task["admittedAt"][:10] == day
                            for task in document["tasks"].values()) >= daily_limit):
                    raise WorkflowCapacity("Full-pipeline daily reservation unavailable before upload")
                document["assessmentDays"][day] = document["assessmentDays"].get(day, 0) + model_budget
            document["tasks"][task_id] = {
                "id": task_id, "configurationVersion": self.configuration_version,
                "slot": now.isoformat(), "admittedAt": now.isoformat(),
                "executionExpiresAt": (now + timedelta(minutes=30)).isoformat(),
                "status": "waiting-ingestion", "attempts": 0, "lease": None,
                "pipelineStage": "pending",
                "attemptToken": None, "assessmentStatus": "waiting-ingestion", "error": None,
                "syntheticTest": binding,
                **({"modelBudget": {"utcDay": day, "reserved": model_budget, "remaining": model_budget}}
                   if model_budget else {}),
            }
        self.store.mutate(self.utility, admit)
        return task_id

    def fail_test(self, task_id, reason):
        def fail(document):
            task = document["tasks"][task_id]
            if "syntheticTest" not in task:
                raise ValueError("Only a synthetic task may be held")
            task.update(pipelineStage="held", pipelineReason=reason)
            if task["status"] not in TERMINAL:
                task.update(status="expired", assessmentStatus="failed", error=reason, lease=None)
                if document["lease"] and document["lease"]["taskId"] == task_id:
                    document["lease"] = None
            else:
                task["error"] = reason
        self.store.mutate(self.utility, fail)

    def execute_test(self, task_id):
        return self._tick(test_task=task_id)

    def confirm_test_ingestion(self, task_id, event_ids):
        now = _now(self.clock())
        def confirm(document):
            task = document["tasks"][task_id]
            if (task["status"] != "waiting-ingestion" or "syntheticTest" not in task
                    or sorted(event_ids) != task["syntheticTest"]["eventIds"]):
                raise WorkflowConflict("Only exact admitted test EventIds may confirm ingestion")
            task["ingestionVerifiedAt"] = now.isoformat()
        self.store.mutate(self.utility, confirm)

    def tick(self):
        return self._tick()

    def _tick(self, *, test_task=None):
        now = _now(self.clock())
        try:
            joined, policy = self._joined(self.configuration_version)
        except EXPECTED_FAILURES:
            if test_task is None:
                self.store.mutate(self.utility, lambda doc: doc.update(
                    visibility=_visibility("context-unavailable", now)))
            return {"status": "context-unavailable", "taskId": test_task}
        if not policy["monitoring"]["enabled"]:
            if test_task is None:
                self.store.mutate(self.utility, lambda doc: doc.update(
                    visibility=_visibility("disabled", now)))
            return {"status": "disabled", "taskId": test_task}
        if self.sentinel_source is not None and test_task is None:
            self._ingest_sentinel(now, joined["configuration"])
        token = str(uuid.uuid4())
        def admit_and_claim(document):
            if test_task is not None:
                task = document["tasks"][test_task]
                if ("syntheticTest" not in task or task["status"] != "waiting-ingestion"
                        or task["attempts"] != 0
                        or "ingestionVerifiedAt" not in task
                        or task["configurationVersion"] != self.configuration_version
                        or task["syntheticTest"]["configurationSha256"] != joined["configuration"]["contentSha256"]):
                    raise WorkflowConflict("Exact synthetic task cannot be replayed or rebound")
                if document["lease"] and utc(document["lease"]["until"]) > now:
                    raise WorkflowConflict("Monitoring is executing another task; synthetic test held")
                task.update(status="running", attempts=1, attemptToken=token,
                            assessmentStatus="running", startedAt=now.isoformat(),
                            lease={"token": token, "until": (now + timedelta(seconds=LEASE_SECONDS)).isoformat()})
                document["lease"] = {"taskId": test_task, **task["lease"]}
                return
            document["scheduler"].setdefault(
                str(self.configuration_version), {"intervalSeconds": policy["monitoring"]["intervalSeconds"]})
            event_pending = any("sentinelTrigger" in task and task["status"] not in TERMINAL
                                for task in document["tasks"].values())
            if self.scheduled and not event_pending:
                self._admit(document, now, policy)
            self._claim(document, now, token)
        document = self.store.mutate(self.utility, admit_and_claim)
        lease = document["lease"]
        if not lease or lease["token"] != token:
            return {"status": "idle", "taskId": None}
        task_id = lease["taskId"]
        task = document["tasks"][task_id]
        synthetic = task.get("syntheticTest")
        progress, counts, security_reference = None, None, None
        try:
            if task["configurationVersion"] != self.configuration_version:
                joined, policy = self._joined(task["configurationVersion"])
            joined["evaluation"]["evaluationId"] = task_id
            request = validate_input(
                joined["evaluation"], self.utility, configuration=policy,
                configuration_version=task["configurationVersion"], workspace=self.context_provider.workspace)
            if not policy["monitoring"]["enabled"]:
                result, status, details = None, "disabled", []
            else:
                if synthetic is not None:
                    document["tasks"][task_id]["inputSummary"] = [
                        {**{key: item[key] for key in ("assetId", "tag", "unit", "value", "observedAt")},
                         "eventId": item["provenance"]["recordId"]}
                        for item in request["observations"]
                        if item["provenance"]["recordId"] in synthetic["processEventIds"]]
                    actual_ids = {item["provenance"]["recordId"] for item in request["observations"]}
                    if not set(synthetic["processEventIds"]) <= actual_ids:
                        raise ValueError("Generated process EventIds are missing from selected assessment context")
                if "sentinelTrigger" in task:
                    if self.sentinel_source is None:
                        raise RuntimeError("Sentinel task transport is not configured; no unbound assessment")
                    joined["sentinelEvidence"] = self.sentinel_source.load(
                        task["sentinelTrigger"], joined, self.context_provider.workspace)
                    loaded_reference = checked_reference(joined["sentinelEvidence"]["reference"])
                    if loaded_reference != task["sentinelTrigger"]:
                        raise ValueError("Loaded Sentinel finding differs from the admitted task")
                    security_reference = loaded_reference
                gaps = evidence_gaps(request, policy)
                age = (now - utc(request["evaluatedAt"])).total_seconds()
                if age < -30 or age > policy["monitoring"]["freshnessSeconds"]:
                    gaps = gaps + [{"code": "evaluation-stale"}]
                if ((not assessment_permitted(request, policy) and security_reference is None)
                        or age < -30
                        or age > policy["monitoring"]["freshnessSeconds"]
                        or joined.get("status") not in ("ready", "partial")
                        or request["context"]["status"] != "reviewed"
                        or joined["context"]["approvalVerified"] is not True):
                    result, status = None, "insufficient-evidence"
                    details = gaps or [{"code": "context-not-ready"}]
                else:
                    if "sentinelTrigger" in task or synthetic is not None:
                        unchanged = False
                    else:
                        progress, counts, unchanged = self._evidence_progress(document, request, joined)
                    if unchanged:
                        result, status, details = None, "no-new-evidence", [counts]
                    else:
                        reservation = self._reserve_assessment(
                            task_id, token, security_reference=security_reference)
                        if reservation != "reserved":
                            return {"status": reservation, "taskId": task_id}
                        result = validate_result(
                            self.assessor.evaluate(joined), request, self.utility,
                            configuration=policy, configuration_version=task["configurationVersion"],
                            workspace=self.context_provider.workspace)
                        status, details = result["outcome"], result["gaps"]
                        if status == "insufficient-evidence":
                            progress = None
        except (WorkflowConflict, WorkflowUnavailable, WorkflowCapacity):
            raise
        except EXPECTED_FAILURES as error:
            LOG.exception("Monitoring assessment failed; no evidence progress was acknowledged")
            finished = _now(self.clock())
            def failed(document):
                if self._owns(document, task_id, token, finished):
                    task = document["tasks"][task_id]
                    terminal = synthetic is not None or task["attempts"] >= MAX_ATTEMPTS
                    task.update(status="expired" if terminal else "pending",
                                assessmentStatus="failed" if terminal else "retry-pending",
                                error=type(error).__name__, lease=None)
                    if security_reference is not None:
                        task["decision"] = monitoring_decision("not-assessed", reference=security_reference)
                    document["lease"] = None
                    if synthetic is None:
                        document["visibility"] = _visibility(
                            "assessment-expired" if terminal else "assessment-retry-pending", finished, [task_id])
            saved = self.store.mutate(self.utility, failed)
            current = saved["tasks"][task_id]
            return {"status": current["assessmentStatus"] if current["attemptToken"] == token else "lease-lost",
                    "taskId": task_id}
        finished = _now(self.clock())
        def complete(document):
            if not self._owns(document, task_id, token, finished):
                return
            if result is not None:
                self._apply_result(document, result, request, policy, finished,
                                   test_run=synthetic["runId"] if synthetic else None)
            if progress is not None:
                document["scheduler"][str(task["configurationVersion"])]["evidenceProgress"] = progress
            document["tasks"][task_id].update(status="completed", assessmentStatus=status,
                                             lease=None, completedAt=finished.isoformat())
            if (self.utility == "utility-sync" or synthetic is not None) and result is not None:
                document["tasks"][task_id]["assessment"] = deepcopy(result)
                document["tasks"][task_id]["sourceReferences"] = [
                    self._reference(item) for item in request["observations"] if item["id"] in result["evidenceIds"]]
                receipt = getattr(self.assessor, "last_receipt", None)
                if receipt is not None and receipt.get("evaluationId") == request["evaluationId"]:
                    document["tasks"][task_id]["modelReceipt"] = deepcopy(receipt)
            if synthetic is not None:
                document["tasks"][task_id]["caseIds"] = [
                    key for key, case in document["cases"].items()
                    if case.get("evaluationId") == task_id]
                document["tasks"][task_id]["notificationIds"] = [
                    key for key, notice in document["notifications"].items()
                    if notice.get("syntheticTestRunId") == synthetic["runId"]]
                document["tasks"][task_id]["caseSnapshots"] = [
                    {"id": key, "summary": document["cases"][key]["summary"],
                     "creation": ("new" if document["cases"][key]["notificationId"]
                                  in document["tasks"][task_id]["notificationIds"] else "existing"),
                     "scope": "Persisted concern at this assessment; not a confirmed incident"}
                    for key in document["tasks"][task_id]["caseIds"]]
            if "sentinelTrigger" in task:
                document["tasks"][task_id]["assessment"] = deepcopy(result)
                document["tasks"][task_id]["decision"] = monitoring_decision(
                    status if status in ("no-concern", "potential-concern", "insufficient-evidence")
                    else "not-assessed", reference=security_reference,
                    summary=result["summary"] if result is not None else None)
                document["tasks"][task_id]["assessmentScope"] = (
                    "Independent reported Sentinel concern and current monitored plant assessment. "
                    "Missing or normal current plant evidence never dismisses the native incident; "
                    "the assessment summary distinguishes any possible link, no supported link or "
                    "insufficient evidence. Neither association nor lack of one proves a cause.")
            if counts is not None:
                document["tasks"][task_id]["evidenceCounts"] = counts
            document["lease"] = None
            if synthetic is not None:
                return
            document["lastEvaluation"] = {
                "taskId": task_id, "status": status, "evaluatedAt": request["evaluatedAt"],
                "configurationVersion": task["configurationVersion"], "completedAt": finished.isoformat(),
            }
            if "sentinelTrigger" in task:
                document["lastEvaluation"]["decision"] = deepcopy(document["tasks"][task_id]["decision"])
            if document["visibility"] is None or document["visibility"]["status"] != "backlog-full":
                coverage_gap = progress["coverageGap"] if progress else None
                visibility_status = (status if status in
                                     ("disabled", "insufficient-evidence", "no-new-evidence") else "available")
                if coverage_gap:
                    visibility_status = "catch-up-gap"
                document["visibility"] = _visibility(
                    visibility_status, finished,
                    details + ([{"code": "outside-evidence-window", **coverage_gap}] if coverage_gap else []))
        saved = self.store.mutate(self.utility, complete)
        committed = (saved["tasks"][task_id]["status"] == "completed"
                     and saved["tasks"][task_id]["attemptToken"] == token)
        return {"status": status if committed else "lease-lost", "taskId": task_id}

    def _apply_result(self, document, result, request, policy, now, *, test_run=None):
        version = request["configurationVersion"]
        if result["outcome"] == "no-concern":
            if test_run is not None:
                return
            for case in document["cases"].values():
                if case["configurationVersion"] == version and case["episodeStatus"] == "observed":
                    case.update(episodeStatus="no-longer-observed", lastEvaluatedAt=now.isoformat())
            return
        if result["outcome"] != "potential-concern":
            return
        observations = {item["id"]: item for item in request["observations"]}
        limits = {(asset["id"], limit["tag"]): limit
                  for asset in policy["assets"] for limit in asset["limits"]}
        # Identity uses policy measurements and their condition, never a model-generated key.
        grouped = {}
        for evidence_id in result["evidenceIds"]:
            item = observations[evidence_id]
            limit = limits[item["assetId"], item["tag"]]
            condition = ("below-minimum" if item["value"] < limit["minimum"]
                         else "above-maximum" if item["value"] > limit["maximum"]
                         else "model-potential")
            grouped.setdefault((item["assetId"], item["tag"], condition), []).append(item)
        if not grouped:
            raise ValueError("A durable potential concern requires cited measurements")
        for (asset, tag, condition), readings in grouped.items():
            case_id = _identity("monitoring-concern", self.utility, version,
                                request["configurationSha256"], asset, tag, condition)
            observed = max(utc(item["observedAt"]) for item in readings).isoformat()
            first_observed = min(utc(item["observedAt"]) for item in readings)
            case = document["cases"].get(case_id)
            if case is None:
                message_id = _identity("monitoring-initial-notification", case_id)
                case = {
                    "id": case_id, "utilityId": self.utility, "configurationVersion": version,
                    "assetId": asset, "tag": tag, "condition": condition,
                    "kind": "potential-concern", "incidentStatus": "not-confirmed",
                    "operatorResolution": "not-recorded", "firstObservedAt": first_observed.isoformat(),
                    "notificationId": message_id,
                }
                document["cases"][case_id] = case
                document["notifications"][message_id] = {
                    "messageId": message_id, "concernId": case_id, "utilityId": self.utility,
                    "recipient": self.recipient, "summary": result["summary"],
                    "kind": "potential-concern", "status": "not-configured", "attempts": 0,
                    "severity": result["severity"],
                    "createdAt": now.isoformat(), "lease": None,
                    "references": [self._reference(item) for item in readings],
                }
                if test_run is not None:
                    document["notifications"][message_id].update(
                        held=True, syntheticTestRunId=test_run,
                        holdReason="Targeted synthetic outbox; generic delivery is forbidden")
                follow_id = _identity("monitoring-follow-up", case_id)
                document["followUps"][follow_id] = {
                    "id": follow_id, "concernId": case_id, "utilityId": self.utility,
                    "status": "pending-eligibility" if self.utility == "utility-sync" else "pending-mon07",
                    "createdAt": now.isoformat(),
                }
                if test_run is not None:
                    document["followUps"][follow_id].update(
                        status="held-synthetic-test", syntheticTestRunId=test_run)
            case.update(firstObservedAt=min(first_observed, utc(case["firstObservedAt"])).isoformat(),
                        lastObservedAt=max(observed, case.get("lastObservedAt", observed)),
                        lastEvaluatedAt=now.isoformat(), episodeStatus="observed",
                        summary=result["summary"], severity=result["severity"],
                        evaluationId=request["evaluationId"],
                        references=[self._reference(item) for item in readings])

    @staticmethod
    def _reference(item):
        return {key: deepcopy(item[key]) for key in ("id", "assetId", "tag", "observedAt", "provenance")}

    def signals(self, utility, minutes, now=None):
        if utility != self.utility:
            raise ValueError("Signals are outside the configured utility scope")
        if type(minutes) is not int or minutes not in (15, 30, 60):
            raise ValueError("Signals support only 15, 30 or 60 minutes")
        now = _now(now if now is not None else self.clock())
        document = self.store.read(utility)
        start = now - timedelta(minutes=minutes)
        cases = [deepcopy(case) for case in document["cases"].values()
                 if start <= utc(case["lastObservedAt"]) <= now]
        cases.sort(key=lambda case: (case["lastObservedAt"], case["id"]), reverse=True)
        for case in cases:
            case["notificationStatus"] = document["notifications"][case["notificationId"]]["status"]
        visibility = document["visibility"] or _visibility("not-evaluated", now)
        security_findings = {}
        for task in document["tasks"].values():
            decision = task.get("decision")
            if not decision or decision["security"] != "reported-concern":
                continue
            reference = checked_reference(decision["securityFinding"])
            if start <= utc(reference["createdAt"]) <= now:
                previous = security_findings.get(reference["incidentResourceId"])
                if (previous is None or utc(reference["createdAt"])
                        > utc(previous["securityFinding"]["createdAt"])):
                    security_findings[reference["incidentResourceId"]] = deepcopy(decision)
        last = document["lastEvaluation"]
        stale_after = (document["scheduler"][str(last["configurationVersion"])]["intervalSeconds"]
                       + LEASE_SECONDS) if last else LEASE_SECONDS
        if (document["lastEvaluation"] and visibility["status"] in ("available", "no-new-evidence")
                and (now - utc(document["lastEvaluation"]["completedAt"])).total_seconds() > stale_after):
            visibility = _visibility("stale", now)
        return {
            "utilityId": utility, "minutes": minutes, "signals": cases,
            "summary": (f"{len(cases)} operational concern(s) and {len(security_findings)} reported Sentinel "
                        f"security concern(s) in this intake window; security findings are retained independently "
                        "of plant coverage or normal current readings. Cyber causation is not established."
                        if security_findings else
                        f"{len(cases)} potential concern(s) observed in the past {minutes} minutes; "
                        "not confirmed incidents." if cases else
                        f"No operational concerns recorded in the past {minutes} minutes. "
                        "This is not a health guarantee or a security clearance."),
            "securityFindings": list(security_findings.values()),
            "visibility": visibility, "lastEvaluation": document["lastEvaluation"],
            "notifications": [{
                "messageId": item["messageId"], "concernId": item["concernId"], "status": item["status"],
                **{key: item[key] for key in ("operationId", "serviceStatus", "pollAttempts",
                                              "pollExhausted", "held", "lastPolledAt") if key in item},
            } for item in document["notifications"].values()],
        }

    def notification_allowed(self, document, entry, *, test_run=None):
        if "syntheticTestRunId" in entry:
            if test_run is None or entry["syntheticTestRunId"] != test_run or entry.get("recipient") != self.recipient:
                return False
            if entry.get("kind") == "potential-concern":
                return True
            if entry.get("kind") != "targeted-assessment-ready":
                return False
            follow = document["followUps"].get(entry.get("targetedFollowupId"))
            return bool(follow and follow.get("engine") == "targeted-utility-case-v1"
                       and follow.get("syntheticTestRunId") == test_run
                       and follow.get("notificationId") == entry["messageId"]
                       and follow.get("findingsSha256") == entry.get("findingsSha256")
                       and configuration_digest(follow.get("draft")) == entry.get("findingsSha256"))
        if self.utility == "utility-sync" and entry.get("kind") == "utility-sync-assessment-ready":
            from .sync_followup import SUCCESSOR_ENGINE, THIRD_ENGINE, selected_followup
            follow = selected_followup(document, entry["concernId"])
            return (follow.get("status") == "awaiting-human-review"
                    and follow.get("utilityId") == self.utility
                    and entry.get("utilityId") == self.utility
                    and follow.get("notificationId") == entry.get("messageId")
                    and follow.get("findingsSha256") == entry.get("findingsSha256")
                    and configuration_digest(follow.get("draft")) == entry.get("findingsSha256")
                    and (("recoveryId" in entry or "maximumSendAttempts" in entry)
                         == (follow.get("engine") in (SUCCESSOR_ENGINE, THIRD_ENGINE)))
                    and (follow.get("engine") not in (SUCCESSOR_ENGINE, THIRD_ENGINE)
                         or (entry.get("recoveryId") == follow["id"]
                             and type(entry.get("maximumSendAttempts")) is int and entry["maximumSendAttempts"] == 1)))
        return entry.get("kind") == "potential-concern"

    def deliver(self, sender=None, *, message_id=None, test_run=None, before_send=None):
        """Send returns a dict with status and optional canonical UUID operationId.

        Persist service operation identity for later reconciliation; this consumer does
        not poll or equate provider submission with recipient delivery.
        """
        now, token = _now(self.clock()), str(uuid.uuid4())
        def target(entry):
            return message_id is None or entry["messageId"] == message_id
        def check_target(document):
            if test_run is not None:
                entry = document["notifications"].get(message_id)
                if (not entry or not self.notification_allowed(document, entry, test_run=test_run)
                        or entry.get("maximumSendAttempts") != 1 or not callable(before_send)):
                    raise WorkflowConflict("Only the exact authorized synthetic outbox may be sent")
                return
            if message_id is not None:
                entry = document["notifications"].get(message_id)
                if (not entry or self.utility != "utility-sync"
                        or entry.get("kind") != "utility-sync-assessment-ready"
                        or type(entry.get("maximumSendAttempts")) is not int or entry["maximumSendAttempts"] != 1
                        or not entry.get("recoveryId") or not self.notification_allowed(document, entry)):
                    raise WorkflowConflict("Only the exact selected one-submission recovery notice may be claimed")
        if sender is None:
            def unconfigured(document):
                check_target(document)
                for entry in document["notifications"].values():
                    if (target(entry) and self.notification_allowed(document, entry, test_run=test_run)
                            and entry["status"] in ("pending", "not-configured")):
                        entry["status"] = "not-configured"
            self.store.mutate(self.utility, unconfigured)
            return {"status": "not-configured", "messageId": None}
        def claim(document):
            check_target(document)
            for entry in document["notifications"].values():
                if (target(entry) and self.notification_allowed(document, entry, test_run=test_run) and entry["status"] == "sending"
                        and utc(entry["lease"]["until"]) <= now):
                    entry.update(status="unknown", lease=None)
            for entry in document["notifications"].values():
                limit = (1 if "syntheticTestRunId" in entry else
                         1 if self.utility == "utility-sync" and entry.get("kind") == "utility-sync-assessment-ready"
                         and entry.get("recoveryId") and entry.get("maximumSendAttempts") == 1 else MAX_ATTEMPTS)
                if (not target(entry) or not self.notification_allowed(document, entry, test_run=test_run)
                        or entry["status"] not in ("pending", "not-configured", "failed")
                        or entry["attempts"] >= limit or entry.get("held", False)):
                    continue
                entry.update(status="sending", attempts=entry["attempts"] + 1,
                             lease={"token": token, "until": (now + timedelta(seconds=LEASE_SECONDS)).isoformat()})
                break
        document = self.store.mutate(self.utility, claim)
        entry = next((item for item in document["notifications"].values()
                      if item["status"] == "sending" and item["lease"]["token"] == token), None)
        if entry is None:
            return {"status": "idle", "messageId": None}
        if test_run is not None:
            try:
                before_send(deepcopy(entry))
            except EXPECTED_FAILURES as error:
                LOG.warning("Selected synthetic email held before service submission", exc_info=True)
                def hold(document):
                    current = document["notifications"][entry["messageId"]]
                    if current["status"] == "sending" and current["lease"]["token"] == token:
                        current.update(status="not-configured", held=True, lease=None,
                                       holdReason=str(error))
                self.store.mutate(self.utility, hold)
                return {"status": "not-configured", "messageId": entry["messageId"]}
        operation_id = None
        try:
            response = sender.send(deepcopy(entry))
            if not isinstance(response, dict):
                raise ValueError("A delivery response object is required")
            status = response["status"]
            if status not in ("submitted", "delivered", "unknown", "failed"):
                raise ValueError("Unsupported delivery status")
            candidate_id = response.get("operationId")
            if candidate_id is not None and (
                    not isinstance(candidate_id, str) or str(uuid.UUID(candidate_id)) != candidate_id):
                raise ValueError("A canonical service operation UUID is required")
            operation_id = candidate_id
        except EXPECTED_FAILURES:
            status = "unknown"  # A timeout/crash may occur after the provider accepted the message.
        finished = _now(self.clock())
        def finish(document):
            current = document["notifications"][entry["messageId"]]
            if current["status"] == "sending" and current["lease"]["token"] == token:
                current.update(status=status if utc(current["lease"]["until"]) > finished else "unknown",
                               lease=None, attemptedAt=finished.isoformat())
                if operation_id is not None:
                    current["operationId"] = operation_id
        saved = self.store.mutate(self.utility, finish)
        return {"status": saved["notifications"][entry["messageId"]]["status"], "messageId": entry["messageId"]}

    def poll(self, sender, *, message_id=None, test_run=None):
        """Check one submitted operation, at most three times; never resubmit or infer delivery."""
        if sender is None:
            return {"status": "not-configured", "messageId": None}
        now, token = _now(self.clock()), str(uuid.uuid4())
        terminal = ("Succeeded", "Failed", "Canceled", "unknown")
        def eligible(entry):
            return ((message_id is None or entry["messageId"] == message_id)
                    and entry["status"] == "submitted" and entry.get("operationId")
                    and not entry.get("held", False)
                    and entry.get("serviceStatus") not in terminal
                    and not str(entry.get("serviceStatus", "")).startswith("HTTP-")
                    and (entry.get("pollAttempts", 0) < MAX_STATUS_CHECKS or entry.get("pollLease")))
        document = self.store.read(self.utility)
        selected = next((entry for entry in document["notifications"].values()
                         if self.notification_allowed(document, entry, test_run=test_run) and eligible(entry) and (not entry.get("pollLease")
                                                or utc(entry["pollLease"]["until"]) <= now)), None)
        if selected is None:
            return {"status": "idle", "messageId": None}
        message_id, operation_id = selected["messageId"], selected["operationId"]
        def claim(document):
            entry = document["notifications"][message_id]
            if (not self.notification_allowed(document, entry, test_run=test_run) or not eligible(entry)
                    or entry.get("operationId") != operation_id):
                return
            lease = entry.get("pollLease")
            if lease:
                if utc(lease["until"]) <= now:
                    entry.update(status="unknown", serviceStatus="unknown", held=True, pollLease=None,
                                 lastPolledAt=now.isoformat(),
                                 pollExhausted=entry.get("pollAttempts", 0) >= MAX_STATUS_CHECKS)
                return
            attempts = entry.get("pollAttempts", 0) + 1
            entry.update(pollAttempts=attempts, pollExhausted=attempts >= MAX_STATUS_CHECKS,
                         pollLease={"token": token,
                                    "until": (now + timedelta(seconds=LEASE_SECONDS)).isoformat()})
        saved = self.store.mutate(self.utility, claim)
        entry = saved["notifications"][message_id]
        lease = entry.get("pollLease")
        if not lease or lease["token"] != token:
            if entry["status"] == "unknown":
                return self._poll_response(entry)
            return {"status": "idle", "messageId": None}
        try:
            response = sender.status(operation_id)
            if (not isinstance(response, dict) or response.get("operationId") != operation_id
                    or response.get("status") not in ("submitted", "failed", "unknown")
                    or not valid_service_status(response.get("serviceStatus"))):
                raise ValueError("Invalid notification operation receipt")
            service_status = response["serviceStatus"]
            if service_status in ("Failed", "Canceled"):
                status = "failed"
            elif service_status == "unknown" or service_status.startswith("HTTP-"):
                status = "unknown"
            elif response["status"] == "submitted":
                status = "submitted"
            else:
                raise ValueError("Operation receipt status contradicts service progress")
        except EXPECTED_FAILURES:
            status, service_status = "unknown", "unknown"
        finished = _now(self.clock())
        def finish(document):
            current = document["notifications"][message_id]
            lease = current.get("pollLease")
            if not lease or lease["token"] != token:
                return
            actual_status, actual_service = status, service_status
            if utc(lease["until"]) <= finished:
                actual_status, actual_service = "unknown", "unknown"
            current.update(status=actual_status, serviceStatus=actual_service,
                           held=actual_status in ("failed", "unknown"), pollLease=None,
                           lastPolledAt=finished.isoformat())
        saved = self.store.mutate(self.utility, finish)
        return self._poll_response(saved["notifications"][message_id])

    @staticmethod
    def _poll_response(entry):
        return {
            "status": entry["status"], "messageId": entry["messageId"],
            "operationId": entry["operationId"], "serviceStatus": entry["serviceStatus"],
            "pollAttempts": entry["pollAttempts"], "pollExhausted": entry["pollExhausted"],
            "held": entry["held"],
        }
