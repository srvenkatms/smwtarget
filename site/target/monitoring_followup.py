"""Manual, one-shot process-concern continuation. No worker or equipment authority."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import re
import uuid

from .case_handoff import canonical_guid, selection_key
from .cyber_impact_contract import monitoring_historical_packet, validate_result as historical_result
from .evidence import UTILITY, utc
from .exposure_assessor import validate_result as exposure_result
from .monitoring_email import AcsEmailSender, RECIPIENT
from .monitoring_followup_agents import (
    COACH_SCOPE, PLANT_AGENT, FollowupCoordinatorAssessor, FollowupExposureAssessor,
    OperationalCoachAssessor, PlantAssessmentAssessor,
)
from .monitoring_iq import MAX_TOOL_CALLS
from .monitoring_state import (
    DAILY_ASSESSMENT_LIMIT, CosmosWorkflowStore, PrivateWorkflowContainer,
    WorkflowUnavailable, valid_service_status,
)
from .monitoring_workflow import EXPECTED_FAILURES, _identity
from .response_coordinator_foundry import validate_result as coordinator_result
from .utility_config import ConfigurationConflict, configuration_digest, fields, integer

CASE_ID = "e9b29284-9750-5e46-8af0-ae1f841fc9d9"
POLICY_VERSION = 3
KIND = "monitoring-assessment-ready"
STAGES = ("historical", "operatorCoach", "responseCoordinator", "exposureAssessment")
AGENTS = dict(zip(STAGES, (PLANT_AGENT, "target-operator-coach", "target-response-coordinator",
                          "target-exposure-assessor")))
LIMITATIONS = [
    "Manual bounded continuation only; the Monitoring worker must remain paused.",
    "Step 7 initial concern notification is retained and never replayed.",
    "Step 10 assessment-ready notice follows saved validated findings, not human approval.",
    "Step 11 human review gates adoption; review is not equipment authority or case closure.",
    "Historical simulated observations do not establish current water safety or cyber causation.",
    "Service acceptance or Succeeded is not confirmed recipient delivery.",
    "Reservations are one-shot. Interrupted or ambiguous external operations are held without retry.",
]


class FollowupConflict(ConfigurationConflict):
    pass


class FollowupUnavailable(WorkflowUnavailable):
    pass


def _sha(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("An exact SHA256 is required")
    return value


def _history_source_hash(packet):
    # Retrieval time is factual metadata, not a change to the checked source records.
    return configuration_digest({key: value for key, value in packet.items() if key != "retrievedAt"})


def checked_configuration(value):
    fields(value, "enabled caseId configurationVersion agentEndpoint historicalAgentVersion coachAgentVersion "
           "coordinatorAgentVersion exposureAgentVersion emailEndpoint senderAddress recipient")
    if (value["enabled"] is not True or value["caseId"] != CASE_ID
            or type(value["configurationVersion"]) is not int or value["configurationVersion"] != POLICY_VERSION
            or value["recipient"] != RECIPIENT):
        raise ValueError("Only the explicitly enabled original low-chlorine case/policy/recipient is admitted")
    for key in ("historicalAgentVersion", "coachAgentVersion", "coordinatorAgentVersion", "exposureAgentVersion"):
        pin = value[key]
        if not isinstance(pin, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", pin):
            raise ValueError("Four separate nonblank immutable agent pins are required, including target-plant-assessment")
    return deepcopy(value)


class MonitoringFollowup:
    def __init__(self, configuration, store, context, evidence, models, sender, *, paused, clock=None):
        self.configuration = checked_configuration(configuration)
        if getattr(store, "document_id", None) != "workflow":
            raise ValueError("Monitoring follow-up uses only the existing workflow namespace")
        canonical_guid(context.workspace)
        if set(models) != set(STAGES):
            raise ValueError("Exact bounded follow-up stage bindings required")
        self.store, self.context, self.evidence = store, context, evidence
        self.models, self.sender, self.paused = models, sender, paused
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.follow_id = _identity("monitoring-follow-up", CASE_ID)
        self.message_id = _identity("monitoring-assessment-ready", CASE_ID)

    def _now(self):
        value = self.clock()
        if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
            raise ValueError("Explicit UTC clock required")
        return value

    def _paused(self):
        if self.paused() is not True:
            raise FollowupUnavailable("Global Monitoring/cyber workers must remain paused")

    def _selected(self, document):
        try:
            case, follow = document["cases"][CASE_ID], document["followUps"][self.follow_id]
            initial = document["notifications"][case["notificationId"]]
            if (case["id"] != CASE_ID or case["utilityId"] != UTILITY
                    or case["configurationVersion"] != POLICY_VERSION
                    or (case["assetId"], case["tag"], case["condition"]) != (
                        "tank-01", "ClResidual", "below-minimum")
                    or case["kind"] != "potential-concern" or case["incidentStatus"] != "not-confirmed"
                    or follow["id"] != self.follow_id or follow["concernId"] != CASE_ID
                    or follow["utilityId"] != UTILITY or initial["kind"] != "potential-concern"
                    or initial["messageId"] != _identity("monitoring-initial-notification", CASE_ID)
                    or initial["concernId"] != CASE_ID or initial["utilityId"] != UTILITY
                    or initial["recipient"] != RECIPIENT
                    or initial["status"] not in ("submitted", "delivered") or initial["attempts"] < 1):
                raise ValueError("Source is not the selected, already-notified original process concern")
            if not 1 <= len(case["references"]) <= 64:
                raise ValueError("Bounded original citations required")
            first, last = utc(case["firstObservedAt"]), utc(case["lastObservedAt"])
            for item in case["references"]:
                reference = item["provenance"]
                canonical_guid(reference["recordId"])
                selection_key(reference, self.context.workspace)
                if (item["assetId"] != case["assetId"] or item["tag"] != case["tag"]
                        or not first <= utc(item["observedAt"]) <= last
                        or reference["workspaceId"] != self.context.workspace
                        or reference["table"] != "TargetEvidence_CL"):
                    raise ValueError("Original citations differ from the owned process case")
            return case, follow
        except (KeyError, TypeError, ValueError) as error:
            raise FollowupUnavailable("Selected original Monitoring case/follow-up is absent or invalid") from error

    def _source(self, document=None):
        try:
            return self._read_source(document)
        except FollowupUnavailable:
            raise
        except EXPECTED_FAILURES as error:
            raise FollowupUnavailable("Reviewed Monitoring source unavailable: " + str(error)) from error

    def _read_source(self, document=None):
        self._paused()
        checked_configuration(self.configuration)
        document = document if document is not None else self.store.read_existing(UTILITY)
        case, follow = self._selected(document)
        joined = self.context.read_followup_context(UTILITY, POLICY_VERSION)
        published, iq = joined["configuration"], joined["utilityIQ"]
        policy = published["configuration"]
        if (joined["utilityId"] != UTILITY or published["utilityId"] != UTILITY
                or type(published["version"]) is not int or published["version"] != POLICY_VERSION
                or published["contentSha256"] != configuration_digest(policy)
                or policy["notifications"]["recipients"] != [RECIPIENT]
                or policy["monitoring"]["enabled"] is not True
                or joined["context"]["approvalVerified"] is not True or joined["mappingGaps"]
                or iq["utilityId"] != UTILITY or iq["workspaceId"] != self.context.workspace
                or iq["approvalVerified"] is not True or iq["configurationVersion"] != POLICY_VERSION
                or iq["configurationSha256"] != published["contentSha256"]
                or iq["contentSha256"] != configuration_digest(iq["context"])
                or iq["context"]["version"] != policy["contextVersion"]):
            raise FollowupUnavailable("Current independently reviewed Utility IQ/policy/workspace binding differs")
        if CASE_ID != _identity("monitoring-concern", UTILITY, POLICY_VERSION, published["contentSha256"],
                               case["assetId"], case["tag"], case["condition"]):
            raise FollowupUnavailable("Original case identity differs from the selected immutable policy")
        pins = dict(zip(STAGES, (self.configuration[key] for key in (
            "historicalAgentVersion", "coachAgentVersion", "coordinatorAgentVersion", "exposureAgentVersion"))))
        for key, model in self.models.items():
            if model is None or (
                    model.agent_version != pins[key] or model.workspace != self.context.workspace):
                raise FollowupUnavailable("Configured stage pin or workspace changed")
        binding = {"configurationVersion": POLICY_VERSION, "configurationSha256": published["contentSha256"],
                   "contextVersion": policy["contextVersion"], "contextSha256": iq["contentSha256"],
                   "workspaceId": self.context.workspace}
        digest = configuration_digest({"case": case, "joined": joined, "settings": self.configuration})
        return document, case, follow, joined, binding, digest

    @staticmethod
    def _draft_hash(follow):
        draft = follow.get("draft")
        if not isinstance(draft, dict) or configuration_digest(draft) != follow.get("findingsSha256"):
            raise FollowupConflict("Saved immutable findings/draft hash differs; no review or notification allowed")
        if (draft["stages"] != follow["stages"] or draft["sourceSha256"] != follow["sourceSha256"]
                or configuration_digest(follow["evidencePacket"]) != follow["evidencePacketSha256"]
                or _history_source_hash(follow["evidencePacket"]) != follow["evidenceSourceSha256"]
                or draft["evidencePacketSha256"] != follow["evidencePacketSha256"]):
            raise FollowupConflict("Saved staged outputs differ from the immutable draft")
        return follow["findingsSha256"]

    def snapshot(self):
        document, case, follow = self._selected_snapshot()
        current_hash, restriction = None, None
        try:
            source = self._source(document)
            current_hash = source[-1]
            if follow.get("sourceSha256") not in (None, current_hash):
                raise FollowupConflict("Source/configuration/context changed; retained findings are stale")
            if follow.get("draft") is not None:
                self._draft_hash(follow)
                self._current_history(source)
        except EXPECTED_FAILURES as error:
            restriction = str(error)
        projected = deepcopy(follow)
        notice = document["notifications"].get(follow.get("notificationId"))
        projected["notification"] = deepcopy(notice)
        now = self._now()
        status = follow["status"]
        if status == "running" and utc(follow["leaseUntil"]) <= now:
            status = "held-unknown"
            restriction = "Interrupted reservation; no automatic continuation or retry"
        if notice and notice["status"] == "sending" and utc(notice["lease"]["until"]) <= now:
            projected["notification"]["visibility"] = "held-unknown-no-retry"
        eligible = restriction is None
        ready = bool(follow.get("draft")) and status in (
            "awaiting-human-review", "human-reviewed-approve", "human-reviewed-reject",
            "human-reviewed-request-changes")
        return {"utilityId": UTILITY, "caseId": CASE_ID, "workflowRevision": document["revision"],
                "sourceSha256": current_hash or follow.get("sourceSha256"), "status": status,
                "case": deepcopy(case), "followUp": projected,
                "capabilities": {
                    "canRun": eligible and status == "pending-mon07",
                    "canNotify": eligible and ready and notice is not None and notice["status"] == "pending",
                    "canReview": eligible and ready and follow.get("review") is None,
                    "restriction": restriction,
                }, "limitations": LIMITATIONS}

    def read(self):
        return self.snapshot()

    def _selected_snapshot(self):
        document = self.store.read_existing(UTILITY)
        case, follow = self._selected(document)
        return document, case, follow

    def _expected(self, document, revision, source_hash, findings=None):
        integer(revision, 0, 2_147_483_647)
        _sha(source_hash)
        if document["revision"] != revision:
            raise FollowupConflict("Workflow revision changed; reload without replaying the operation")
        source = self._source(document)
        if source[-1] != source_hash:
            raise FollowupConflict("Source/configuration/context hash changed")
        if findings is not None and self._draft_hash(source[2]) != _sha(findings):
            raise FollowupConflict("Findings changed; reload and review the exact saved draft")
        if findings is not None:
            self._current_history(source)
        return source

    def _current_history(self, source):
        _, case, follow, joined, binding, digest = source
        current = self._history(case, binding, digest, joined, self._now())
        if _history_source_hash(current) != follow["evidenceSourceSha256"]:
            raise FollowupConflict("Historical sources changed; saved findings/review are not current")

    def _history(self, case, binding, source_hash, joined, at):
        packet = monitoring_historical_packet(case, binding, source_hash, joined, self.evidence, at)
        packet["concern"] = deepcopy(case)
        packet["sourceConcern"] = deepcopy(case)
        packet["publishedPolicy"] = deepcopy(joined["configuration"]["configuration"])
        readings = {(item["eventId"], item["assetId"], item["tag"]): item
                    for item in packet["observations"]}
        for item in case["references"]:
            reading = readings.get((item["provenance"]["recordId"], item["assetId"], item["tag"]))
            if (reading is None or utc(reading["observedAt"]) != utc(item["observedAt"])
                    or {key: reading["provenance"][key] for key in ("workspaceId", "table", "recordId")}
                    != item["provenance"]):
                packet["gaps"].append("original-concern-observation-not-in-checked-history")
                break
        return packet

    def _unchanged(self, token, source_hash, history_hash=None):
        source = self._source()
        follow = source[2]
        if (follow.get("reservation") != token or follow["status"] != "running"
                or utc(follow["leaseUntil"]) <= self._now() or source[-1] != source_hash):
            raise FollowupConflict("Follow-up reservation expired or source changed; held without retry")
        if history_hash is not None:
            packet = self._history(source[1], source[4], source_hash, source[3], self._now())
            if _history_source_hash(packet) != history_hash:
                raise FollowupConflict("Checked historical evidence changed during execution")
        return source

    def _save_stage(self, token, key, record):
        def save(document):
            _, follow = self._selected(document)
            if follow.get("reservation") != token or follow["status"] != "running" or key in follow["stages"]:
                raise FollowupConflict("Stage reservation changed")
            follow["stages"][key] = deepcopy(record)
        self.store.mutate(UTILITY, save)

    def _model(self, token, key, packet, source_hash, history_hash):
        model = self.models[key]
        try:
            model.prepare(packet)
        except EXPECTED_FAILURES as error:
            self._save_stage(token, key, {"status": "unavailable", "assessmentMethod": "admission-no-model",
                                         "agentName": AGENTS[key], "agentInvoked": False, "skipped": True,
                                         "reason": str(error)})
            raise
        self._unchanged(token, source_hash, history_hash)
        day, at = self._now().date().isoformat(), self._now().isoformat()
        budget = MAX_TOOL_CALLS + 1 if key == "historical" else 1
        record = {"status": "running", "assessmentMethod": "pinned-agent", "agentName": AGENTS[key],
                  "agentVersion": model.agent_version, "agentInvoked": False, "skipped": False,
                  "reservedModelCalls": budget,
                  "inputSha256": configuration_digest(packet), "reservedAt": at, "result": None}
        def reserve(document):
            _, follow = self._selected(document)
            if follow.get("reservation") != token or follow["status"] != "running" or key in follow["stages"]:
                raise FollowupConflict("Stage already reserved; no model replay")
            if (document["assessmentDays"].get(day, 0) + budget > DAILY_ASSESSMENT_LIMIT
                    or sum(stage.get("assessmentMethod") == "pinned-agent"
                           for stage in follow["stages"].values()) >= 4):
                raise FollowupUnavailable("Bounded model budget exhausted")
            document["assessmentDays"][day] = document["assessmentDays"].get(day, 0) + budget
            follow["stages"][key] = deepcopy(record)
        self.store.mutate(UTILITY, reserve)
        try:
            self._unchanged(token, source_hash, history_hash)
            model.current_guard = lambda: self._unchanged(token, source_hash, history_hash)
            model.invocation_budget, model.model_trace = budget, []
            result = model.evaluate(deepcopy(packet))
            self._unchanged(token, source_hash, history_hash)
            if not isinstance(result, dict):
                raise ValueError("A validated literal stage result is required")
            validator = {"historical": historical_result, "responseCoordinator": coordinator_result,
                         "exposureAssessment": exposure_result}.get(key)
            if validator:
                result = validator(result, packet)
            if not model.model_trace or any(call["status"] != "returned" for call in model.model_trace):
                raise FollowupUnavailable("Actual identified Foundry responses are required for every completed stage")
            def finish(document):
                _, follow = self._selected(document)
                current = follow["stages"][key]
                if (follow.get("reservation") != token or follow["status"] != "running"
                        or current != record):
                    raise FollowupConflict("Stage reservation changed after inference")
                current.update(status="completed", result=deepcopy(result),
                               resultSha256=configuration_digest(result), completedAt=self._now().isoformat(),
                               agentInvoked=True, actualModelCalls=len(model.model_trace),
                               modelCallTrace=deepcopy(model.model_trace),
                               responseIds=[call["responseId"] for call in model.model_trace],
                               responseId=model.model_trace[-1]["responseId"])
                if key == "historical":
                    current.update(toolTrace=deepcopy(model.last_tool_trace),
                                   iqPartial=model.iq_partial)
            self.store.mutate(UTILITY, finish)
            return result
        except EXPECTED_FAILURES as error:
            def hold(document):
                _, follow = self._selected(document)
                current = follow["stages"].get(key)
                if follow.get("reservation") == token and current and current["status"] == "running":
                    current.update(status="held-stale" if isinstance(error, FollowupConflict) else "held-unknown",
                                   error=str(error), result=None)
                    trace = deepcopy(getattr(model, "model_trace", []))
                    current.update(modelCallTrace=trace, agentInvoked=bool(trace),
                                   responseIds=[call["responseId"] for call in trace if call.get("responseId")],
                                   invocationStatus="attempted-outcome-held" if trace else "not-started")
                    if key == "historical":
                        current["toolTrace"] = deepcopy(getattr(model, "last_tool_trace", []))
            self.store.mutate(UTILITY, hold)
            raise

    def run(self, revision, source_hash):
        document = self.store.read_existing(UTILITY)
        _, case, follow, joined, binding, _ = self._expected(document, revision, source_hash)
        if follow["status"] != "pending-mon07":
            raise FollowupConflict("This follow-up was already reserved; no model replay")
        token, now = str(uuid.uuid4()), self._now()
        original = deepcopy(case)
        def reserve(current):
            saved_case, selected = self._selected(current)
            if current["revision"] != revision or saved_case != original or selected["status"] != "pending-mon07":
                raise FollowupConflict("Concurrent follow-up reservation; reload")
            selected.update(status="running", reservation=token, admittedAt=now.isoformat(),
                            leaseUntil=(now + timedelta(minutes=15)).isoformat(), sourceSha256=source_hash,
                            stages={}, review=None, notificationId=None)
        self.store.mutate(UTILITY, reserve)
        try:
            self._unchanged(token, source_hash)
            packet = self._history(case, binding, source_hash, joined, self._now())
            packet_hash = configuration_digest(packet)
            history_hash = _history_source_hash(packet)
            def retain(current):
                _, selected = self._selected(current)
                if selected.get("reservation") != token or selected["status"] != "running":
                    raise FollowupConflict("Historical reservation changed")
                selected.update(evidencePacket=deepcopy(packet), evidencePacketSha256=packet_hash,
                                evidenceSourceSha256=history_hash)
            self.store.mutate(UTILITY, retain)
            historical = self._model(token, "historical", packet, source_hash, history_hash)
            historical = historical_result(historical, packet)
            historical_record = self.store.read_existing(UTILITY)["followUps"][self.follow_id]["stages"]["historical"]
            assessment = {**historical, "binding": binding, "windows": packet["windows"],
                          "coverage": packet["coverage"], "assessmentMethod": "plant-assessment-agent",
                          "gaps": packet["gaps"] + (["plant-iq-partial"] if historical_record["iqPartial"] else [])}
            coach_packet = {"utilityId": UTILITY, "caseId": CASE_ID, "assetIds": [case["assetId"]],
                            "utilityIQ": joined["utilityIQ"], "assessment": assessment,
                            "guidanceScope": COACH_SCOPE, "concern": case,
                            "concernSha256": configuration_digest(case)}
            self._model(token, "operatorCoach", coach_packet, source_hash, history_hash)
            ids = list(dict.fromkeys(item["provenance"]["recordId"] for item in case["references"]))
            source = {"utilityId": UTILITY, "caseId": CASE_ID, "sourceKind": "monitoring-concern",
                      "reviewStatus": "pending-human-review", "sourceSha256": configuration_digest(case),
                      "case": case, "evidenceIds": ids, "historical": assessment}
            coordinator = {"schemaVersion": "1", "admission": "automatic-triage", "utilityId": UTILITY,
                           "caseId": CASE_ID, "source": source, "sourceSha256": configuration_digest(source),
                           "coordination": {"owner": None, "stage": "triage", "acknowledged": False,
                                            "followUp": None, "draftSha256": None}}
            self._model(token, "responseCoordinator", coordinator, source_hash, history_hash)
            exposure = {"utilityId": UTILITY, "caseId": CASE_ID, "utilityIQ": joined["utilityIQ"],
                        "coverage": packet["coverage"], "evidenceIds": ids}
            self._model(token, "exposureAssessment", exposure, source_hash, history_hash)
            self._unchanged(token, source_hash, history_hash)
            def complete(current):
                saved_case, selected = self._selected(current)
                if (selected.get("reservation") != token or selected["status"] != "running"
                        or saved_case != original or self.message_id in current["notifications"]):
                    raise FollowupConflict("Source or finalization reservation changed")
                if (set(selected["stages"]) != set(STAGES)
                        or any(record["status"] != "completed" or record["agentInvoked"] is not True
                               or record["skipped"] is not False for record in selected["stages"].values())
                        or not any(call["status"] == "completed" for call in selected["stages"]["historical"]["toolTrace"])):
                    raise FollowupUnavailable("All four actual agent stages and a successful scoped IQ read are required")
                draft = {"utilityId": UTILITY, "caseId": CASE_ID, "sourceSha256": source_hash,
                         "evidencePacketSha256": packet_hash, "reviewRequired": True,
                         "stages": deepcopy(selected["stages"]), "limitations": LIMITATIONS}
                findings = configuration_digest(draft)
                selected.update(status="awaiting-human-review", draft=draft, findingsSha256=findings,
                                completedAt=self._now().isoformat(), notificationId=self.message_id)
                current["notifications"][self.message_id] = {
                    **self._notice_content(case, selected), "status": "pending", "attempts": 0, "lease": None}
            self.store.mutate(UTILITY, complete)
        except EXPECTED_FAILURES as error:
            def hold(current):
                _, selected = self._selected(current)
                if selected.get("reservation") == token and selected["status"] == "running":
                    selected.update(status="held-stale" if isinstance(error, FollowupConflict) else "held-unknown",
                                    error=str(error), heldAt=self._now().isoformat())
            self.store.mutate(UTILITY, hold)
            raise FollowupUnavailable("Follow-up held; inspect persisted stages. No automatic retry: " + str(error)) from error
        return self.snapshot()

    def _notice_content(self, case, follow):
        return {
            "messageId": self.message_id, "concernId": CASE_ID, "caseId": CASE_ID,
            "utilityId": UTILITY, "kind": KIND, "recipient": RECIPIENT, "severity": case["severity"],
            "recipientDeliveryConfirmed": False,
            "sourceSha256": follow["sourceSha256"], "findingsSha256": follow["findingsSha256"],
            "createdAt": follow["completedAt"], "reviewRequired": True,
            "historicalSummary": follow["stages"]["historical"]["result"]["summary"],
            "historicalOutcome": follow["stages"]["historical"]["result"]["outcome"],
            "operatorCoachOutcome": follow["stages"]["operatorCoach"]["result"]["outcome"],
            "historicalGaps": deepcopy(follow["evidencePacket"]["gaps"]),
            "advisorySummaries": {key: follow["stages"][key]["result"]["summary"]
                                 for key in ("responseCoordinator", "exposureAssessment")},
            "references": deepcopy(case["references"]),
        }

    def _bound_notice(self, document, source_hash, findings):
        case, follow = self._selected(document)
        if follow.get("sourceSha256") != source_hash or self._draft_hash(follow) != findings:
            raise FollowupConflict("Saved source/draft differs")
        entry = document["notifications"].get(follow.get("notificationId"))
        if (not entry or follow.get("completedAt") is None
                or any(entry.get(key) != value for key, value in self._notice_content(case, follow).items())):
            raise FollowupConflict("Saved assessment-ready notification differs from the completed draft")
        return entry

    def notify(self, revision, source_hash, findings):
        document = self.store.read_existing(UTILITY)
        self._expected(document, revision, source_hash, findings)
        entry = self._bound_notice(document, source_hash, findings)
        if entry["status"] != "pending" or entry["attempts"] != 0:
            raise FollowupConflict("Assessment-ready send already reserved; never resubmit")
        token, now = str(uuid.uuid4()), self._now()
        def reserve(current):
            if current["revision"] != revision:
                raise FollowupConflict("Concurrent notification reservation; reload")
            selected = self._bound_notice(current, source_hash, findings)
            if selected["status"] != "pending" or selected["attempts"] != 0:
                raise FollowupConflict("Notification already reserved")
            selected.update(status="sending", attempts=1,
                            lease={"token": token, "until": (now + timedelta(seconds=120)).isoformat()})
        saved = self.store.mutate(UTILITY, reserve)
        selected = deepcopy(saved["notifications"][self.message_id])
        receipt = {"status": "unknown", "serviceStatus": "unknown"}
        try:
            source = self._source()
            if source[-1] != source_hash:
                raise FollowupConflict("Source changed before email submission")
            self._current_history(source)
            current = self._bound_notice(self.store.read_existing(UTILITY), source_hash, findings)
            if (current["status"] != "sending" or current["lease"]["token"] != token
                    or utc(current["lease"]["until"]) <= self._now()):
                raise FollowupConflict("Email reservation expired or changed before submission; held without retry")
            receipt = self.sender.send_monitoring_followup(selected)
            if (not isinstance(receipt, dict) or receipt.get("status") not in ("submitted", "failed", "unknown")
                    or not valid_service_status(receipt.get("serviceStatus"))):
                raise ValueError("Invalid service submission receipt")
            if receipt.get("operationId") is not None:
                canonical_guid(receipt["operationId"])
        except EXPECTED_FAILURES:
            receipt = {"status": "unknown", "serviceStatus": "unknown"}
        try:
            source = self._source()
            current_source = source[-1] == source_hash
            self._current_history(source)
        except EXPECTED_FAILURES:
            current_source = False
        def finish(current):
            notice = self._bound_notice(current, source_hash, findings)
            if notice["status"] != "sending" or notice["lease"]["token"] != token:
                raise FollowupConflict("Notification reservation changed after submission")
            valid = current_source and self._now() < utc(notice["lease"]["until"])
            notice.update(status=receipt["status"] if valid else "unknown", lease=None,
                          held=True, attemptedAt=self._now().isoformat(),
                          serviceStatus=receipt["serviceStatus"], recipientDeliveryConfirmed=False)
            if receipt.get("operationId"):
                notice["operationId"] = receipt["operationId"]
        saved = self.store.mutate(UTILITY, finish)
        if saved["notifications"][self.message_id]["status"] != "submitted":
            raise FollowupUnavailable("Notification is held after one reserved attempt; inspect receipt, never resend")
        return self.snapshot()

    def review(self, actor, revision, source_hash, findings, decision, content_reviewed, note):
        canonical_guid(actor)
        if decision not in ("approve", "reject", "request-changes") or content_reviewed is not True:
            raise ValueError("A literal contentReviewed=true and explicit human decision are required")
        if not isinstance(note, str) or len(note) > 2000 or "\x00" in note:
            raise ValueError("Review note must be bounded plain text")
        document = self.store.read_existing(UTILITY)
        self._expected(document, revision, source_hash, findings)
        now = self._now().isoformat()
        def record(current):
            if current["revision"] != revision:
                raise FollowupConflict("Concurrent review or source change; reload")
            _, selected = self._selected(current)
            self._bound_notice(current, source_hash, findings)
            if selected["status"] != "awaiting-human-review" or selected.get("review") is not None:
                raise FollowupConflict("This immutable draft already has a human decision or is not ready")
            selected.update(status="human-reviewed-" + decision, review={
                "actorId": actor, "reviewedAt": now, "decision": decision, "contentReviewed": True,
                "note": note, "sourceSha256": source_hash, "findingsSha256": findings,
                "adoption": "not-executed", "closure": "not-performed",
            })
        self.store.mutate(UTILITY, record)
        return self.snapshot()


def create_followup(configuration, cosmos_endpoint, credential, context, evidence, *, paused, iq_reader):
    configured = checked_configuration(configuration)
    if context is None or iq_reader is None:
        raise ValueError("Monitoring follow-up requires the scoped reviewed MonitoringContext")
    endpoint = configured["agentEndpoint"]
    models = {}
    for key, cls, pin in (
            ("historical", PlantAssessmentAssessor, "historicalAgentVersion"),
            ("operatorCoach", OperationalCoachAssessor, "coachAgentVersion"),
            ("responseCoordinator", FollowupCoordinatorAssessor, "coordinatorAgentVersion"),
            ("exposureAssessment", FollowupExposureAssessor, "exposureAgentVersion")):
        models[key] = cls(endpoint, credential, agent_version=configured[pin], workspace=context.workspace,
                          **({"iq_reader": iq_reader} if key == "historical" else {}))
    sender = AcsEmailSender(configured["emailEndpoint"], credential,
                            sender_address=configured["senderAddress"], recipient=RECIPIENT)
    store = CosmosWorkflowStore(PrivateWorkflowContainer(cosmos_endpoint, credential), [UTILITY])
    return MonitoringFollowup(configured, store, context, evidence, models, sender, paused=paused)
