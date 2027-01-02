"""Fresh Utility-Sync concerns only; bounded advisory work, never legacy recovery."""
from copy import deepcopy
from datetime import timedelta
import uuid

from .case_handoff import canonical_guid
from .cyber_impact_contract import monitoring_historical_packet, validate_result as historical_result
from .evidence import utc
from .monitoring_email import RECIPIENT
from .monitoring_followup import AGENTS, STAGES, FollowupConflict, FollowupUnavailable, _history_source_hash
from .monitoring_iq import MAX_TOOL_CALLS
from .monitoring_state import DAILY_ASSESSMENT_LIMIT
from .monitoring_workflow import EXPECTED_FAILURES, _identity
from .utility_config import configuration_digest, fields, integer
from .utility_scope import UTILITY_SYNC

KIND = "utility-sync-assessment-ready"
RECOVERY_ENGINE = "utility-sync-recovery-v1"
SUCCESSOR_ENGINE = "utility-sync-recovery-v2"
THIRD_ENGINE = "utility-sync-recovery-v3"


def checked_recovery(document, case_id, recovery):
    original_id = _identity("monitoring-follow-up", case_id)
    original = document["followUps"][original_id]
    manifest = recovery["preparation"]
    if (document["followUps"].get(recovery["id"]) != recovery
            or recovery["utilityId"] != UTILITY_SYNC or manifest["caseId"] != case_id
            or recovery["preparationSha256"] != configuration_digest(manifest)
            or configuration_digest(original) != manifest["originalFollowupSha256"]
            or configuration_digest(document["cases"][case_id]) != manifest["caseSha256"]
            or configuration_digest(document["notifications"][document["cases"][case_id]["notificationId"]])
            != manifest["initialNoticeSha256"]):
        raise FollowupConflict("Recovery source/audit binding differs")
    return recovery


def selected_followup(document, case_id):
    recoveries = [row for row in document["followUps"].values()
                  if str(row.get("engine", "")).startswith("utility-sync-recovery-")
                  and row.get("concernId") == case_id]
    if not recoveries:
        return document["followUps"][_identity("monitoring-follow-up", case_id)]
    legacy = [row for row in recoveries if row.get("engine") == RECOVERY_ENGINE]
    successors = [row for row in recoveries if row.get("engine") == SUCCESSOR_ENGINE]
    third = [row for row in recoveries if row.get("engine") == THIRD_ENGINE]
    if (len(legacy) != 1 or len(successors) > 1 or len(third) > 1
            or len(recoveries) != 1 + len(successors) + len(third) or third and not successors):
        raise FollowupConflict("Only the explicitly authorized three-attempt recovery chain is admitted")
    checked_recovery(document, case_id, legacy[0])
    if not successors:
        return legacy[0]
    from .sync_recovery import successor_predecessor
    successor = checked_recovery(document, case_id, successors[0])
    if third:
        from .sync_recovery import third_predecessors
        current = checked_recovery(document, case_id, third[0])
        if third_predecessors(document, current["preparation"]["approval"]) != successor:
            raise FollowupConflict("Third recovery predecessor differs from the selected audit chain")
        return current
    predecessor = successor_predecessor(document, successor["preparation"]["approval"])
    if predecessor["id"] != legacy[0]["id"]:
        raise FollowupConflict("Recovery predecessor differs from the selected audit chain")
    return successor


class FreshCaseFollowup:
    engine = "utility-sync-v1"
    notice_kind = KIND
    display_name = "Utility-Sync"

    def __init__(self, configuration, workflow, context, evidence, models, *, clock):
        fields(configuration, "enabled configurationVersion activatedAt dailyLimit")
        self.utility, self.recipient = workflow.utility, workflow.recipient
        if (type(configuration["enabled"]) is not bool
                or context.utility != self.utility or evidence.utility != self.utility or set(models) != set(STAGES)
                or any(model.utility != self.utility or model.workspace != context.workspace for model in models.values())
                or configuration["configurationVersion"] != workflow.configuration_version):
            raise ValueError("Exact independent Utility-Sync workflow/context/model bindings required")
        integer(configuration["dailyLimit"], 1, 2)
        integer(configuration["configurationVersion"], 1, 2_147_483_647)
        utc(configuration["activatedAt"])
        self.configuration = deepcopy(configuration)
        self.workflow, self.context, self.evidence, self.models = workflow, context, evidence, models
        self.store, self.clock = workflow.store, clock

    def _follow_id(self, case_id):
        return _identity("monitoring-follow-up", case_id)

    def _source(self, case_id):
        document = self.store.read_existing(self.utility)
        case = document["cases"][case_id]
        edition = self.configuration["configurationVersion"]
        joined = self.context.read_followup_context(self.utility, edition)
        published, iq = joined["configuration"], joined["utilityIQ"]
        expected = _identity("monitoring-concern", self.utility, edition, published["contentSha256"],
                             case["assetId"], case["tag"], case["condition"])
        if (case["id"] != expected or case["id"] != case_id or case["utilityId"] != self.utility
                or case["configurationVersion"] != edition or case["kind"] != "potential-concern"
                or case["incidentStatus"] != "not-confirmed"
                or not self.fresh(case)
                or published["utilityId"] != self.utility or published["version"] != edition
                or published["contentSha256"] != configuration_digest(published["configuration"])
                or published["configuration"]["notifications"]["recipients"] != [self.recipient]
                or joined["context"]["approvalVerified"] is not True or joined["mappingGaps"]
                or iq["utilityId"] != self.utility or iq["workspaceId"] != self.context.workspace
                or iq["configurationVersion"] != edition
                or iq["configurationSha256"] != published["contentSha256"]
                or iq["contentSha256"] != configuration_digest(iq["context"])
                or not 1 <= len(case["references"]) <= 64):
            raise FollowupUnavailable(f"Fresh independently reviewed {self.display_name} concern binding differs")
        binding = {
            "configurationVersion": edition, "configurationSha256": published["contentSha256"],
            "contextVersion": iq["context"]["version"], "contextSha256": iq["contentSha256"],
            "workspaceId": self.context.workspace,
        }
        source_hash = configuration_digest({"case": case, "binding": binding, "utilityIQ": iq,
                                            "configuration": self.configuration})
        return document, case, joined, binding, source_hash

    def fresh(self, case):
        return utc(case["firstObservedAt"]) >= utc(self.configuration["activatedAt"])

    def _history(self, source):
        _, case, joined, binding, source_hash = source
        packet = monitoring_historical_packet(case, binding, source_hash, joined, self.evidence, self.clock())
        packet.update(concern=deepcopy(case), sourceConcern=deepcopy(case),
                      publishedPolicy=deepcopy(joined["configuration"]["configuration"]))
        present = {(item["eventId"], item["assetId"], item["tag"]) for item in packet["observations"]}
        if any((row["provenance"]["recordId"], row["assetId"], row["tag"]) not in present
               for row in case["references"]):
            raise FollowupUnavailable("Original concern citations are absent from actual checked history")
        return packet

    def _guard(self, case_id, token, source_hash, history_hash=None):
        source = self._source(case_id)
        follow = source[0]["followUps"][self._follow_id(case_id)]
        if (follow.get("reservation") != token or follow["status"] != "running"
                or utc(follow["leaseUntil"]) <= self.clock() or source[-1] != source_hash):
            raise FollowupConflict("Advisory source/reservation changed; no automatic replay")
        if history_hash is not None and _history_source_hash(self._history(source)) != history_hash:
            raise FollowupConflict("Checked historical evidence changed during advisory work")
        return source

    def _change(self, follow_id, token, action):
        def mutate(document):
            follow = document["followUps"][follow_id]
            if follow.get("reservation") != token or follow["status"] != "running":
                raise FollowupConflict("Advisory reservation is no longer current")
            action(document, follow)
        return self.store.mutate(self.utility, mutate)

    def _stage(self, case_id, token, key, packet, source_hash, history_hash):
        follow_id = self._follow_id(case_id)
        self._guard(case_id, token, source_hash, history_hash)
        model = self.models[key]
        model.prepare(packet)
        calls = MAX_TOOL_CALLS + 1 if key == "historical" else 1
        day = self.clock().date().isoformat()
        def reserve(document, follow):
            if key in follow["stages"]:
                raise FollowupUnavailable("Stage already reserved or shared utility daily model budget exhausted")
            self.reserve_stage_budget(document, follow, calls, day)
            follow["stages"][key] = {
                "status": "reserved", "agentName": AGENTS[key], "agentVersion": model.agent_version,
                "agentInvoked": False, "inputSha256": configuration_digest(packet), "reservedModelCalls": calls,
            }
        self._change(follow_id, token, reserve)
        model.current_guard = lambda: self._guard(case_id, token, source_hash, history_hash)
        model.invocation_budget, model.model_trace = calls, []
        try:
            result = model.evaluate(deepcopy(packet))
            self._guard(case_id, token, source_hash, history_hash)
            if not model.model_trace or any(call["status"] != "returned" or not call.get("responseId")
                                            for call in model.model_trace):
                raise FollowupUnavailable("Completed advisory stage requires actual identified model responses")
            def finish(document, follow):
                follow["stages"][key].update(
                    status="completed", agentInvoked=True, result=deepcopy(result),
                    resultSha256=configuration_digest(result), modelCallTrace=deepcopy(model.model_trace),
                    **({"toolTrace": deepcopy(model.last_tool_trace)} if key == "historical" else {}))
            self._change(follow_id, token, finish)
            return result
        except EXPECTED_FAILURES:
            def hold(document, follow):
                follow["stages"][key].update(
                    status="held-unknown", modelCallTrace=deepcopy(model.model_trace),
                    agentInvoked=bool(model.model_trace))
            self._change(follow_id, token, hold)
            raise

    def reserve_stage_budget(self, document, follow, calls, day):
        if document["assessmentDays"].get(day, 0) + calls > DAILY_ASSESSMENT_LIMIT:
            raise FollowupUnavailable("Stage already reserved or shared utility daily model budget exhausted")
        document["assessmentDays"][day] = document["assessmentDays"].get(day, 0) + calls

    def _sync_tick(self):
        if not self.configuration["enabled"]:
            return {"status": "disabled"}
        document = self.store.read_existing(UTILITY_SYNC)
        now = self.clock()
        for recovered in document["followUps"].values():
            if (recovered.get("engine") in (RECOVERY_ENGINE, SUCCESSOR_ENGINE, THIRD_ENGINE) and recovered["status"] == "running"
                    and utc(recovered["leaseUntil"]) <= now):
                if selected_followup(document, recovered["concernId"])["id"] != recovered["id"]:
                    raise FollowupConflict("Expired recovery is not the selected authorized attempt")
                def hold(current, recovery_id=recovered["id"]):
                    saved = current["followUps"][recovery_id]
                    if saved["status"] == "running" and utc(saved["leaseUntil"]) <= now:
                        saved.update(status="held-unknown", error="Recovery lease expired; no automatic replay.")
                self.store.mutate(UTILITY_SYNC, hold)
        for case in document["cases"].values():
            follow_id = _identity("monitoring-follow-up", case["id"])
            follow = document["followUps"][follow_id]
            if follow["status"] == "running" and follow.get("engine") == "utility-sync-v1":
                if utc(follow["leaseUntil"]) <= now:
                    token = follow["reservation"]
                    self._change(follow_id, token, lambda _, saved: saved.update(
                        status="held-unknown", error="Worker interrupted; reserved external outcomes require inspection."))
                continue
            if (follow["status"] != "pending-eligibility"
                    or case["configurationVersion"] != self.configuration["configurationVersion"]
                    or utc(case["firstObservedAt"]) < utc(self.configuration["activatedAt"])
                    or now < utc(case["lastObservedAt"]) + timedelta(minutes=5)):
                continue
            initial = document["notifications"][case["notificationId"]]
            if initial["status"] not in ("submitted", "delivered") or initial.get("held"):
                continue
            return self._run(case["id"])
        return {"status": "idle-or-waiting-eligibility"}

    def _run(self, case_id):
        source = self._source(case_id)
        _, case, joined, binding, source_hash = source
        packet = self._history(source)
        history_hash = _history_source_hash(packet)
        token, now = str(uuid.uuid4()), self.clock()
        follow_id, day = self._follow_id(case_id), now.date().isoformat()
        def reserve(document):
            follow = document["followUps"][follow_id]
            if (not self.admissible(follow) or document["cases"][case_id] != case
                    or sum(item.get("engine") == self.engine and item.get("admittedAt", "")[:10] == day
                           for item in document["followUps"].values()) >= self.configuration["dailyLimit"]):
                raise FollowupConflict("Fresh advisory admission changed or daily case bound reached")
            follow.update(
                engine=self.engine, status="running", reservation=token, admittedAt=now.isoformat(),
                leaseUntil=(now + timedelta(minutes=15)).isoformat(), sourceSha256=source_hash,
                evidencePacket=deepcopy(packet), evidenceSourceSha256=history_hash, stages={},
                **self.reservation_extra(case))
        self.store.mutate(self.utility, reserve)
        return self._continue(case, joined, binding, packet, source_hash, history_hash, token, follow_id)

    def _hold(self, follow_id, token, error):
        self._change(follow_id, token, lambda _, follow: follow.update(status="held-unknown", error=str(error)))

    def admissible(self, follow):
        return follow["status"] == "pending-eligibility"

    def reservation_extra(self, case):
        return {}

    def _continue(self, case, joined, binding, packet, source_hash, history_hash, token, follow_id):
        case_id = case["id"]
        try:
            historical = self._stage(case_id, token, "historical", packet, source_hash, history_hash)
            historical = historical_result(historical, packet)
            assessment = {**historical, "binding": binding, "windows": packet["windows"],
                          "coverage": packet["coverage"], "gaps": packet["gaps"],
                          "assessmentMethod": "plant-assessment-agent"}
            iq = joined["utilityIQ"]
            if iq["knowledgeStatus"] != "complete" or not iq["knowledge"]:
                self._change(follow_id, token, lambda _, follow: follow["stages"].update(operatorCoach={
                    "status": "not-eligible", "agentInvoked": False,
                    "reason": "No independently approved Utility-Sync procedure; operational guidance withheld."}))
            else:
                from .monitoring_followup_agents import COACH_SCOPE
                coach = {"utilityId": self.utility, "caseId": case_id, "assetIds": [case["assetId"]],
                         "utilityIQ": iq, "assessment": assessment, "guidanceScope": COACH_SCOPE,
                         "concern": case, "concernSha256": configuration_digest(case)}
                self._stage(case_id, token, "operatorCoach", coach, source_hash, history_hash)
            ids = list(dict.fromkeys(row["provenance"]["recordId"] for row in case["references"]))
            intake = {"utilityId": self.utility, "caseId": case_id, "sourceKind": "monitoring-concern",
                      "reviewStatus": "pending-human-review", "sourceSha256": configuration_digest(case),
                      "case": case, "evidenceIds": ids, "historical": assessment}
            coordinator = {
                "schemaVersion": "1", "admission": "automatic-triage", "utilityId": self.utility,
                "caseId": case_id, "source": intake, "sourceSha256": configuration_digest(intake),
                "coordination": {"owner": None, "stage": "triage", "acknowledged": False,
                                 "followUp": None, "draftSha256": None},
            }
            self._stage(case_id, token, "responseCoordinator", coordinator, source_hash, history_hash)
            self._stage(case_id, token, "exposureAssessment", {
                "utilityId": self.utility, "caseId": case_id, "utilityIQ": iq,
                "coverage": packet["coverage"], "evidenceIds": ids}, source_hash, history_hash)
            self._guard(case_id, token, source_hash, history_hash)
            def finish(document, follow):
                draft = {"utilityId": self.utility, "caseId": case_id, "sourceSha256": source_hash,
                         "reviewRequired": True, "stages": deepcopy(follow["stages"]),
                         "limitations": ["Advisory only; no human approval, equipment action, closure or water-safety conclusion.",
                                         "Missing historical or native coverage remains an explicit evidence gap."]}
                digest = configuration_digest(draft)
                message_id = _identity(self.notice_kind, self.utility, case_id)
                if message_id in document["notifications"]:
                    raise FollowupConflict("Assessment-ready notice already exists; no replay")
                follow.update(status="awaiting-human-review", draft=draft, findingsSha256=digest,
                              completedAt=self.clock().isoformat(), notificationId=message_id, review=None)
                document["notifications"][message_id] = {
                    "kind": self.notice_kind, "messageId": message_id, "concernId": case_id, "utilityId": self.utility,
                    "recipient": self.recipient, "status": "pending", "attempts": 0, "lease": None,
                    "severity": case["severity"], "findingsSha256": digest, "reviewRequired": True,
                    "references": deepcopy(case["references"]),
                    "summary": f"{self.display_name} SYNTHETIC assessment ready; human review required. Plant: {historical['outcome']}. "
                               "Eligible stages and explicit omissions are saved in the advisory draft. "
                               f"Findings: {digest}. No equipment action, adoption or closure authorized.",
                    **self.notice_extra(follow_id, follow),
                }
            self._change(follow_id, token, finish)
        except EXPECTED_FAILURES as error:
            self._hold(follow_id, token, error)
            raise FollowupUnavailable(f"Fresh {self.display_name} advisory work held without replay: " + str(error)) from error
        return {"status": "awaiting-human-review", "caseId": case_id}

    def notice_extra(self, follow_id, follow):
        return ({"recoveryId": follow_id, "maximumSendAttempts": 1}
                if follow.get("engine") in (SUCCESSOR_ENGINE, THIRD_ENGINE) else {})

    def snapshot(self, case_id):
        canonical_guid(case_id)
        document = self.store.read_existing(UTILITY_SYNC)
        follow = selected_followup(document, case_id)
        if follow["utilityId"] != UTILITY_SYNC or follow["concernId"] != case_id:
            raise FollowupUnavailable("Advisory record differs from selected utility/case")
        visible = deepcopy(follow)
        if follow.get("notificationId"):
            visible["notification"] = deepcopy(document["notifications"][follow["notificationId"]])
        result = {"utilityId": UTILITY_SYNC, "caseId": case_id, "revision": document["revision"],
                  "followup": visible}
        if follow.get("engine") in (SUCCESSOR_ENGINE, THIRD_ENGINE):
            ids = [_identity("monitoring-follow-up", case_id)]
            if follow["engine"] == THIRD_ENGINE:
                ids.append(follow["preparation"]["approval"]["firstRecoveryId"])
            ids.extend([follow["preparation"]["approval"]["predecessorRecoveryId"], follow["id"]])
            result["attemptHistory"] = [
                {"id": key, "status": document["followUps"][key]["status"],
                 "recordSha256": configuration_digest(document["followUps"][key])} for key in ids]
        return result

    def review(self, actor, case_id, revision, findings_hash):
        canonical_guid(actor)
        canonical_guid(case_id)
        integer(revision, 0, 2_147_483_647)
        def record(document):
            follow = selected_followup(document, case_id)
            if (follow["utilityId"] != UTILITY_SYNC or follow["concernId"] != case_id
                    or document["revision"] != revision or follow["status"] != "awaiting-human-review"
                    or follow["findingsSha256"] != findings_hash
                    or configuration_digest(follow["draft"]) != findings_hash or follow.get("review")):
                raise FollowupConflict("Exact saved draft/revision required; no review replay")
            follow["review"] = {"actorId": actor, "reviewedAt": self.clock().isoformat(),
                                "findingsSha256": findings_hash,
                                "decision": "reviewed-requires-operator-decision",
                                "equipmentActionAuthorized": False, "closureAuthorized": False}
        self.store.mutate(UTILITY_SYNC, record)
        return self.snapshot(case_id)


class SyncFollowup(FreshCaseFollowup):
    def __init__(self, configuration, workflow, context, evidence, models, *, clock):
        if workflow.utility != UTILITY_SYNC or workflow.recipient != RECIPIENT:
            raise ValueError("Exact independent Utility-Sync workflow/recipient required")
        super().__init__(configuration, workflow, context, evidence, models, clock=clock)

    def tick(self):
        return self._sync_tick()
