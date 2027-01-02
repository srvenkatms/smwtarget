"""Exact synthetic-task fresh-case continuation; the original recovery route is unchanged."""
from copy import deepcopy
from datetime import timedelta
import re

from .case_handoff import canonical_guid
from .evidence import UTILITY, utc
from .monitoring_followup import CASE_ID, STAGES, FollowupConflict, FollowupUnavailable, _history_source_hash
from .monitoring_iq import MAX_TOOL_CALLS
from .monitoring_state import DAILY_ASSESSMENT_LIMIT
from .monitoring_workflow import _identity
from .sync_followup import FreshCaseFollowup
from .utility_config import configuration_digest, fields, integer


class TargetedCaseFollowup(FreshCaseFollowup):
    engine = "targeted-utility-case-v1"
    notice_kind = "targeted-assessment-ready"
    display_name = "Utility"

    def __init__(self, configuration, workflow, context, evidence, models, *, clock, ready):
        fields(configuration, "activatedAt dailyLimit maximumEmails historicalAgentVersion coachAgentVersion "
               "coordinatorAgentVersion exposureAgentVersion")
        if (workflow.utility != UTILITY or configuration["maximumEmails"] != 2 or not callable(ready)
                or set(models) != set(STAGES)):
            raise ValueError("One explicitly configured Demo full pipeline and two-notice ceiling required")
        for key, pin in zip(STAGES, ("historicalAgentVersion", "coachAgentVersion",
                                     "coordinatorAgentVersion", "exposureAgentVersion")):
            if (not isinstance(configuration[pin], str)
                    or not re.fullmatch(r"[1-9][0-9]{0,8}", configuration[pin])
                    or models[key].agent_version != configuration[pin]):
                raise ValueError("Four explicit immutable same-utility model versions required")
        super().__init__({"enabled": True, "configurationVersion": workflow.configuration_version,
                          "activatedAt": configuration["activatedAt"], "dailyLimit": configuration["dailyLimit"]},
                         workflow, context, evidence, models, clock=clock)
        self.ready = ready
        self.model_budget = MAX_TOOL_CALLS + 5
        self.configuration["stagePins"] = {key: configuration[pin] for key, pin in zip(STAGES, (
            "historicalAgentVersion", "coachAgentVersion", "coordinatorAgentVersion", "exposureAgentVersion"))}

    def preflight(self):
        if self.ready() is not True:
            raise FollowupUnavailable("Full pipeline runtime is stopping")
        self._model_bindings()
        joined = self.context.read_followup_context(self.utility, self.configuration["configurationVersion"])
        policy, iq = joined["configuration"], joined["utilityIQ"]
        if (policy["version"] != self.configuration["configurationVersion"]
                or policy["contentSha256"] != configuration_digest(policy["configuration"])
                or not policy["configuration"]["monitoring"]["enabled"]
                or policy["configuration"]["notifications"]["recipients"] != [self.recipient]
                or joined["context"]["approvalVerified"] is not True or joined["mappingGaps"]
                or iq["approvalVerified"] is not True or iq["configurationSha256"] != policy["contentSha256"]
                or iq["knowledgeStatus"] != "complete" or not iq["knowledge"]
                or iq["contentSha256"] != configuration_digest(iq["context"])):
            raise FollowupUnavailable("Full pipeline reviewed context/history/procedure readiness is unavailable")
        now = self.clock()
        if now < utc(self.configuration["activatedAt"]):
            raise FollowupUnavailable("Full pipeline activation time has not arrived; no upload permitted")
        for family in ("process", "health"):
            history = self.evidence.historical_window(self.utility, family,
                (now - timedelta(minutes=5)).isoformat(), now.isoformat(), now.isoformat())
            if (history["utilityId"] != self.utility or history["workspaceId"] != self.context.workspace
                    or history["family"] != family or history["truncated"] is not False):
                raise FollowupUnavailable("Bounded exact-utility historical source is unavailable")
        document, day = self.store.read_existing(self.utility), self.clock().date().isoformat()
        if (document["assessmentDays"].get(day, 0) + MAX_TOOL_CALLS + 5 > DAILY_ASSESSMENT_LIMIT
                or sum(bool(row.get("modelBudget")) and row["admittedAt"][:10] == day
                       for row in document["tasks"].values()) >= self.configuration["dailyLimit"]
                or sum(row.get("engine") == self.engine and row.get("admittedAt", "")[:10] == day
                       for row in document["followUps"].values()) >= self.configuration["dailyLimit"]):
            raise FollowupUnavailable("Full pipeline worst-case model/case budget unavailable before upload")

    def _bound(self, document, case_id, run_id=None):
        canonical_guid(case_id)
        if case_id == CASE_ID:
            raise FollowupUnavailable("Original fixed recovery case cannot be substituted")
        case = document["cases"][case_id]
        task = document["tasks"].get(_identity("synthetic-monitoring", self.utility, run_id)
                                    if run_id else case["evaluationId"])
        follow = document["followUps"][self._follow_id(case_id)]
        if (not task or "syntheticTest" not in task or task["status"] != "completed"
                or task["configurationVersion"] != self.configuration["configurationVersion"]
                or not any(row["id"] == case_id and row["creation"] == "new"
                           for row in task.get("caseSnapshots", []))
                or follow.get("syntheticTestRunId") != task["syntheticTest"]["runId"]
                or case_id != _identity("monitoring-concern", self.utility, task["configurationVersion"],
                                        task["syntheticTest"]["configurationSha256"],
                                        case["assetId"], case["tag"], case["condition"])):
            raise FollowupUnavailable("Only the exact newly created case of this admitted task may continue")
        return task, follow

    def fresh(self, case):
        return utc(case["lastEvaluatedAt"]) >= utc(self.configuration["activatedAt"])

    def _source(self, case_id):
        if self.ready() is not True:
            raise FollowupUnavailable("Full pipeline runtime is stopping")
        self._model_bindings()
        source = super()._source(case_id)
        self._bound(source[0], case_id)
        return source

    def _model_bindings(self):
        if any(model.utility != self.utility or model.workspace != self.context.workspace
               or model.agent_version != self.configuration["stagePins"][key]
               for key, model in self.models.items()):
            raise FollowupUnavailable("Configured full-pipeline model binding changed")

    def admissible(self, follow):
        return follow["status"] == "held-synthetic-test" and bool(follow.get("syntheticTestRunId"))

    def reservation_extra(self, case):
        return {"sourceCase": deepcopy(case)}

    def reserve_stage_budget(self, document, follow, calls, day):
        task, _ = self._bound(document, follow["concernId"], follow["syntheticTestRunId"])
        budget = task.get("modelBudget")
        if not budget or budget["utcDay"] != day or budget["remaining"] < calls:
            raise FollowupUnavailable("Reserved full-pipeline model budget expired or exhausted")
        budget["remaining"] -= calls

    def notice_extra(self, follow_id, follow):
        return {"held": True, "maximumSendAttempts": 1,
                "syntheticTestRunId": follow["syntheticTestRunId"],
                "targetedFollowupId": follow_id, "sourceSha256": follow["sourceSha256"],
                "holdReason": "Exact full-pipeline delivery only"}

    def run_case(self, case_id):
        source = self._source(case_id)
        if self.clock() < utc(source[1]["lastObservedAt"]) + timedelta(minutes=5):
            return {"status": "waiting-historical-window", "caseId": case_id}
        return self._run(case_id)

    def snapshot(self, case_id, run_id=None):
        document = self.store.read_existing(self.utility)
        _, follow = self._bound(document, case_id, run_id)
        visible, error = deepcopy(follow), None
        try:
            source = self._source(case_id)
            if follow.get("sourceSha256") and source[-1] != follow["sourceSha256"]:
                raise FollowupConflict("Source changed since saved findings; no review permitted")
            if follow.get("draft") and _history_source_hash(self._history(source)) != follow["evidenceSourceSha256"]:
                raise FollowupConflict("Historical sources changed since saved findings")
        except (FollowupUnavailable, FollowupConflict) as unavailable:
            error = str(unavailable)
        if follow.get("notificationId"):
            visible["notification"] = deepcopy(document["notifications"][follow["notificationId"]])
        valid = (error is None and follow["status"] == "awaiting-human-review"
                 and not follow.get("review") and follow.get("findingsSha256")
                 == configuration_digest(follow.get("draft")))
        return {"utilityId": self.utility, "caseId": case_id,
                "case": deepcopy(follow.get("sourceCase", document["cases"][case_id])),
                "workflowRevision": document["revision"], "sourceSha256": follow.get("sourceSha256")
                or configuration_digest(document["cases"][case_id]), "status": follow["status"],
                "followUp": visible, "capabilities": {"canRun": False, "canNotify": False,
                                                     "canReview": bool(valid), "restriction": error},
                "limitations": ["Actual full-pipeline findings remain advisory.",
                                "Only an independently authorized person reviews the exact saved draft.",
                                "No equipment authority, adoption or case closure is implied."]}

    def review(self, actor, case_id, revision, source_hash, findings_hash, decision, content_reviewed, note):
        canonical_guid(actor)
        integer(revision, 0, 2_147_483_647)
        if (decision not in ("approve", "reject", "request-changes") or content_reviewed is not True
                or not isinstance(note, str) or not note.strip() or len(note) > 2000 or "\x00" in note):
            raise ValueError("Explicit bounded human review of the actual saved draft required")
        source = self._source(case_id)
        if source[-1] != source_hash:
            raise FollowupConflict("Source changed; reload the exact case")
        follow = source[0]["followUps"][self._follow_id(case_id)]
        if _history_source_hash(self._history(source)) != follow.get("evidenceSourceSha256"):
            raise FollowupConflict("Historical sources changed before review")
        def record(document):
            _, follow = self._bound(document, case_id)
            if (document["revision"] != revision or follow["status"] != "awaiting-human-review"
                    or follow.get("review") or follow["sourceSha256"] != source_hash
                    or follow["findingsSha256"] != findings_hash
                    or configuration_digest(follow["draft"]) != findings_hash):
                raise FollowupConflict("Exact current immutable findings required; no review replay")
            follow.update(status="human-reviewed-" + decision, review={
                "actorId": actor, "reviewedAt": self.clock().isoformat(), "decision": decision,
                "contentReviewed": True, "note": note, "sourceSha256": source_hash,
                "findingsSha256": findings_hash, "adoption": "not-executed", "closure": "not-performed"})
        self.store.mutate(self.utility, record)
        return self.snapshot(case_id)


def create_targeted_followup(configuration, workflow, context, evidence, credential, iq_reader,
                             agent_endpoint, ready):
    from .monitoring_followup_agents import (
        PlantAssessmentAssessor, OperationalCoachAssessor, FollowupCoordinatorAssessor, FollowupExposureAssessor,
    )
    fields(configuration, "activatedAt dailyLimit maximumEmails historicalAgentVersion coachAgentVersion "
           "coordinatorAgentVersion exposureAgentVersion")
    models = {}
    for key, cls, pin in zip(STAGES, (
            PlantAssessmentAssessor, OperationalCoachAssessor, FollowupCoordinatorAssessor, FollowupExposureAssessor),
            ("historicalAgentVersion", "coachAgentVersion", "coordinatorAgentVersion", "exposureAgentVersion")):
        models[key] = cls(agent_endpoint, credential, agent_version=configuration[pin],
                          workspace=context.workspace, utility=workflow.utility,
                          iq_reader=iq_reader if key == "historical" else None)
    return TargetedCaseFollowup(configuration, workflow, context, evidence, models,
                               clock=workflow.clock, ready=ready)
