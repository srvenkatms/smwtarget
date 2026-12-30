"""Manual continuation with one audited recovery/correction; no worker or equipment authority."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import re
import uuid

from .case_handoff import canonical_guid, selection_key, unique_fields
from .cyber_impact_contract import monitoring_historical_packet, validate_result as historical_result
from .evidence import UTILITY, invalid_constant, utc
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
from .reasoning_responses import continuation_items, request_options
from .response_coordinator_foundry import validate_result as coordinator_result
from .utility_config import ConfigurationConflict, configuration_digest, encoded, fields, integer

CASE_ID = "e9b29284-9750-5e46-8af0-ae1f841fc9d9"
POLICY_VERSION = 3
KIND = "monitoring-assessment-ready"
# Cosmos's stored number representation and the separately verified original model transcript.
KNOWN_REJECTED_ATTEMPT_SHA256 = "cbf6d471c632fb608931172b53ac7078b4fd2cd5c2f7e873af254909754f7bc6"
KNOWN_REJECTED_TRANSCRIPT_SHA256 = "c17bddf0308bd9eb395fba71eda11b789f8a6e4bbb0c06719e92a112b69e14f4"
KNOWN_CORRECTION_ATTEMPT_SHA256 = "74ec56cb4a13e8e6cff9c748e6b69eba6ce19225a6cbd15ddaf71c89ae73be8b"
KNOWN_PROTOCOL_FAILURE_SHA256 = "4e7b657c9691eef2de56b1bfd73fb9ea64384bbbc66eadb9ab7e783d96afdc06"
PROTOCOL_SHARED_FIELDS = (
    "recovery", "recoveryExecution", "historicalCorrection", "evidencePacket", "evidencePacketJson")
RECOVERY_REQUEST = "can you finsih end to end"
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
    "Only the hash-pinned, fully returned/rejected original attempt admits one audited management-plane recovery.",
    "One audited correction can use only the reserved third Plant request; no additional IQ or assessment.",
    "The exact known HTTP400 permits one separately charged protocol repair; prior requests remain immutable.",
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


def _cosmos_numbers(value):
    if isinstance(value, dict):
        return {key: _cosmos_numbers(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_cosmos_numbers(item) for item in value]
    return int(value) if type(value) is float and value.is_integer() else value


def _saved_packet(follow):
    packet = (json.loads(follow["evidencePacketJson"], parse_constant=invalid_constant,
                         object_pairs_hook=unique_fields)
              if "evidencePacketJson" in follow else follow["evidencePacket"])
    if "evidencePacketJson" in follow and encoded(packet) != follow["evidencePacketJson"]:
        raise FollowupConflict("Saved serialized evidence is not its original canonical JSON")
    if encoded(_cosmos_numbers(packet)) != encoded(_cosmos_numbers(follow["evidencePacket"])):
        raise FollowupConflict("Saved packet projection differs from its exact serialized evidence")
    return packet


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
        self._recovery_integrity(follow, digest)
        self._correction_integrity(follow, digest)
        if follow["status"] in ("recovery-authorized", "correction-authorized", "protocol-repair-authorized"):
            self._recovery_quiescent(document, case, self._now())
        return document, case, follow, joined, binding, digest

    @staticmethod
    def _rejected_attempt(attempt, source_hash):
        if (configuration_digest(attempt) != KNOWN_REJECTED_ATTEMPT_SHA256
                or "recovery" in attempt or attempt["status"] != "held-unknown"
                or attempt["sourceSha256"] != source_hash
                or set(attempt["stages"]) != {"historical"}
                or attempt.get("draft") is not None or attempt.get("findingsSha256") is not None
                or attempt.get("notificationId") is not None or attempt.get("review") is not None):
            raise FollowupConflict("Only the exact retained, known rejected original Plant attempt is recoverable")
        stage, packet = attempt["stages"]["historical"], attempt["evidencePacket"]
        if (stage["status"] != "held-unknown" or stage["result"] is not None
                or stage["error"] != "Plant output violates historical coverage/citation gates"
                or attempt["error"] != stage["error"] or stage["agentInvoked"] is not True
                or stage["assessmentMethod"] != "pinned-agent" or stage["agentName"] != PLANT_AGENT
                or len(stage["modelCallTrace"]) != 2 or len(stage["toolTrace"]) != 1
                or [call["outputKind"] for call in stage["modelCallTrace"]] != ["function_call", "message"]
                or any(call["status"] != "returned" or call["attempted"] is not True
                       or not call["responseId"] for call in stage["modelCallTrace"])
                or any(call["status"] != "completed" or call["result"] is None
                       for call in stage["toolTrace"])
                or configuration_digest(packet) != attempt["evidencePacketSha256"]
                or stage["inputSha256"] != attempt["evidencePacketSha256"]
                or _history_source_hash(packet) != attempt["evidenceSourceSha256"]
                or packet["sourceSha256"] != source_hash):
            raise FollowupConflict("A fully returned, rejected Plant result and intact checked IQ transcript are required")
        verified = deepcopy(attempt)
        tool = verified["stages"]["historical"]["toolTrace"][0]
        if configuration_digest(tool["result"]) != tool["resultSha256"]:
            result = tool["result"]
            for coverage in result["coverage"]:
                for key in ("latestAgeAtRetrievalSeconds", "latestAgeAtWindowEndSeconds"):
                    if type(coverage.get(key)) is int:
                        coverage[key] = float(coverage[key])
            for item in result["evidence"]["process"]:
                for key in ("ClDoseSetpoint", "DoseRate", "TankLevelPct"):
                    if type(item["payload"][key]) is int:
                        item["payload"][key] = float(item["payload"][key])
            records = {item["eventId"]: item for item in result["evidence"]["process"]}
            for item in result["observations"]:
                value = records[item["eventId"]]["payload"][item["tag"]]
                if type(item["value"]) is int and type(value) is float and item["value"] == value:
                    item["value"] = value
        if (configuration_digest(verified) != KNOWN_REJECTED_TRANSCRIPT_SHA256
                or configuration_digest(tool["result"]) != tool["resultSha256"]):
            raise FollowupConflict("Exact original transcript cannot be verified from the stored number representation")
        stage = verified["stages"]["historical"]
        first, final = stage["modelCallTrace"]
        call, tool = first["functionCall"], stage["toolTrace"][0]
        body = {
            "agent_reference": {"type": "agent_reference", "name": PLANT_AGENT, "version": stage["agentVersion"]},
            "input": [{"role": "user", "content": encoded(packet)}], "store": False,
            "max_output_tokens": 2000, "parallel_tool_calls": False,
            "tool_choice": {"type": "function", "name": "utility_iq_read"},
        }
        if configuration_digest(body) != first["inputSha256"]:
            # Reconstruct an archived request for integrity checks, never submission.
            body.update(request_options(), include=["reasoning.encrypted_content"])
        if configuration_digest(body) != first["inputSha256"]:
            body.pop("reasoning", None)
        if (configuration_digest(body) != first["inputSha256"]
                or call["name"] != tool["toolName"] or call["call_id"] != tool["callId"]
                or json.loads(call["arguments"]) != tool["arguments"]
                or configuration_digest(tool["arguments"]) != tool["inputSha256"]
                or configuration_digest({key: value for key, value in tool["result"].items()
                                         if key != "contentSha256"}) != tool["result"]["contentSha256"]):
            raise FollowupConflict("Original Plant request or checked IQ content hash differs")
        items = continuation_items({
            "status": "completed", "id": first["responseId"],
            "output": first.get("continuationItems", [{"type": "function_call", **call}]),
        }, expected_agent=body["agent_reference"])
        if (items[-1]["type"] != "function_call" or any(items[-1][key] != value for key, value in call.items())
                or "continuationOutputSha256" in first and first["continuationOutputSha256"] != configuration_digest(
                    first.get("continuationItems", [{"type": "function_call", **call}]))
                or "continuationInputSha256" in first and first["continuationInputSha256"] != configuration_digest(items)):
            raise FollowupConflict("Original opaque reasoning/function transcript differs")
        body["input"].extend([*items,
            {"type": "function_call_output", "call_id": call["call_id"], "output": encoded(tool["result"])},
        ])
        body["tool_choice"] = "auto"
        if configuration_digest(body) != final["inputSha256"]:
            raise FollowupConflict("Original final Plant input/tool transcript hash differs")
        return configuration_digest(verified)

    def _recovery_integrity(self, follow, source_hash):
        recovery = follow.get("recovery")
        if recovery is None:
            return
        fields(recovery, "originalAttempt originalAttemptSha256 authorization authorizationSha256")
        transcript_hash = self._rejected_attempt(recovery["originalAttempt"], source_hash)
        if configuration_digest(recovery["originalAttempt"]) != recovery["originalAttemptSha256"]:
            raise FollowupConflict("Archived original attempt changed")
        authorization = recovery["authorization"]
        fields(authorization, "kind requestText reference reason authorizedAt sourceWorkflowRevision "
               "sourceSha256 originalAttemptSha256 verifiedTranscriptSha256 humanFindingsApproval actorId")
        if (configuration_digest(authorization) != recovery["authorizationSha256"]
                or authorization["kind"] != "explicit-task-request"
                or authorization["requestText"] != RECOVERY_REQUEST
                or authorization["actorId"] is not None or authorization["humanFindingsApproval"] is not False
                or authorization["sourceSha256"] != source_hash
                or authorization["originalAttemptSha256"] != recovery["originalAttemptSha256"]
                or authorization["verifiedTranscriptSha256"] != transcript_hash):
            raise FollowupConflict("Recovery authorization or its immutable source binding changed")
        execution = follow.get("recoveryExecution")
        if execution is None:
            if (follow["status"] != "recovery-authorized" or follow.get("stages")
                    or any(follow.get(key) is not None
                           for key in ("review", "draft", "findingsSha256", "notificationId"))):
                raise FollowupConflict("Fresh recovery has no execution reservation")
        elif (follow["status"] == "recovery-authorized"
              or execution["authorizationSha256"] != recovery["authorizationSha256"]
              or execution["reservation"] != follow.get("reservation")
              or execution["startedAt"] != follow.get("admittedAt")):
            raise FollowupConflict("Recovery execution reservation changed")

    @staticmethod
    def _draft_hash(follow):
        draft = follow.get("draft")
        if not isinstance(draft, dict) or configuration_digest(draft) != follow.get("findingsSha256"):
            raise FollowupConflict("Saved immutable findings/draft hash differs; no review or notification allowed")
        packet = _saved_packet(follow)
        if (draft["stages"] != follow["stages"] or draft["sourceSha256"] != follow["sourceSha256"]
                or configuration_digest(packet) != follow["evidencePacketSha256"]
                or _history_source_hash(packet) != follow["evidenceSourceSha256"]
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
        if (restriction is None and status in ("correction-authorized", "protocol-repair-authorized")
                and {"text", "reasoning"}.intersection(json.loads(follow[
                    "historicalCorrection" if status == "correction-authorized"
                    else "historicalProtocolRepair"]["requestJson"]))):
            restriction = "The old authorization binds a rejected wire format; no request submitted"
        eligible = restriction is None
        ready = bool(follow.get("draft")) and status in (
            "awaiting-human-review", "human-reviewed-approve", "human-reviewed-reject",
            "human-reviewed-request-changes")
        return {"utilityId": UTILITY, "caseId": CASE_ID, "workflowRevision": document["revision"],
                "sourceSha256": current_hash or follow.get("sourceSha256"),
                "followUpSha256": configuration_digest(follow), "status": status,
                "case": deepcopy(case), "followUp": projected,
                "capabilities": {
                    "canRun": eligible and status in (
                        "pending-mon07", "recovery-authorized", "correction-authorized", "protocol-repair-authorized"),
                    "canNotify": eligible and ready and notice is not None and notice["status"] == "pending",
                    "canReview": eligible and ready and follow.get("review") is None,
                    "restriction": restriction,
                }, "limitations": LIMITATIONS}

    def read(self):
        return self.snapshot()

    def authorize_recovery(self, revision, source_hash, attempt_hash, *, authorization_reference, reason):
        """Trusted management-plane maintenance only; not an HTTP or findings-approval operation."""
        _sha(attempt_hash)
        for value, maximum in ((authorization_reference, 512), (reason, 1000)):
            if not isinstance(value, str) or not value.strip() or len(value.encode()) > maximum:
                raise ValueError("An explicit bounded task-request reference and recovery reason are required")
        document = self.store.read_existing(UTILITY)
        _, case, attempt, _, _, _ = self._expected(document, revision, source_hash)
        if configuration_digest(attempt) != attempt_hash or "recovery" in attempt:
            raise FollowupConflict("Rejected attempt changed or the single recovery was already authorized")
        transcript_hash = self._rejected_attempt(attempt, source_hash)
        now = self._now()
        if utc(attempt["leaseUntil"]) > now:
            raise FollowupConflict("The original attempt lease must expire before recovery authorization")
        authorization = {
            "kind": "explicit-task-request", "requestText": RECOVERY_REQUEST,
            "reference": authorization_reference, "reason": reason, "authorizedAt": now.isoformat(),
            "sourceWorkflowRevision": revision, "sourceSha256": source_hash,
            "originalAttemptSha256": attempt_hash, "humanFindingsApproval": False, "actorId": None,
            "verifiedTranscriptSha256": transcript_hash,
        }
        original, original_case = deepcopy(attempt), deepcopy(case)
        def reserve(current):
            saved_case, selected = self._selected(current)
            if current["revision"] != revision or selected != original or saved_case != original_case:
                raise FollowupConflict("Concurrent change, notification or recovery already exists")
            self._recovery_quiescent(current, saved_case, now)
            replacement = {key: deepcopy(original[key]) for key in ("id", "concernId", "utilityId", "createdAt")}
            replacement.update(
                status="recovery-authorized", sourceSha256=source_hash, stages={}, review=None, notificationId=None,
                recovery={"originalAttempt": deepcopy(original), "originalAttemptSha256": attempt_hash,
                          "authorization": deepcopy(authorization),
                          "authorizationSha256": configuration_digest(authorization)})
            current["followUps"][self.follow_id] = replacement
        self.store.mutate(UTILITY, reserve)
        return self.snapshot()

    def _recovery_notice_exists(self, document, case):
        return (self.message_id in document["notifications"]
                or any(key != case["notificationId"]
                       and (entry.get("concernId") == CASE_ID or entry.get("caseId") == CASE_ID)
                       for key, entry in document["notifications"].items()))

    def _recovery_quiescent(self, document, case, now):
        if self._recovery_notice_exists(document, case):
            raise FollowupConflict("An existing follow-up outbox prevents recovery")
        for entry in [document, *document["tasks"].values(), *document["notifications"].values()]:
            for key in ("lease", "pollLease"):
                lease = entry.get(key)
                if lease and utc(lease["until"]) > now:
                    raise FollowupConflict("An active workflow or notification lease prevents recovery")

    def _correction_material(self, follow, source_hash, *, audit_legacy_format=False, audit_reasoning=False):
        if (configuration_digest(follow) != KNOWN_CORRECTION_ATTEMPT_SHA256
                or follow["status"] != "held-unknown" or "historicalCorrection" in follow
                or follow["sourceSha256"] != source_hash or "recoveryExecution" not in follow
                or set(follow["stages"]) != {"historical"}
                or any(follow.get(key) is not None for key in ("draft", "findingsSha256", "notificationId", "review"))):
            raise FollowupConflict("Only the exact returned/rejected Historical reply in the existing recovery is correctable")
        stage, packet = follow["stages"]["historical"], _saved_packet(follow)
        if (stage["status"] != "held-unknown" or stage["assessmentMethod"] != "pinned-agent"
                or stage["agentInvoked"] is not True or stage["skipped"] is not False
                or configuration_digest(packet) != follow["evidencePacketSha256"]
                or _history_source_hash(packet) != follow["evidenceSourceSha256"]
                or packet["sourceSha256"] != source_hash):
            raise FollowupConflict("Exact held stage and immutable evidence packet required for correction")
        return packet, self.models["historical"].prepare_correction(
            packet, stage, _audit_legacy_format=audit_legacy_format, _audit_reasoning=audit_reasoning)

    def _correction_integrity(self, follow, source_hash):
        if "historicalProtocolRepair" in follow:
            self._protocol_repair_integrity(follow, source_hash)
            return
        correction = follow.get("historicalCorrection")
        if correction is None:
            return
        fields(correction, "heldAttempt heldAttemptSha256 authorization authorizationSha256 requestJson execution")
        held = correction["heldAttempt"]
        wire = json.loads(correction["requestJson"])
        _, payload = self._correction_material(
            held, source_hash, audit_legacy_format="text" in wire, audit_reasoning="reasoning" in wire)
        authorization = correction["authorization"]
        if (configuration_digest(held) != correction["heldAttemptSha256"]
                or correction["requestJson"] != payload.decode()
                or configuration_digest(authorization) != correction["authorizationSha256"]
                or authorization["kind"] != "explicit-task-request" or authorization["requestText"] != "go ahead"
                or authorization["sourceSha256"] != source_hash
                or authorization["heldAttemptSha256"] != correction["heldAttemptSha256"]
                or authorization["inputSha256"] != configuration_digest(json.loads(payload))
                or authorization["modelCallOrdinal"] != 3 or authorization["freshRequestLimit"] != 6
                or authorization["additionalIQCalls"] != 0
                or authorization["actorId"] is not None or authorization["humanFindingsApproval"] is not False
                or follow["recovery"] != held["recovery"] or follow["recoveryExecution"] != held["recoveryExecution"]
                or follow["reservation"] != held["reservation"] or follow["admittedAt"] != held["admittedAt"]
                or any(follow[key] != held[key] for key in (
                    "evidencePacketJson", "evidencePacketSha256", "evidenceSourceSha256"))
                or configuration_digest(_saved_packet(follow)) != held["evidencePacketSha256"]):
            raise FollowupConflict("Correction authorization, original execution or immutable input changed")
        stage, prior = follow["stages"]["historical"], held["stages"]["historical"]
        if (stage["modelCallTrace"][:2] != prior["modelCallTrace"] or len(stage["modelCallTrace"]) > 3
                or stage["toolTrace"] != prior["toolTrace"]
                or stage["untrustedRejectedResponse"] != prior["untrustedRejectedResponse"]
                or any(stage[key] != prior[key] for key in (
                    "agentName", "agentVersion", "assessmentMethod", "inputSha256", "reservedAt", "reservedModelCalls"))):
            raise FollowupConflict("Existing calls, scoped IQ or rejected reply changed; correction cannot reset the counter")
        execution = correction["execution"]
        if execution is None:
            if follow["status"] != "correction-authorized" or stage != prior:
                raise FollowupConflict("Correction execution is not durably reserved")
        elif (follow["status"] == "correction-authorized"
              or execution["token"] != stage.get("correctionReservation")
              or execution["inputSha256"] != authorization["inputSha256"] or execution["modelCallOrdinal"] != 3
              or execution["status"] not in ("reserved", "returned-valid", "held-without-retry")
              or len(stage["modelCallTrace"]) == 3 and (
                  stage["modelCallTrace"][2]["inputSha256"] != authorization["inputSha256"]
                  or stage["modelCallTrace"][2]["attempted"] is not True)):
            raise FollowupConflict("Third-call correction reservation changed")

    def authorize_historical_correction(self, revision, source_hash, attempt_hash, *, authorization_reference, reason):
        """One management-plane authorization for slot three; never a new assessment or review."""
        _sha(attempt_hash)
        for value, maximum in ((authorization_reference, 512), (reason, 1000)):
            if not isinstance(value, str) or not value.strip() or len(value.encode()) > maximum:
                raise ValueError("A bounded actual task-request reference and correction reason are required")
        document = self.store.read_existing(UTILITY)
        _, case, follow, _, _, _ = self._expected(document, revision, source_hash)
        if configuration_digest(follow) != attempt_hash:
            raise FollowupConflict("Held attempt changed")
        _, payload = self._correction_material(follow, source_hash)
        self._current_history(self._source(document))
        now = self._now()
        if utc(follow["leaseUntil"]) > now:
            raise FollowupConflict("The prior execution lease must expire before correction authorization")
        authorization = {
            "kind": "explicit-task-request", "requestText": "go ahead", "reference": authorization_reference,
            "reason": reason, "authorizedAt": now.isoformat(), "sourceWorkflowRevision": revision,
            "sourceSha256": source_hash, "heldAttemptSha256": attempt_hash,
            "inputSha256": configuration_digest(json.loads(payload)), "modelCallOrdinal": 3,
            "freshRequestLimit": 6, "additionalIQCalls": 0, "actorId": None, "humanFindingsApproval": False}
        original, original_case = deepcopy(follow), deepcopy(case)
        def reserve(current):
            saved_case, selected = self._selected(current)
            if current["revision"] != revision or selected != original or saved_case != original_case:
                raise FollowupConflict("Concurrent change or correction authorization already exists")
            self._recovery_quiescent(current, saved_case, now)
            selected["historicalCorrection"] = {
                "heldAttempt": deepcopy(original), "heldAttemptSha256": attempt_hash,
                "authorization": deepcopy(authorization), "authorizationSha256": configuration_digest(authorization),
                "requestJson": payload.decode(), "execution": None}
            selected["status"] = "correction-authorized"
        self.store.mutate(UTILITY, reserve)
        return self.snapshot()

    def _protocol_repair_material(self, follow, source_hash, *, audit_reasoning=False):
        if (configuration_digest(follow) != KNOWN_PROTOCOL_FAILURE_SHA256
                or "historicalProtocolRepair" in follow or follow["status"] != "held-unknown"
                or follow["sourceSha256"] != source_hash or set(follow["stages"]) != {"historical"}
                or any(follow.get(key) is not None for key in ("draft", "findingsSha256", "notificationId", "review"))):
            raise FollowupConflict("Only the exact retained HTTP400 attempt admits one protocol repair")
        self._correction_integrity(follow, source_hash)
        stage, correction = follow["stages"]["historical"], follow["historicalCorrection"]
        trace = stage["modelCallTrace"]
        if (len(trace) != 3 or stage["actualModelCalls"] != 3 or trace[-1].get("responseId")
                or trace[-1]["status"] != "held-unknown" or trace[-1]["error"] != "Foundry assessment returned HTTP 400"
                or correction["execution"]["status"] != "held-without-retry"
                or "text" not in json.loads(correction["requestJson"])):
            raise FollowupConflict("The failed third request and legacy protocol audit are required")
        packet = _saved_packet(follow)
        return packet, self.models["historical"].prepare_correction(
            packet, correction["heldAttempt"]["stages"]["historical"], _audit_reasoning=audit_reasoning)

    @staticmethod
    def _protocol_repair_attempt(follow):
        # Reuse unchanged evidence/audits rather than duplicating them toward Cosmos's item limit.
        return {**deepcopy(follow["historicalProtocolRepair"]["heldState"]),
                **{key: deepcopy(follow[key]) for key in PROTOCOL_SHARED_FIELDS}}

    def _protocol_repair_integrity(self, follow, source_hash):
        repair = follow["historicalProtocolRepair"]
        fields(repair, "heldState heldAttemptSha256 authorization authorizationSha256 requestJson execution")
        held, authorization = self._protocol_repair_attempt(follow), repair["authorization"]
        _, payload = self._protocol_repair_material(
            held, source_hash, audit_reasoning="reasoning" in json.loads(repair["requestJson"]))
        if (configuration_digest(held) != repair["heldAttemptSha256"]
                or repair["requestJson"] != payload.decode()
                or configuration_digest(authorization) != repair["authorizationSha256"]
                or authorization["kind"] != "explicit-task-request"
                or authorization["requestText"] != "what are you waitng for to fix 400"
                or authorization["sourceSha256"] != source_hash
                or authorization["heldAttemptSha256"] != repair["heldAttemptSha256"]
                or authorization["inputSha256"] != configuration_digest(json.loads(payload))
                or authorization["modelCallOrdinal"] != 4 or authorization["additionalIQCalls"] != 0
                or authorization["additionalRequestLimit"] != 1
                or authorization["actorId"] is not None or authorization["humanFindingsApproval"] is not False
                or any(follow[key] != held[key] for key in (
                    "recovery", "recoveryExecution", "historicalCorrection", "reservation", "admittedAt",
                    "evidencePacketJson", "evidencePacketSha256", "evidenceSourceSha256"))
                or configuration_digest(_saved_packet(follow)) != held["evidencePacketSha256"]):
            raise FollowupConflict("Protocol repair changed its authorization, original audit or exact evidence")
        stage, prior = follow["stages"]["historical"], held["stages"]["historical"]
        trace = stage["modelCallTrace"]
        if (trace[:3] != prior["modelCallTrace"] or not 3 <= len(trace) <= 4
                or any(stage[key] != prior[key] for key in (
                    "toolTrace", "untrustedRejectedResponse", "agentName", "agentVersion", "assessmentMethod",
                    "inputSha256", "reservedAt", "reservedModelCalls", "correctionReservation"))):
            raise FollowupConflict("Protocol repair cannot reset failed calls or alter the completed IQ read")
        execution = repair["execution"]
        if execution is None:
            if follow["status"] != "protocol-repair-authorized" or stage != prior:
                raise FollowupConflict("Protocol repair execution is not durably reserved")
        elif (follow["status"] == "protocol-repair-authorized"
              or execution["token"] != stage.get("protocolRepairReservation")
              or execution["inputSha256"] != authorization["inputSha256"]
              or execution["modelCallOrdinal"] != 4
              or execution["status"] not in ("reserved", "returned-valid", "held-without-retry")
              or len(trace) == 4 and (
                  trace[-1]["inputSha256"] != authorization["inputSha256"]
                  or trace[-1]["attempted"] is not True)):
            raise FollowupConflict("Fourth-call protocol repair reservation changed")

    def authorize_protocol_repair(self, revision, source_hash, attempt_hash, *, authorization_reference, reason):
        """One management-plane protocol repair; never reset calls or adopt a diagnostic output."""
        _sha(attempt_hash)
        for value, maximum in ((authorization_reference, 512), (reason, 1000)):
            if not isinstance(value, str) or not value.strip() or len(value.encode()) > maximum:
                raise ValueError("An explicit bounded task reference and protocol repair reason are required")
        document = self.store.read_existing(UTILITY)
        _, case, follow, _, _, _ = self._expected(document, revision, source_hash)
        if configuration_digest(follow) != attempt_hash:
            raise FollowupConflict("HTTP400 attempt changed")
        _, payload = self._protocol_repair_material(follow, source_hash)
        self._current_history(self._source(document))
        now = self._now()
        if utc(follow["leaseUntil"]) > now:
            raise FollowupConflict("The failed request lease must expire before protocol repair authorization")
        authorization = {
            "kind": "explicit-task-request", "requestText": "what are you waitng for to fix 400",
            "reference": authorization_reference, "reason": reason, "authorizedAt": now.isoformat(),
            "sourceWorkflowRevision": revision, "sourceSha256": source_hash, "heldAttemptSha256": attempt_hash,
            "inputSha256": configuration_digest(json.loads(payload)), "modelCallOrdinal": 4,
            "additionalRequestLimit": 1, "additionalIQCalls": 0, "actorId": None, "humanFindingsApproval": False}
        original, original_case = deepcopy(follow), deepcopy(case)
        def reserve(current):
            saved_case, selected = self._selected(current)
            if current["revision"] != revision or selected != original or saved_case != original_case:
                raise FollowupConflict("Concurrent change or protocol repair authorization already exists")
            self._recovery_quiescent(current, saved_case, now)
            selected["historicalProtocolRepair"] = {
                "heldState": {key: deepcopy(value) for key, value in original.items()
                              if key not in PROTOCOL_SHARED_FIELDS}, "heldAttemptSha256": attempt_hash,
                "authorization": authorization, "authorizationSha256": configuration_digest(authorization),
                "requestJson": payload.decode(), "execution": None}
            selected["status"] = "protocol-repair-authorized"
        self.store.mutate(UTILITY, reserve)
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
            if key == "historical":
                model.rejected_response = None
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
                        if getattr(model, "rejected_response", None) is not None:
                            current["untrustedRejectedResponse"] = deepcopy(model.rejected_response)
            self.store.mutate(UTILITY, hold)
            raise

    def _correct_historical(self, token, correction_token, packet, held_stage, source_hash, history_hash,
                            *, protocol_original=None):
        model = self.models["historical"]
        repairing = protocol_original is not None
        ordinal = 4 if repairing else 3
        audit_key = "historicalProtocolRepair" if repairing else "historicalCorrection"
        reservation_key = "protocolRepairReservation" if repairing else "correctionReservation"
        model.invocation_budget, model.model_trace = ordinal, deepcopy(held_stage["modelCallTrace"])
        model.last_tool_trace, model.rejected_response = deepcopy(held_stage["toolTrace"]), None
        model.current_guard = lambda: self._unchanged(token, source_hash, history_hash)
        try:
            self._unchanged(token, source_hash, history_hash)
            result = (model.evaluate_protocol_repair(
                deepcopy(packet), deepcopy(held_stage), deepcopy(protocol_original)) if repairing
                else model.evaluate_correction(deepcopy(packet), deepcopy(held_stage)))
            self._unchanged(token, source_hash, history_hash)
            result = historical_result(result, packet)
            if (len(model.model_trace) != ordinal or model.model_trace[-1]["status"] != "returned"
                    or not repairing and any(call["status"] != "returned" for call in model.model_trace)
                    or not model.model_trace[-1]["responseId"]):
                raise FollowupUnavailable("One actual identified reserved Plant response is required")
            def finish(document):
                _, follow = self._selected(document)
                stage = follow["stages"]["historical"]
                if (follow["status"] != "running" or follow["reservation"] != token
                        or stage.get(reservation_key) != correction_token or stage["status"] != "running"):
                    raise FollowupConflict("Correction reservation changed after inference")
                stage.update(status="completed", result=deepcopy(result), resultSha256=configuration_digest(result),
                             completedAt=self._now().isoformat(), agentInvoked=True, actualModelCalls=ordinal,
                             modelCallTrace=deepcopy(model.model_trace), iqPartial=True,
                             responseIds=[call["responseId"] for call in model.model_trace if call.get("responseId")],
                             responseId=model.model_trace[-1]["responseId"], error=None)
                follow[audit_key]["execution"].update(
                    status="returned-valid", completedAt=self._now().isoformat(),
                    responseId=model.model_trace[-1]["responseId"],
                    responseSha256=model.model_trace[-1]["responseSha256"])
            self.store.mutate(UTILITY, finish)
            return result
        except EXPECTED_FAILURES as error:
            def hold(document):
                _, follow = self._selected(document)
                stage = follow["stages"]["historical"]
                if (follow["status"] == "running" and follow["reservation"] == token
                        and stage.get(reservation_key) == correction_token and stage["status"] == "running"):
                    stage.update(status="held-stale" if isinstance(error, FollowupConflict) else "held-unknown",
                                 result=None, error=str(error), modelCallTrace=deepcopy(model.model_trace),
                                 actualModelCalls=len(model.model_trace),
                                 responseIds=[call["responseId"] for call in model.model_trace if call.get("responseId")])
                    follow[audit_key]["execution"]["status"] = "held-without-retry"
                    if model.rejected_response is not None:
                        stage["untrustedCorrectionRejectedResponse"] = deepcopy(model.rejected_response)
            self.store.mutate(UTILITY, hold)
            raise

    def run(self, revision, source_hash):
        document = self.store.read_existing(UTILITY)
        _, case, follow, joined, binding, _ = self._expected(document, revision, source_hash)
        if follow["status"] not in (
                "pending-mon07", "recovery-authorized", "correction-authorized", "protocol-repair-authorized"):
            raise FollowupConflict("This follow-up was already reserved; no model replay")
        if (follow["status"] in ("correction-authorized", "protocol-repair-authorized")
                and {"text", "reasoning"}.intersection(json.loads(follow[
                    "historicalCorrection" if follow["status"] == "correction-authorized"
                    else "historicalProtocolRepair"]["requestJson"]))):
            raise FollowupConflict("The old authorization binds a rejected wire format; no request submitted")
        admitted_status = follow["status"]
        repairing = admitted_status == "protocol-repair-authorized"
        correcting = admitted_status == "correction-authorized" or repairing
        audit_key = "historicalProtocolRepair" if repairing else "historicalCorrection"
        ordinal = 4 if repairing else 3
        token, now = (follow["reservation"] if correcting else str(uuid.uuid4())), self._now()
        correction_token = str(uuid.uuid4()) if correcting else None
        original = deepcopy(case)
        def reserve(current):
            saved_case, selected = self._selected(current)
            if (current["revision"] != revision or saved_case != original
                    or selected["status"] != admitted_status):
                raise FollowupConflict("Concurrent follow-up reservation; reload")
            if correcting:
                if selected != follow or selected[audit_key]["execution"] is not None:
                    raise FollowupConflict("Correction already reserved or changed")
                self._recovery_quiescent(current, saved_case, now)
                if repairing:
                    day = now.date().isoformat()
                    if current["assessmentDays"].get(day, 0) + 1 > DAILY_ASSESSMENT_LIMIT:
                        raise FollowupUnavailable("Daily budget cannot admit the additional protocol request")
                    current["assessmentDays"][day] = current["assessmentDays"].get(day, 0) + 1
                selected[audit_key]["execution"] = {
                    "token": correction_token, "status": "reserved", "modelCallOrdinal": ordinal,
                    "inputSha256": selected[audit_key]["authorization"]["inputSha256"],
                    "startedAt": now.isoformat()}
                selected["stages"]["historical"].update(
                    status="running",
                    **{("protocolRepairReservation" if repairing else "correctionReservation"): correction_token})
                selected.update(status="running", leaseUntil=(now + timedelta(minutes=15)).isoformat())
                return
            if admitted_status == "recovery-authorized":
                if selected != follow or selected.get("recoveryExecution") is not None:
                    raise FollowupConflict("Recovery execution already reserved or changed")
                self._recovery_quiescent(current, saved_case, now)
                selected["recoveryExecution"] = {
                    "authorizationSha256": selected["recovery"]["authorizationSha256"],
                    "reservation": token, "startedAt": now.isoformat()}
            selected.update(status="running", reservation=token, admittedAt=now.isoformat(),
                            leaseUntil=(now + timedelta(minutes=15)).isoformat(), sourceSha256=source_hash,
                            stages={}, review=None, notificationId=None)
        self.store.mutate(UTILITY, reserve)
        try:
            self._unchanged(token, source_hash)
            packet = (_saved_packet(follow) if correcting
                      else self._history(case, binding, source_hash, joined, self._now()))
            packet_hash = configuration_digest(packet)
            history_hash = _history_source_hash(packet)
            def retain(current):
                _, selected = self._selected(current)
                if selected.get("reservation") != token or selected["status"] != "running":
                    raise FollowupConflict("Historical reservation changed")
                selected.update(evidencePacket=deepcopy(packet), evidencePacketJson=encoded(packet),
                                evidencePacketSha256=packet_hash,
                                evidenceSourceSha256=history_hash)
            if correcting:
                held_attempt = (self._protocol_repair_attempt(follow) if repairing
                                else follow["historicalCorrection"]["heldAttempt"])
                historical = self._correct_historical(
                    token, correction_token, packet,
                    held_attempt["stages"]["historical"],
                    source_hash, history_hash,
                    protocol_original=(follow["historicalCorrection"]["heldAttempt"]["stages"]["historical"]
                                       if repairing else None))
            else:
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
                self._finish_draft(current, saved_case, selected, source_hash, packet_hash)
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

    def _finish_draft(self, document, case, follow, source_hash, packet_hash):
        if (set(follow["stages"]) != set(STAGES)
                or any(record["status"] != "completed" or record["agentInvoked"] is not True
                       or record["skipped"] is not False
                       or record["agentName"] != AGENTS[key]
                       or record["agentVersion"] != self.models[key].agent_version
                       or configuration_digest(record["result"]) != record["resultSha256"]
                       or not record.get("responseId") or record["responseId"] not in record["responseIds"]
                       or not any(call.get("status") == "returned"
                                  and call.get("responseId") == record["responseId"]
                                  for call in record["modelCallTrace"])
                       for key, record in follow["stages"].items())
                or not any(call["status"] == "completed"
                           for call in follow["stages"]["historical"]["toolTrace"])):
            raise FollowupUnavailable("All four actual validated agent stages and a successful scoped IQ read are required")
        draft = {"utilityId": UTILITY, "caseId": CASE_ID, "sourceSha256": source_hash,
                 "evidencePacketSha256": packet_hash, "reviewRequired": True,
                 "stages": deepcopy(follow["stages"]), "limitations": LIMITATIONS}
        follow.update(status="awaiting-human-review", draft=draft, findingsSha256=configuration_digest(draft),
                      completedAt=self._now().isoformat(), notificationId=self.message_id)
        if "error" in follow:
            follow["error"] = None
        document["notifications"][self.message_id] = {
            **self._notice_content(case, follow), "status": "pending", "attempts": 0, "lease": None}

    def finalize_completed(self, revision, source_hash, attempt_hash, *, authorization_reference, reason):
        """Recover an interrupted final save only; no model, IQ-tool call, email or review."""
        _sha(attempt_hash)
        for value, maximum in ((authorization_reference, 512), (reason, 1000)):
            if not isinstance(value, str) or not value.strip() or len(value.encode()) > maximum:
                raise ValueError("An explicit bounded task reference and finalization reason are required")
        document = self.store.read_existing(UTILITY)
        _, case, follow, _, _, _ = self._expected(document, revision, source_hash)
        now = self._now()
        if (configuration_digest(follow) != attempt_hash
                or follow["status"] not in ("running", "held-unknown")
                or utc(follow["leaseUntil"]) > now or "historicalProtocolRepair" not in follow
                or follow["historicalProtocolRepair"]["execution"]["status"] != "returned-valid"
                or any(follow.get(key) is not None for key in ("draft", "findingsSha256", "notificationId", "review"))
                or "completionRecovery" in follow):
            raise FollowupConflict("Only an expired, complete protocol execution admits an audited final save")
        self._current_history(self._source(document))
        original, original_case = deepcopy(follow), deepcopy(case)
        def finish(current):
            saved_case, selected = self._selected(current)
            if current["revision"] != revision or selected != original or saved_case != original_case:
                raise FollowupConflict("Concurrent change or finalization already exists")
            self._recovery_quiescent(current, saved_case, now)
            self._finish_draft(current, saved_case, selected, source_hash, selected["evidencePacketSha256"])
            selected["completionRecovery"] = {
                "reference": authorization_reference, "reason": reason, "at": now.isoformat(),
                "sourceWorkflowRevision": revision, "sourceSha256": source_hash, "heldAttemptSha256": attempt_hash,
                "modelRequestsSubmitted": 0, "iqToolCalls": 0, "humanFindingsApproval": False, "actorId": None}
        self.store.mutate(UTILITY, finish)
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
